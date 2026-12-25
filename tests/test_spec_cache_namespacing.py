"""Тесты FIX(spec-cache) и FIX(namespacing).

  * in-memory кэш спецификаций: парсинг строго один раз на источник
    (последовательные вызовы + конкурентный single-flight), hot reload по
    SIGHUP и watcher'ом файлов (mtime/size);
  * отсутствие файла спеки ≠ фатально: сервис пропускается, сбой НЕ кэшируется,
    восстановление после появления файла — без рестарта;
  * строгий неймспейсинг: все имена инструментов несут префикс имени сервиса
    из services.yaml (billing + create_invoice → billing_create_invoice),
    валидация при старте + автофикс unprefixed operationId;
  * описания инструментов содержат список обязательных параметров и маркер
    обязательного тела запроса — то, что видит LLM.
"""

import asyncio
import os
import signal
from pathlib import Path
from typing import Any

import pytest
import yaml

from mcp_gateway import namespacing, services_server, spec_loader
from mcp_gateway.config import Settings
from mcp_gateway.service_policy import ServicePolicy
from mcp_gateway.spec_loader import SpecCache

BILLING_SPEC: dict[str, Any] = {
    "openapi": "3.1.0",
    "info": {"title": "Billing API", "version": "1.0.0"},
    "paths": {
        "/invoices": {
            "post": {
                "operationId": "create_invoice",
                "tags": ["agent"],
                "summary": "Создать счёт",
                "parameters": [
                    {
                        "name": "currency",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "requestBody": {
                    "required": True,
                    "content": {"application/json": {"schema": {"type": "object"}}},
                },
                "responses": {"201": {"description": "created"}},
            },
            "get": {
                "operationId": "list_invoices",
                "tags": ["agent"],
                "summary": "Список счетов",
                "parameters": [
                    {"name": "limit", "in": "query", "schema": {"type": "integer"}}
                ],
                "responses": {"200": {"description": "ok"}},
            },
        },
        "/invoices/{invoice_id}/void": {
            "post": {
                "operationId": "void_invoice",
                "tags": ["agent"],
                "parameters": [
                    {
                        "name": "invoice_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "ok"}},
            },
        },
    },
}


def _policy(**overrides: Any) -> ServicePolicy:
    defaults: dict[str, Any] = {
        "name": "billing",
        "base_url": "http://billing.test",
        "audience": "api://billing",
    }
    return ServicePolicy(**{**defaults, **overrides})


def _write_spec(path: Path, spec: dict[str, Any]) -> None:
    path.write_text(yaml.safe_dump(spec), encoding="utf-8")


def _count_parses(monkeypatch: pytest.MonkeyPatch, module: Any) -> dict[str, int]:
    """Обёртка над module.parse_spec со счётчиком вызовов (mock + подсчёт)."""
    calls = {"n": 0}
    real_parse = module.parse_spec

    def counting(raw: str, *, name: str = "") -> dict[str, Any]:
        calls["n"] += 1
        return real_parse(raw, name=name)

    monkeypatch.setattr(module, "parse_spec", counting)
    return calls


@pytest.fixture
def cache() -> SpecCache:
    return SpecCache()


# --- FIX(spec-cache): кэш спецификаций ------------------------------------------


async def test_load_policy_spec_parses_strictly_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cache: SpecCache
) -> None:
    """N вызовов load_policy_spec → парсинг файла строго один раз."""
    spec_file = tmp_path / "billing.openapi.yaml"
    _write_spec(spec_file, BILLING_SPEC)
    policy = _policy(spec_path=str(spec_file))
    calls = _count_parses(monkeypatch, services_server)

    first = await services_server.load_policy_spec(policy, cache=cache)
    second = await services_server.load_policy_spec(policy, cache=cache)
    third = await services_server.load_policy_spec(policy, cache=cache)

    assert calls["n"] == 1, "спека должна парситься один раз, остальные — из кэша"
    assert first is second is third
    assert len(cache) == 1


async def test_load_spec_single_flight_under_concurrency(
    monkeypatch: pytest.MonkeyPatch, cache: SpecCache
) -> None:
    """5 конкурентных load_spec по одному URL → загрузка/парсинг один раз."""
    calls = {"n": 0}
    started = asyncio.Event()
    release = asyncio.Event()

    async def fake_fetch(url: str, timeout: float, *, retries: int = 0) -> str:
        calls["n"] += 1
        started.set()
        await release.wait()  # удерживаем загрузчика до scheduling всех задач
        return yaml.safe_dump(BILLING_SPEC)

    monkeypatch.setattr(spec_loader, "fetch_spec_text", fake_fetch)
    settings = Settings(
        _env_file=None,
        auth_enabled=False,
        openapi_spec_url="http://spec.test/billing.yaml",
    )

    tasks = [
        asyncio.create_task(spec_loader.load_spec(settings, cache=cache)) for _ in range(5)
    ]
    await asyncio.wait_for(started.wait(), timeout=2.0)
    release.set()
    specs = await asyncio.gather(*tasks)

    assert calls["n"] == 1, "single-flight: конкурентные промахи ждут первого загрузчика"
    assert all(spec is specs[0] for spec in specs)


async def test_sighup_invalidates_spec_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cache: SpecCache
) -> None:
    """SIGHUP → кэш инвалидирован; следующий вызов перечитывает файл."""
    spec_file = tmp_path / "billing.openapi.yaml"
    _write_spec(spec_file, BILLING_SPEC)
    policy = _policy(spec_path=str(spec_file))
    calls = _count_parses(monkeypatch, services_server)

    first = await services_server.load_policy_spec(policy, cache=cache)
    second = await services_server.load_policy_spec(policy, cache=cache)
    assert calls["n"] == 1 and first is second

    previous_handler = signal.getsignal(signal.SIGHUP)
    try:
        assert spec_loader.install_sighup_handler(cache, force=True)
        updated: dict[str, Any] = {
            **BILLING_SPEC,
            "info": {"title": "Billing API v2", "version": "2.0.0"},
        }
        _write_spec(spec_file, updated)
        os.kill(os.getpid(), signal.SIGHUP)
        await asyncio.sleep(0.01)  # доставка сигнала интерпретатору

        third = await services_server.load_policy_spec(policy, cache=cache)
    finally:
        signal.signal(signal.SIGHUP, previous_handler)

    assert calls["n"] == 2, "после SIGHUP кэш должен быть перечитан"
    assert third is not None and third["info"]["title"] == "Billing API v2"


async def test_watcher_invalidates_changed_spec_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cache: SpecCache
) -> None:
    """Watcher по отпечатку (mtime/size): изменённый файл → инвалидация."""
    spec_file = tmp_path / "billing.openapi.yaml"
    _write_spec(spec_file, BILLING_SPEC)
    policy = _policy(spec_path=str(spec_file))

    first = await services_server.load_policy_spec(policy, cache=cache)
    assert first is not None and len(cache) == 1

    # Изменяем содержимое и явно сдвигаем mtime (страховка от гранулярности ФС).
    updated: dict[str, Any] = {
        **BILLING_SPEC,
        "info": {"title": "Billing API v2", "version": "2.0.0"},
    }
    _write_spec(spec_file, updated)
    stat = spec_file.stat()
    os.utime(
        spec_file,
        ns=(stat.st_atime_ns + 10_000_000_000, stat.st_mtime_ns + 10_000_000_000),
    )

    changed = await spec_loader.check_spec_files(cache)

    assert changed == [str(spec_file)]
    assert len(cache) == 0

    second = await services_server.load_policy_spec(policy, cache=cache)
    assert second is not None and second["info"]["title"] == "Billing API v2"


async def test_missing_spec_file_returns_none_and_recovers(
    tmp_path: Path, cache: SpecCache
) -> None:
    """Пропавший файл спеки сервиса → None; сбой не кэшируется; восстановление."""
    spec_file = tmp_path / "late.openapi.yaml"
    policy = _policy(spec_path=str(spec_file))  # файла ещё нет

    assert await services_server.load_policy_spec(policy, cache=cache) is None
    assert len(cache) == 0, "неуспешная загрузка не должна кэшироваться"

    _write_spec(spec_file, BILLING_SPEC)
    spec = await services_server.load_policy_spec(policy, cache=cache)
    assert spec is not None and spec["openapi"] == "3.1.0"
    assert len(cache) == 1


async def test_legacy_load_spec_missing_file_raises_then_recovers(
    tmp_path: Path, cache: SpecCache
) -> None:
    """Legacy-путь: FileNotFoundError при отсутствии файла → успех после появления."""
    spec_file = tmp_path / "legacy.openapi.yaml"
    settings = Settings(
        _env_file=None, auth_enabled=False, openapi_spec_path=str(spec_file)
    )

    with pytest.raises(FileNotFoundError):
        await spec_loader.load_spec(settings, cache=cache)
    assert len(cache) == 0

    _write_spec(spec_file, BILLING_SPEC)
    spec = await spec_loader.load_spec(settings, cache=cache)
    assert spec["openapi"] == "3.1.0"
    # Повторный вызов — из кэша (тот же объект).
    assert await spec_loader.load_spec(settings, cache=cache) is spec


# --- FIX(namespacing): строгий неймспейсинг инструментов -------------------------


def test_apply_service_namespace_is_idempotent() -> None:
    spec = yaml.safe_load(yaml.safe_dump(BILLING_SPEC))
    renames = namespacing.apply_service_namespace(spec, "billing")
    assert ("create_invoice", "billing_create_invoice") in renames

    ids_first = {op["operationId"] for item in spec["paths"].values() for op in item.values()}
    assert all(name.startswith("billing_") for name in ids_first)

    # Повторный вызов — идемпотентен: префикс не удваивается.
    renames_again = namespacing.apply_service_namespace(spec, "billing")
    assert renames_again == []
    ids_second = {op["operationId"] for item in spec["paths"].values() for op in item.values()}
    assert ids_first == ids_second


def test_apply_service_namespace_generates_id_without_operationid() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {"/invoices/{id}": {"get": {"tags": ["agent"]}}},
    }
    namespacing.apply_service_namespace(spec, "billing")
    operation_id = spec["paths"]["/invoices/{id}"]["get"]["operationId"]
    assert operation_id.startswith("billing_get_")


def test_validate_tool_names_detects_unprefixed() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/a": {"get": {"operationId": "billing_list_a", "tags": ["agent"]}},
            "/b": {"get": {"operationId": "list_b", "tags": ["agent"]}},  # без префикса
            "/c": {"get": {"operationId": "list_c", "tags": ["internal"]}},  # не tool
        },
    }
    assert namespacing.validate_tool_names(spec, "billing") == ["list_b"]

    namespacing.apply_service_namespace(spec, "billing")
    assert namespacing.validate_tool_names(spec, "billing") == []


def test_prepare_service_spec_does_not_mutate_source() -> None:
    prepared = namespacing.prepare_service_spec(BILLING_SPEC, "billing")
    source_ids = {
        op.get("operationId")
        for item in BILLING_SPEC["paths"].values()
        for op in item.values()
        if isinstance(op, dict)
    }
    prepared_ids = {
        op.get("operationId")
        for item in prepared["paths"].values()
        for op in item.values()
        if isinstance(op, dict)
    }
    # Исходная спека не тронута (meta-tools/build_index видят оригинальные id).
    assert source_ids == {"create_invoice", "list_invoices", "void_invoice"}
    assert all(name.startswith("billing_") for name in prepared_ids)


def test_enrich_descriptions_lists_required_params() -> None:
    spec = yaml.safe_load(yaml.safe_dump(BILLING_SPEC))
    updated = namespacing.enrich_operation_descriptions(spec)
    assert updated == 3

    create_desc = spec["paths"]["/invoices"]["post"]["description"]
    assert "Создать счёт" in create_desc  # краткое описание сохранено
    assert "Required parameters: currency (query)." in create_desc
    assert "Request body is required." in create_desc

    void_desc = spec["paths"]["/invoices/{invoice_id}/void"]["description"]
    assert "invoice_id (path)" in void_desc  # path-параметр обязателен всегда

    list_desc = spec["paths"]["/invoices"]["get"]["description"]
    assert "Required parameters: none." in list_desc


async def test_service_tools_strictly_prefixed_and_described() -> None:
    """Интеграция: все инструменты сервиса — billing_*, описания содержат required."""
    server = services_server.create_service_server(_policy(), spec=BILLING_SPEC)
    tools = await server.list_tools()
    names = {tool.name for tool in tools}

    assert names, "сервис должен зарегистрировать инструменты"
    # Строгий неймспейсинг: каждый инструмент — с префиксом сервиса.
    assert all(name.startswith("billing") for name in names), names
    assert any("create_invoice" in name for name in names)

    create_tool = next(tool for tool in tools if "create_invoice" in tool.name)
    description = create_tool.description or ""
    # Описание, которое видит LLM: обязательные параметры + тело запроса.
    assert "Required parameters" in description
    assert "currency (query)" in description
    assert "Request body is required" in description

    list_tool = next(tool for tool in tools if "list_invoices" in tool.name)
    assert "Required parameters: none." in (list_tool.description or "")


async def test_mount_services_tools_carry_service_prefix() -> None:
    """После mount имена инструментов смонтированного сервиса — с префиксом."""
    from fastmcp import FastMCP

    root = FastMCP("mcp-gateway")
    mounted = await mount_services_with_spec(root)
    assert len(mounted) == 1
    tools = await mounted[0].list_tools()
    assert all(tool.name.startswith("billing") for tool in tools), [
        tool.name for tool in tools
    ]


async def mount_services_with_spec(root: Any) -> list[Any]:
    return await services_server.mount_services(
        root, [_policy()], specs={"billing": BILLING_SPEC}
    )
