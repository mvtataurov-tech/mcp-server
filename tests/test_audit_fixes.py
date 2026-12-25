"""Тесты закрытия находок аудита N1–N20 (точечные фиксы, без новых зависимостей).

Каждый блок помечен номером находки. Старые тесты, asserting прежнее поведение,
обновлены в соответствующих модулях (test_health/test_auth/test_backends/...).
"""

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import jwt as pyjwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from fastmcp import FastMCP
from pydantic import ValidationError

from mcp_gateway import downstream, server
from mcp_gateway.auth import GatewayAuthProvider, JwksCache
from mcp_gateway.backends import RedisRateLimiter, warn_if_redis_insecure
from mcp_gateway.config import Settings, get_settings
from mcp_gateway.downstream import InsufficientScopesError, RateLimitedError, make_service_client
from mcp_gateway.index import build_index
from mcp_gateway.meta_tools import register_meta_tools
from mcp_gateway.metrics import MetricsRegistry
from mcp_gateway.ratelimit import RateLimitBackendError, RateLimiter
from mcp_gateway.resilience import CircuitBreaker
from mcp_gateway.resp_client import RedisEndpoint, RespClient
from mcp_gateway.service_policy import ServicePolicy, load_service_policies
from mcp_gateway.shaping import format_http_error, shape_payload
from mcp_gateway.spec_loader import load_spec
from mcp_gateway.token_exchange import (
    RetryableTokenExchangeError,
    ServiceToken,
    TokenExchangeClient,
    TokenExchangeError,
)
from mcp_gateway.utils import clamp
from tests.conftest import SPEC_PATH, _b64url

BASE_URL = "https://api.internal.example"

# FIX(N6): subject-токен для тестов кэша должен быть JWT с claim'ом sub —
# «слепая» строка ("subj") даёт _cache_key → None (cache bypass), мёртвый кэш
# ни разу не дёргается и token_cache_errors_total не инкрементируется.
MOCK_VALID_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0LXVzZXIifQ.fake_signature"


@dataclass
class FakeAccess:
    token: str = "user-token"
    client_id: str = "agent-1"
    scopes: list[str] = field(default_factory=lambda: ["mcp.invoke"])
    claims: dict[str, Any] = field(default_factory=dict)


class StubExchange:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, tuple[str, ...]]] = []

    async def get_service_token(
        self,
        subject_token: str,
        audience: str,
        scopes: Any,
        *,
        tenant: str | None = None,
    ) -> ServiceToken:
        self.calls.append((subject_token, audience, tuple(scopes)))
        return ServiceToken(access_token="svc-token", expires_at=time.time() + 300)


def _settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, auth_enabled=False, **overrides)  # type: ignore[call-arg]


def _legacy_policy(**overrides: Any) -> ServicePolicy:
    defaults: dict[str, Any] = {
        "name": "legacy",
        "base_url": BASE_URL,
        "audience": "legacy-api",
        "scopes_read": ("legacy.read",),
        "scopes_write": ("legacy.write",),
    }
    defaults.update(overrides)
    return ServicePolicy(**defaults)


# --- N1: /ready → 503 при not_ready, 200 при ready ----------------------------


def test_n1_ready_status_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    from mcp_gateway.health import get_health_router

    # _check_redis читает get_settings(); без dev-mode валидатор Settings падает.
    monkeypatch.setenv("MCP_DEV_MODE", "true")
    get_settings.cache_clear()

    def app_with(ready: bool) -> TestClient:
        app = FastAPI()
        app.include_router(get_health_router(spec_ready=lambda: ready, checks_cache_ttl=0.0))
        return TestClient(app)

    assert app_with(True).get("/ready").status_code == 200
    assert app_with(False).get("/ready").status_code == 503
    # /health всегда 200 (liveness не трогаем).
    assert app_with(False).get("/health").status_code == 200


# --- N2: invoke_operation через auth-пайплайн ---------------------------------


def _hooked_meta_tools(
    fixture_spec: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    *,
    access: FakeAccess | None = None,
    required_scopes: tuple[str, ...] = (),
    rate_limiter: Any | None = None,
) -> tuple[Any, list[httpx.Request], StubExchange]:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json=[])

    exchange = StubExchange()
    monkeypatch.setattr(
        downstream, "_current_access_token", lambda: access if access is not None else FakeAccess()
    )
    client = make_service_client(
        _legacy_policy(),
        exchange,  # type: ignore[arg-type]
        rate_limiter=rate_limiter,
        breaker=CircuitBreaker(name="legacy"),
        required_scopes=required_scopes,
    )
    client._transport = httpx.MockTransport(handler)
    mcp = FastMCP("n2")
    tools = register_meta_tools(mcp, operations=build_index(fixture_spec), client=client)
    return tools, captured, exchange


async def test_n2_invoke_sends_bearer_with_audience_and_scopes(
    fixture_spec: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    tools, captured, exchange = _hooked_meta_tools(fixture_spec, monkeypatch)
    await tools.invoke("listUsers", {})
    assert captured[0].headers["Authorization"] == "Bearer svc-token"
    subject, audience, scopes = exchange.calls[0]
    assert subject == "user-token"
    assert audience == "legacy-api"
    assert scopes == ("legacy.read",)  # GET → read scopes


async def test_n2_required_scopes_enforced(
    fixture_spec: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    tools, captured, exchange = _hooked_meta_tools(
        fixture_spec,
        monkeypatch,
        access=FakeAccess(scopes=["something.else"]),
        required_scopes=("mcp.invoke",),
    )
    with pytest.raises(InsufficientScopesError):
        await tools.invoke("listUsers", {})
    assert exchange.calls == []  # до IdP не дошли
    assert captured == []


async def test_n2_rate_limit_enforced(
    fixture_spec: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    limiter = RateLimiter(limit=1, window_seconds=60.0)
    tools, _, _ = _hooked_meta_tools(fixture_spec, monkeypatch, rate_limiter=limiter)
    await tools.invoke("listUsers", {})
    with pytest.raises(RateLimitedError):
        await tools.invoke("listUsers", {})


async def test_n2_missing_audience_fail_closed(fixture_spec: dict[str, Any]) -> None:
    """legacy_audience_missing=True → invoke возвращает error-dict, не анонимный вызов."""
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json=[])

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=BASE_URL)
    mcp = FastMCP("n2-failclosed")
    tools = register_meta_tools(
        mcp, operations=build_index(fixture_spec), client=client, legacy_audience_missing=True
    )
    result = await tools.invoke("listUsers", {})
    assert result["error"] == "legacy_audience_missing"
    assert "audience" in result["message"].lower()
    assert captured == []  # запрос не ушёл
    # search/describe (read-only метаданные) продолжают работать.
    assert await tools.search("user")
    assert (await tools.describe("listUsers"))["operation_id"] == "listUsers"


async def test_n2_create_server_wires_legacy_client(
    fixture_spec: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """create_server передаёт в register_meta_tools hook-клиент и флаг audience."""
    captured_kwargs: dict[str, Any] = {}

    def spy_register(mcp: Any, **kwargs: Any) -> Any:
        captured_kwargs.update(kwargs)
        from mcp_gateway.meta_tools import register_meta_tools as real

        return real(mcp, **kwargs)

    monkeypatch.setattr(server, "register_meta_tools", spy_register)
    exchange = StubExchange()

    # audience задан → hook-клиент (есть event_hooks), флаг False.
    # FIX(async-spec): create_server — корутина (async mount_services).
    await server.create_server(
        spec=fixture_spec,
        settings=_settings(legacy_audience="legacy-api"),
        token_exchange=exchange,  # type: ignore[arg-type]
    )
    assert captured_kwargs["legacy_audience_missing"] is False
    assert captured_kwargs["client"]._event_hooks["request"]

    # audience не задан → fail closed флаг True.
    captured_kwargs.clear()
    await server.create_server(
        spec=fixture_spec,
        settings=_settings(legacy_audience=None),
        token_exchange=exchange,  # type: ignore[arg-type]
    )
    assert captured_kwargs["legacy_audience_missing"] is True


# --- N3: исключённые операции недоступны ни одним meta-tool -------------------


async def test_n3_excluded_ops_not_in_index(fixture_spec: dict[str, Any]) -> None:
    ids = {op.operation_id for op in build_index(fixture_spec)}
    assert "getMetrics" not in ids  # /internal/metrics
    assert "rebuildIndex" not in ids  # /admin/rebuild-index
    assert "healthCheck" not in ids  # /health
    assert "deleteUser" not in ids  # DELETE
    # Длинный хвост не-agent операций сохранён.
    assert "getUser" in ids and "createUser" in ids and "getReportSummary" in ids


async def test_n3_excluded_ops_closed_in_meta_tools(fixture_spec: dict[str, Any]) -> None:
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=[]))
    )
    mcp = FastMCP("n3")
    tools = register_meta_tools(mcp, operations=build_index(fixture_spec), client=client)
    for excluded in ("getMetrics", "rebuildIndex", "healthCheck", "deleteUser"):
        # FIX(compact-search): компактная выдача поиска ключуется tool_name,
        # а не operation_id.
        assert all(r.get("tool_name") != excluded for r in await tools.search(""))
        assert (await tools.describe(excluded))["error"] == "not_found"
        assert (await tools.invoke(excluded, {}))["error"] == "not_found"


# --- N4: инъекция через path-параметры ----------------------------------------


@pytest.mark.parametrize(
    ("value", "encoded"),
    [
        ("../admin", "..%2Fadmin"),
        ("123?x=1", "123%3Fx%3D1"),
        ("a#b", "a%23b"),
        ("a b", "a%20b"),
    ],
)
async def test_n4_path_param_encoded(
    fixture_spec: dict[str, Any], value: str, encoded: str
) -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=BASE_URL)
    mcp = FastMCP("n4")
    tools = register_meta_tools(mcp, operations=build_index(fixture_spec), client=client)
    await tools.invoke("getUser", {"userId": value})
    url = captured[0].url
    # raw_path — то, что реально уходит в сокет (percent-encoding сохранён);
    # url.path httpx декодирует, поэтому проверяем именно raw_path.
    assert url.raw_path == f"/users/{encoded}".encode()
    assert url.query == b""  # инъекция ?x=1 не стала query
    assert url.fragment == ""  # инъекция #b не стала fragment


async def test_n4_unresolved_placeholder_rejected() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {
            "/a/{x}/b/{y}": {
                "get": {
                    "operationId": "twoParams",
                    "parameters": [
                        {"name": "x", "in": "path", "required": True, "schema": {"type": "string"}},
                        # y намеренно не объявлен в parameters: плейсхолдер {y} остаётся
                        # неразрешённым (объявленный, но не переданный — missing_path_params).
                    ],
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    mcp = FastMCP("n4-placeholder")
    tools = register_meta_tools(mcp, operations=build_index(spec), client=client)
    result = await tools.invoke("twoParams", {"x": "1"})  # y не передан
    assert result["error"] == "unresolved_path_params"
    assert captured == []


# --- N5: атомарный TTL (Lua EVAL) + no-retry записи ------------------------------


class _LuaFake:
    """Заглушка RespClient.eval: семантика Lua-скрипта rate limiter'а.

    FIX(N5): лимитер исполняет INCR + условный EXPIRE единым EVAL — заглушка
    воспроизводит скрипт: инкремент счётчика, TTL только при первом INCR
    (count == 1), поэтому ключ не остаётся «вечным» даже при обрыве соединения
    посреди операции.
    """

    def __init__(self) -> None:
        self.counters: dict[str, int] = {}
        self.ttls: dict[str, int] = {}
        self.eval_calls: list[tuple[int, str, int]] = []

    async def eval(self, script: str, numkeys: int, *args: object) -> int:
        assert numkeys == 1
        key = str(args[0])
        ttl = int(args[1])  # type: ignore[call-overload]
        self.eval_calls.append((numkeys, key, ttl))
        count = self.counters.get(key, 0) + 1
        self.counters[key] = count
        if count == 1:
            self.ttls[key] = ttl  # EXPIRE только при первом INCR — TTL с создания
        return count


async def test_n5_lua_script_sets_ttl_at_key_creation() -> None:
    """INCR+EXPIRE одним EVAL: между командами нет точки обрыва соединения.

    Прежняя схема (SET NX + INCR) оставляла ключ без TTL при обрыве между двумя
    командами; теперь скрипт создаёт ключ и ставит EXPIRE единым сообщением —
    TTL гарантирован с момента создания независимо от состояния соединения.
    """
    fake = _LuaFake()
    limiter = RedisRateLimiter(client=fake)
    decision = await limiter.allow("k", limit=5, window_seconds=60.0)
    assert decision.allowed is True
    numkeys, key, ttl = fake.eval_calls[0]
    assert numkeys == 1
    assert key.startswith("mcp-gw:rl:k:")  # префикс + subject + номер окна
    assert ttl == 61  # ceil(60) + 1 — запас на задержки/дрейф между репликами
    assert fake.ttls[key] == 61  # ключ не остался без TTL


async def test_n5_incr_lost_response_not_retried() -> None:
    """Потеря ответа на INCR → ConnectionError без повторной отправки."""
    commands: list[list[bytes]] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        line = await reader.readline()
        if not line:
            return
        count = int(line[1:].strip())
        args: list[bytes] = []
        for _ in range(count):
            header = await reader.readline()
            length = int(header[1:-2])
            payload = await reader.readexactly(length + 2)
            args.append(payload[:length])
        commands.append(args)
        writer.close()  # обрыв без ответа

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    assert srv.sockets
    port = srv.sockets[0].getsockname()[1]
    client = RespClient.from_url(f"redis://127.0.0.1:{port}/0")
    try:
        with pytest.raises(ConnectionError):
            await client.incr("counter")
        assert len(commands) == 1  # повторной отправки не было
        assert commands[0][0] == b"INCR"
    finally:
        await client.aclose()
        srv.close()
        await srv.wait_closed()


async def test_n5_eval_lost_response_not_retried() -> None:
    """EVAL, ушедший в сокет, не повторяется при обрыве соединения.

    INCR внутри скрипта не идемпотентен: слепой повтор удвоил бы счётчик окна
    (та же политика, что и INCR — EVAL вне _IDEMPOTENT_READ_COMMANDS).
    """
    commands: list[list[bytes]] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        line = await reader.readline()
        if not line:
            return
        count = int(line[1:].strip())
        args: list[bytes] = []
        for _ in range(count):
            header = await reader.readline()
            length = int(header[1:-2])
            payload = await reader.readexactly(length + 2)
            args.append(payload[:length])
        commands.append(args)
        writer.close()  # обрыв без ответа

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    assert srv.sockets
    port = srv.sockets[0].getsockname()[1]
    client = RespClient.from_url(f"redis://127.0.0.1:{port}/0")
    try:
        with pytest.raises(ConnectionError):
            await client.eval("return redis.call('INCR', KEYS[1])", 1, "counter")
        assert len(commands) == 1  # повторной отправки не было
        assert commands[0][0] == b"EVAL"
    finally:
        await client.aclose()
        srv.close()
        await srv.wait_closed()


# --- N6: падение Redis не валит gateway; лимитер по политике ------------------


class _DeadCache:
    async def get(self, key: str) -> str | None:
        raise ConnectionError("redis down")

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        raise ConnectionError("redis down")

    async def delete(self, key: str) -> None:
        raise ConnectionError("redis down")


async def test_n6_exchange_survives_cache_failure() -> None:
    def idp(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": "tok", "expires_in": 300})

    metrics = MetricsRegistry()
    client = TokenExchangeClient(
        token_url="https://idp.test/token",
        client_id="gw",
        client_secret="s",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(idp)),
        cache=_DeadCache(),
        metrics=metrics,
    )
    # FIX(N6): JWT с sub вместо «слепого» "subj" — иначе _cache_key → None
    # (cache bypass), мёртвый кэш ни разу не дёргается и метрики деградации
    # token_cache_errors_total{op=get/set} не инкрементируются.
    token = await client.get_service_token(MOCK_VALID_JWT, "aud", ["read"])
    assert token.access_token == "tok"  # обмен выполнен несмотря на сбой кэша
    assert metrics.snapshot()["counters"].get("token_cache_errors_total{op=get}") == 1
    assert metrics.snapshot()["counters"].get("token_cache_errors_total{op=set}") == 1


class _DeadBackend:
    async def allow(self, key: str, limit: int, window_seconds: float) -> Any:
        raise ConnectionError("redis down")


async def test_n6_limiter_fail_closed_raises() -> None:
    limiter = RateLimiter(backend=_DeadBackend(), on_error="fail_closed")
    with pytest.raises(RateLimitBackendError):
        await limiter.check("agent-1")


async def test_n6_limiter_fail_open_allows_with_metric() -> None:
    metrics = MetricsRegistry()
    limiter = RateLimiter(backend=_DeadBackend(), on_error="fail_open", metrics=metrics)
    result = await limiter.check("agent-1")
    assert result.allowed is True
    assert metrics.snapshot()["counters"]["rate_limit_backend_errors_total"] == 1


# --- N7: все созданные клиенты закрываются при shutdown -----------------------


async def test_n7_cleanup_closes_service_and_internal_clients(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[int] = []
    orig = httpx.AsyncClient.aclose

    async def rec(self: httpx.AsyncClient) -> None:
        closed.append(id(self))
        await orig(self)

    monkeypatch.setattr(httpx.AsyncClient, "aclose", rec)
    orders_spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Orders", "version": "1"},
        "paths": {
            "/orders": {
                "get": {
                    "operationId": "list_orders",
                    "tags": ["agent"],
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    policy = ServicePolicy(name="orders", base_url="http://orders.test", audience="orders-api")
    cleanup: list[Any] = []
    # FIX(async-spec): create_server — корутина (async mount_services).
    await server.create_server(
        spec=orders_spec,
        services=[policy],
        service_specs={"orders": orders_spec},
        settings=_settings(),
        cleanup=cleanup,
    )
    assert len(cleanup) >= 2  # внутренний legacy-клиент + per-service клиент
    for close in cleanup:
        await close()
    assert len(closed) == len(cleanup)


def test_n7_lifespan_shutdown_closes_clients(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_OPENAPI_SPEC_PATH", str(SPEC_PATH))
    monkeypatch.setenv("MCP_DEV_MODE", "true")
    get_settings.cache_clear()
    closed: list[int] = []
    orig = httpx.AsyncClient.aclose

    async def rec(self: httpx.AsyncClient) -> None:
        closed.append(id(self))
        await orig(self)

    monkeypatch.setattr(httpx.AsyncClient, "aclose", rec)
    app = server.create_app()
    with TestClient(app):
        pass  # startup + shutdown
    assert closed  # внутренний клиент закрыт при остановке


# --- N8: services_ready по факту монтирования ---------------------------------


def test_n8_all_service_specs_broken_not_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    services_yaml = tmp_path / "services.yaml"
    services_yaml.write_text(
        "services:\n"
        "  - name: orders\n"
        "    base_url: http://orders.test\n"
        "    audience: orders-api\n"
        "    spec_path: /nonexistent/orders.yaml\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("MCP_SERVICES_CONFIG_PATH", str(services_yaml))
    monkeypatch.setenv("MCP_DEV_MODE", "true")
    monkeypatch.delenv("MCP_OPENAPI_SPEC_PATH", raising=False)
    monkeypatch.delenv("MCP_OPENAPI_SPEC_URL", raising=False)
    get_settings.cache_clear()
    response = TestClient(server.create_app()).get("/ready")
    assert response.status_code == 503
    assert response.json()["status"] == "not_ready"


# --- N9: ротация JWKS + защита от шторма kid ----------------------------------


async def test_n9_rotation_new_kid_picked_up(
    jwks: dict[str, Any],
    rsa_keypair: Any,
    other_rsa_keypair: Any,
) -> None:
    numbers = other_rsa_keypair.public_key().public_numbers()
    rotated_jwk = {
        "kty": "RSA",
        "kid": "rotated-key",
        "use": "sig",
        "alg": "RS256",
        "n": _b64url(numbers.n),
        "e": _b64url(numbers.e),
    }
    state = {"calls": 0}

    async def fetch() -> dict[str, Any]:
        state["calls"] += 1
        if state["calls"] == 1:
            return jwks  # старый набор (test-key-1)
        return {"keys": [*jwks["keys"], rotated_jwk]}

    provider = GatewayAuthProvider(
        jwks_fetcher=fetch, audience="mcp-gateway", issuer_url="https://idp.test"
    )
    token = pyjwt.encode(
        {
            "iss": "https://idp.test",
            "aud": "mcp-gateway",
            "sub": "user-42",
            "exp": int(time.time()) + 300,
        },
        other_rsa_keypair,
        algorithm="RS256",
        headers={"kid": "rotated-key"},
    )
    verified = await provider.verify_token(token)
    assert verified is not None  # новый kid подхвачен принудительным refresh
    assert state["calls"] >= 2


async def test_n9_kid_storm_rate_limited() -> None:
    calls = {"n": 0}

    async def fetch() -> dict[str, Any]:
        calls["n"] += 1
        return {"keys": []}

    cache = JwksCache(fetch, ttl_seconds=300.0)
    assert await cache.force_refresh() is True
    # Шторм принудительных обновлений подряд — IdP не дёргается чаще интервала.
    for _ in range(20):
        assert await cache.force_refresh() is False
    assert calls["n"] == 1


# --- N10: кап ошибок + лимит тела ---------------------------------------------


async def test_n10_large_success_body_truncated(fixture_spec: dict[str, Any]) -> None:
    big = b"x" * 10_000_000
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=big)),
        base_url=BASE_URL,
    )
    mcp = FastMCP("n10")
    tools = register_meta_tools(mcp, operations=build_index(fixture_spec), client=client)
    result = await tools.invoke("listUsers", {})
    shaped = result["result"]
    assert shaped["truncated"] is True
    assert len(shaped["content"]) <= 16000  # не 10 МБ


async def test_n10_large_error_body_capped(fixture_spec: dict[str, Any]) -> None:
    big = b"y" * 10_000_000
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(500, content=big)),
        base_url=BASE_URL,
    )
    mcp = FastMCP("n10-err")
    tools = register_meta_tools(mcp, operations=build_index(fixture_spec), client=client)
    result = await tools.invoke("listUsers", {})
    assert result["error"] == "upstream_error"
    assert result["truncated"] is True
    assert len(json.dumps(result, ensure_ascii=False)) < 100_000  # не 10 МБ


def test_n10_error_detail_capped() -> None:
    err = format_http_error(422, body=json.dumps({"detail": "z" * 100_000}), max_chars=16000)
    assert err["truncated"] is True
    assert len(err["server_detail"]) <= 16000 // 4


# --- N11: AUTH с username (Redis ACL) -----------------------------------------


def test_n11_endpoint_parses_username() -> None:
    ep = RedisEndpoint.from_url("redis://alice:s3cret@cache.internal:6379/0")
    assert ep.username == "alice"
    assert ep.password == "s3cret"


async def test_n11_two_arg_auth(caplog: pytest.LogCaptureFixture) -> None:
    commands: list[list[bytes]] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                line = await reader.readline()
                if not line:
                    return
                count = int(line[1:].strip())
                args: list[bytes] = []
                for _ in range(count):
                    header = await reader.readline()
                    length = int(header[1:-2])
                    payload = await reader.readexactly(length + 2)
                    args.append(payload[:length])
                commands.append(args)
                name = args[0].upper()
                if name == b"AUTH":
                    writer.write(b"+OK\r\n")
                elif name == b"PING":
                    writer.write(b"+PONG\r\n")
                else:
                    writer.write(b"-ERR unknown\r\n")
                await writer.drain()
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            # Python 3.12: Server.wait_closed() ждёт закрытия ВСЕХ клиентских
            # транспортов — без server-side close handler оставляет соединение
            # полуоткрытым, и wait_closed зависает (регрессия CPython gh-104344).
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    assert srv.sockets
    port = srv.sockets[0].getsockname()[1]
    client = RespClient.from_url(f"redis://alice:s3cret-fixture@127.0.0.1:{port}/0")
    try:
        with caplog.at_level(logging.DEBUG, logger="mcp_gateway.resp_client"):
            assert await client.ping() is True
        assert commands[0] == [b"AUTH", b"alice", b"s3cret-fixture"]  # двухаргументный AUTH
        assert "s3cret-fixture" not in caplog.text  # credentials не логируются
    finally:
        await client.aclose()
        srv.close()
        await srv.wait_closed()


# --- N12: валидация политик ---------------------------------------------------


@pytest.mark.parametrize(
    ("field_line", "match"),
    [
        ("timeout: 0", "timeout"),
        ("timeout: -1", "timeout"),
        ("max_retries: -1", "max_retries"),
        ("cb_failure_threshold: 0", "cb_failure_threshold"),
        ("cb_recovery_seconds: 0", "cb_recovery_seconds"),
        ("rate_limit_per_minute: 0", "rate_limit_per_minute"),
    ],
)
def test_n12_invalid_numeric_values_rejected(tmp_path: Path, field_line: str, match: str) -> None:
    path = tmp_path / "services.yaml"
    path.write_text(
        "services:\n"
        "  - name: orders\n"
        "    base_url: http://orders.test\n"
        "    audience: orders-api\n"
        f"    {field_line}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=match):
        load_service_policies(str(path))


@pytest.mark.parametrize("bad_url", ["ftp://orders.test", "orders.test", "unix:///tmp/s"])
def test_n12_invalid_base_url_rejected(tmp_path: Path, bad_url: str) -> None:
    path = tmp_path / "services.yaml"
    path.write_text(
        f"services:\n  - name: orders\n    base_url: {bad_url}\n    audience: orders-api\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="base_url"):
        load_service_policies(str(path))


@pytest.mark.parametrize("bad_name", ["bad/name", "bad name", "..bad", "-lead"])
def test_n12_invalid_name_rejected(tmp_path: Path, bad_name: str) -> None:
    path = tmp_path / "services.yaml"
    path.write_text(
        f"services:\n  - name: '{bad_name}'\n    base_url: http://x.test\n    audience: a\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="имя"):
        load_service_policies(str(path))


# --- N13: page_limit без границ -----------------------------------------------


def test_n13_clamp_util() -> None:
    assert clamp(0, 1, 100) == 1
    assert clamp(200, 1, 100) == 100
    assert clamp(-5, 1, 100) == 1


async def test_n13_page_limit_clamped(fixture_spec: dict[str, Any]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[{"id": str(i)} for i in range(150)])

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=BASE_URL)
    mcp = FastMCP("n13")
    tools = register_meta_tools(mcp, operations=build_index(fixture_spec), client=client)
    # 0 → кламп до 1 (не подменяется дефолтом через `or`).
    assert len((await tools.invoke("listUsers", {}, page_limit=0))["result"]["items"]) == 1
    # 1000 → кламп до 100.
    assert len((await tools.invoke("listUsers", {}, page_limit=1000))["result"]["items"]) == 100
    # None → дефолтный limit (20).
    assert len((await tools.invoke("listUsers", {}, page_limit=None))["result"]["items"]) == 20


# --- N14: warning при backend=redis без TLS -----------------------------------


def test_n14_redis_without_tls_warns(caplog: pytest.LogCaptureFixture) -> None:
    settings = _settings(rate_limit_backend="redis", redis_url="redis://cache.internal:6379/0")
    with caplog.at_level(logging.WARNING, logger="mcp_gateway.backends"):
        warn_if_redis_insecure(settings)
    assert "TLS" in caplog.text or "rediss" in caplog.text


def test_n14_rediss_no_warning(caplog: pytest.LogCaptureFixture) -> None:
    settings = _settings(rate_limit_backend="redis", redis_url="rediss://cache.internal:6379/0")
    with caplog.at_level(logging.WARNING, logger="mcp_gateway.backends"):
        warn_if_redis_insecure(settings)
    assert caplog.text == ""


def test_n14_baseline_no_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="mcp_gateway.backends"):
        warn_if_redis_insecure(_settings())
    assert caplog.text == ""


# --- N15: 429 retryable + Retry-After HTTP-date --------------------------------


async def test_n15_429_is_retryable() -> None:
    def idp(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"error": "throttled"})

    client = TokenExchangeClient(
        token_url="https://idp.test/token",
        client_id="gw",
        client_secret="s",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(idp)),
    )
    with pytest.raises(RetryableTokenExchangeError):
        await client.get_service_token("subj", "aud", ["read"])


def test_n15_retry_after_http_date() -> None:
    from email.utils import formatdate

    future = formatdate(time.time() + 120, usegmt=True)
    err = format_http_error(503, headers={"Retry-After": future})
    assert err["retry_after_seconds"] is not None
    assert 110 <= err["retry_after_seconds"] <= 120
    # Невалидная дата → None.
    assert (
        format_http_error(503, headers={"Retry-After": "not-a-date"})["retry_after_seconds"] is None
    )


# --- N16: некорректный ответ IdP ----------------------------------------------


@pytest.mark.parametrize(
    "response_kwargs",
    [
        {"json": [1, 2, 3]},  # не-dict payload
        {"json": {"access_token": "t", "expires_in": "abc"}},  # нечисловой expires_in
        {"text": "not json at all"},  # не-JSON
    ],
)
async def test_n16_malformed_idp_response(response_kwargs: dict[str, Any]) -> None:
    def idp(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, **response_kwargs)

    client = TokenExchangeClient(
        token_url="https://idp.test/token",
        client_id="gw",
        client_secret="s",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(idp)),
    )
    with pytest.raises(TokenExchangeError, match="некорректный ответ"):
        await client.get_service_token("subj", "aud", ["read"])


# --- N17: параллельные /ready не дублируют пробы ------------------------------


async def test_n17_parallel_ready_single_probe() -> None:
    from mcp_gateway.health import get_health_router

    calls = {"n": 0}

    async def probe() -> None:
        calls["n"] += 1
        await asyncio.sleep(0.05)

    app = FastAPI()
    app.include_router(
        get_health_router(spec_ready=lambda: True, jwks_probe=probe, checks_cache_ttl=60.0)
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        responses = await asyncio.gather(*(client.get("/ready") for _ in range(8)))
    assert all(r.status_code == 200 for r in responses)
    assert calls["n"] == 1  # пробы не запустились одновременно/повторно


# --- N18: hint добавляется до проверки капа -----------------------------------


def test_n18_hint_included_before_cap() -> None:
    payload = [{"id": str(i), "name": f"user-{i}"} for i in range(30)]
    full = shape_payload(payload, limit=5, max_chars=10**9)
    assert "hint" in full
    with_hint = len(json.dumps(full, ensure_ascii=False))
    no_hint = len(json.dumps(payload[:5], ensure_ascii=False))
    # Кап между длиной без hint и с hint: после фикса hint учтён → кап срабатывает.
    mid = (no_hint + with_hint) // 2
    result = shape_payload(payload, limit=5, max_chars=mid)
    assert "content" in result and result["truncated"] is True


# --- N19: auth + JWKS без issuer → fail fast ----------------------------------


def test_n19_jwks_without_issuer_fail_fast() -> None:
    with pytest.raises(ValidationError, match="ISSUER"):
        Settings(  # type: ignore[call-arg]
            _env_file=None,
            auth_enabled=True,
            oidc_jwks_url="https://idp.test/certs",
            oidc_issuer_url=None,
        )


def test_n19_jwks_with_issuer_ok() -> None:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        auth_enabled=True,
        oidc_jwks_url="https://idp.test/certs",
        oidc_issuer_url="https://idp.test",
    )
    assert settings.oidc_issuer_url == "https://idp.test"


# --- N20: лимит размера спеки -------------------------------------------------


async def test_n20_oversized_file_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    # FIX(async-spec): load_spec — корутина (httpx.AsyncClient).
    monkeypatch.setattr("mcp_gateway.spec_loader.MAX_SPEC_BYTES", 10)
    settings = _settings(openapi_spec_path=str(SPEC_PATH))
    with pytest.raises(ValueError, match="слишком большая"):
        await load_spec(settings)


async def test_n20_oversized_url_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    # FIX(async-spec): патчим AsyncClient вместо httpx.get — загрузка стала async.
    monkeypatch.setattr("mcp_gateway.spec_loader.MAX_SPEC_BYTES", 10)

    class FakeResponse:
        content = b"x" * 100
        text = "x" * 100

        def raise_for_status(self) -> None:
            return None

    class FakeAsyncClient:
        async def __aenter__(self) -> "FakeAsyncClient":  # noqa: PYI034
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str) -> FakeResponse:
            return FakeResponse()

    monkeypatch.setattr(
        "mcp_gateway.spec_loader.httpx.AsyncClient", lambda **kwargs: FakeAsyncClient()
    )
    settings = _settings(openapi_spec_url="http://spec.internal/openapi.json")
    with pytest.raises(ValueError, match="слишком большая"):
        await load_spec(settings)
