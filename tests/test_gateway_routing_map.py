"""Тесты компактной выдачи search_operations и внутреннего get_gateway_routing_map.

Покрывают FIX(compact-search) и FIX(gateway-routing-map):
  * корректность маппинга {tool_name -> endpoint_path};
  * тег gateway-internal на инструменте (фильтр для LLM / выборка шлюзом);
  * search_operations не читает диск — только индекс в памяти;
  * негативный сценарий поиска без исключений.
"""

import builtins
from typing import Any

import httpx
import pytest
from fastmcp import FastMCP

from mcp_gateway.index import OperationInfo, build_index
from mcp_gateway.meta_tools import (
    GATEWAY_INTERNAL_TAG,
    MetaTools,
    build_gateway_routing_map,
    register_meta_tools,
)


def _make_tools(fixture_spec: dict[str, Any]) -> tuple[MetaTools, FastMCP]:
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=[]))
    )
    mcp = FastMCP("routing-test")
    tools = register_meta_tools(mcp, operations=build_index(fixture_spec), client=client)
    return tools, mcp


# --- get_gateway_routing_map -------------------------------------------------


def test_routing_map_maps_tool_names_to_paths(fixture_spec: dict[str, Any]) -> None:
    """Детерминированный маппинг tool_name → endpoint_path по индексу спеки."""
    routing = build_gateway_routing_map(build_index(fixture_spec))
    assert routing == {
        "listUsers": "/users",
        "createUser": "/users",
        "getUser": "/users/{userId}",
        "searchOrders": "/orders/search",
        "getReportSummary": "/reports/summary",
    }


def test_routing_map_excludes_service_paths(fixture_spec: dict[str, Any]) -> None:
    """Служебные пути и DELETE не попадают в таблицу (единый фильтр с route maps)."""
    routing = build_gateway_routing_map(build_index(fixture_spec))
    assert set(routing.values()) == {
        "/users",
        "/users/{userId}",
        "/orders/search",
        "/reports/summary",
    }
    # getMetrics (/internal), rebuildIndex (/admin), healthCheck (/health),
    # deleteUser (DELETE) — ни имён, ни их путей в словаре нет.
    for excluded in ("getMetrics", "rebuildIndex", "healthCheck", "deleteUser"):
        assert excluded not in routing


def test_routing_map_duplicate_operation_id_first_wins() -> None:
    """Дубли operationId: побеждает первая операция (семантика describe/invoke)."""
    operations = [
        OperationInfo(operation_id="dup", method="GET", path="/first"),
        OperationInfo(operation_id="dup", method="POST", path="/second"),
    ]
    assert build_gateway_routing_map(operations) == {"dup": "/first"}


async def test_routing_map_tool_registered_with_gateway_tag(
    fixture_spec: dict[str, Any],
) -> None:
    """Инструмент зарегистрирован и помечен тегом gateway-internal (фильтр шлюза)."""
    tools, mcp = _make_tools(fixture_spec)
    registered = await mcp.get_tools()
    tool = registered["get_gateway_routing_map"]
    assert GATEWAY_INTERNAL_TAG in tool.tags
    # Вызов инструмента == чистая функция по тому же индексу.
    result = await tools.routing_map()
    assert result == build_gateway_routing_map(build_index(fixture_spec))
    assert all(isinstance(path, str) and path.startswith("/") for path in result.values())


# --- FIX(compact-search): только память + негативный сценарий -----------------


async def test_search_operations_never_touches_disk(
    fixture_spec: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Поиск идёт исключительно по индексу в памяти — open() не вызывается.

    Индекс строится до патча (как при старте сервера); во время самого поиска
    любой дисковый read должен быть виден как AssertionError.
    """
    tools, _ = _make_tools(fixture_spec)

    def no_disk(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("search_operations прочитал диск вместо индекса в памяти")

    monkeypatch.setattr(builtins, "open", no_disk)
    results = await tools.search("user")
    assert results
    assert set(results[0]) == {"tool_name", "description", "required_params"}


async def test_search_unknown_keyword_returns_message_not_error(
    fixture_spec: dict[str, Any],
) -> None:
    """Негативный сценарий: несуществующее ключевое слово → сообщение о
    пустом результате со списком категорий (без исключения и без []/ошибки)."""
    tools, _ = _make_tools(fixture_spec)
    results = await tools.search("квантовый-фибоначчи-в-космосе")
    assert isinstance(results, list) and len(results) == 1
    entry = results[0]
    assert "tool_name" not in entry  # это не компактная запись, а подсказка
    message = entry["message"]
    assert message.startswith("Операции не найдены.")
    assert "Доступные категории: [agent, orders, users]." in message
    assert message.endswith("Уточните запрос.")
