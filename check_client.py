import asyncio

from fastmcp import Client


async def main() -> None:
    async with Client("http://localhost:8080/mcp") as c:
        names = sorted(t.name for t in await c.list_tools())
        print("Инструменты:", names)

        expected_tools = {"listUsers", "searchOrders"}  # теги agent
        expected_meta = {
            "search_operations",
            "describe_operation",
            "invoke_operation",
            # Внутренний инструмент таблицы маршрутизации (тег gateway-internal);
            # mcp-gateway фильтрует его по тегу при list_tools.
            "get_gateway_routing_map",
        }
        excluded = {
            "deleteUser",
            "getMetrics",
            "rebuildIndex",
            "healthCheck",
            "createUser",
            "getUser",
            "getReportSummary",
        }

        assert expected_tools <= set(names), f"нет прямых инструментов: {expected_tools - set(names)}"
        assert expected_meta <= set(names), f"нет meta-tools: {expected_meta - set(names)}"
        leaked = excluded & set(names)
        assert not leaked, f"route maps протекли: {leaked}"
        print("ROUTE MAPS OK")


asyncio.run(main())
