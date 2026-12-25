"""Совместимость с mcp-gateway: квоты, аннотации readOnlyHint, audience по умолчанию."""

from typing import Any

import pytest

from mcp_gateway import services_server
from mcp_gateway.config import Settings
from mcp_gateway.downstream import resolve_caller_key
from mcp_gateway.service_policy import ServicePolicy


class _Access:
    def __init__(self, client_id: str, sub: str | None = None) -> None:
        self.client_id = client_id
        self.claims: dict[str, Any] = {"sub": sub} if sub else {}


def test_users_behind_one_client_have_separate_buckets() -> None:
    alice = resolve_caller_key(_Access("mcp-gateway", "alice"))
    bob = resolve_caller_key(_Access("mcp-gateway", "bob"))

    assert alice != bob
    assert alice == resolve_caller_key(_Access("mcp-gateway", "alice"))
    assert resolve_caller_key(_Access("agent", "agent")) == "agent"
    # client_id не может подделать ключ пары
    assert alice is not None
    assert resolve_caller_key(_Access(alice)) != alice


async def test_only_get_tools_are_marked_read_only() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {"title": "t", "version": "1"},
        "paths": {
            "/items": {
                method: {
                    "operationId": f"{method}_items",
                    "tags": ["agent"],
                    "responses": {"200": {"description": "ok"}},
                }
                for method in ("get", "post")
            }
        },
    }
    policy = ServicePolicy(name="shop", base_url="http://shop.test", audience="api://shop")
    server = services_server.create_service_server(policy, spec=spec)

    hints = {
        tool.name: bool(tool.annotations and tool.annotations.readOnlyHint)
        for tool in await server.list_tools()
    }

    assert hints == {"shop_get_items": True, "shop_post_items": False}


def test_default_audience_differs_from_the_gateway(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_RESOURCE_AUDIENCE", raising=False)

    assert Settings.model_fields["resource_audience"].default == "mcp-server"
