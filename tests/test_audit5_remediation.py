"""Тесты исправлений пятого аудита."""

import base64
import contextlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastmcp import Client, FastMCP

from mcp_gateway.preprocess import preprocess_spec
from mcp_gateway.spec_loader import parse_spec
from mcp_gateway.token_exchange import _cache_key

ROOT = Path(__file__).resolve().parents[1]


def _spec() -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {
            "/x": {
                "parameters": [
                    {"name": "X-Gateway-Flag", "in": "header", "schema": {"type": "string"}}
                ],
                "get": {
                    "operationId": "getx",
                    "parameters": [
                        {"name": "X-User-Id", "in": "header", "schema": {"type": "string"}},
                        {"name": "X-Forwarded-For", "in": "header", "schema": {"type": "string"}},
                        {"name": "Authorization", "in": "header", "schema": {"type": "string"}},
                        {"name": "X-Custom", "in": "header", "schema": {"type": "string"}},
                        {"name": "X-Secret", "in": "header", "schema": {"type": "string"}},
                        {"$ref": "#/components/parameters/Evil"},
                        {"name": "q", "in": "query", "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "ok"}},
                },
            }
        },
        "components": {
            "parameters": {
                "Evil": {
                    "name": "Proxy-Authorization",
                    "in": "header",
                    "schema": {"type": "string"},
                }
            }
        },
    }


def _names(spec: dict[str, Any]) -> set[str]:
    op = spec["paths"]["/x"]["get"]
    names = {p.get("name") or p.get("$ref") for p in op["parameters"]}
    names |= {p["name"] for p in spec["paths"]["/x"]["parameters"]}
    return {str(n) for n in names}


def test_preprocess_strips_forbidden_header_params() -> None:
    names = _names(preprocess_spec(_spec(), forbidden_headers=["x-secret"]))
    assert names == {"X-Custom", "q"}


def test_preprocess_keeps_input_untouched() -> None:
    spec = _spec()
    preprocess_spec(spec)
    assert "X-User-Id" in _names(spec)


async def test_generated_tool_does_not_accept_or_send_forbidden_headers() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={})

    client = httpx.AsyncClient(base_url="http://s.test", transport=httpx.MockTransport(handler))
    mcp = FastMCP.from_openapi(openapi_spec=preprocess_spec(_spec()), client=client)
    async with Client(mcp) as cl:
        tool = (await cl.list_tools())[0]
        props = set(tool.inputSchema.get("properties", {}))
        assert "X-User-Id" not in props and "X-Forwarded-For" not in props
        assert "Authorization" not in props
        assert "X-Custom" in props
        with contextlib.suppress(Exception):  # лишние аргументы могут быть отвергнуты
            await cl.call_tool("getx", {"X-User-Id": "admin", "X-Forwarded-For": "1.2.3.4"})
    assert all("x-user-id" not in r.headers and "x-forwarded-for" not in r.headers for r in seen)


@pytest.mark.parametrize("name", ["a.json", "a.yaml", ""])
def test_deep_nesting_is_value_error(name: str) -> None:
    raw = "[" * 200000 + "]" * 200000
    with pytest.raises(ValueError):
        parse_spec(raw, name=name)


def _jwt(payload: dict[str, Any]) -> str:
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"h.{body}.s"


def test_cache_key_differs_by_azp_and_scope() -> None:
    base = {"sub": "u1"}
    a = _cache_key(_jwt({**base, "azp": "c1", "scope": "read"}), "aud", ["s"])
    b = _cache_key(_jwt({**base, "azp": "c2", "scope": "read"}), "aud", ["s"])
    c = _cache_key(_jwt({**base, "azp": "c1", "scope": "read write"}), "aud", ["s"])
    assert len({a, b, c}) == 3


def test_cache_key_stable_across_rotation() -> None:
    a = _cache_key(_jwt({"sub": "u1", "azp": "c1", "scope": "b a", "jti": "1"}), "aud", ["s"])
    b = _cache_key(_jwt({"sub": "u1", "azp": "c1", "scope": "a b", "jti": "2"}), "aud", ["s"])
    assert a == b and a is not None


def test_manifests_disable_sa_token() -> None:
    for rel in (
        "deploy/k8s/03-deployment.yaml",
        "deploy/helm/mcp-server/templates/deployment.yaml",
    ):
        assert "automountServiceAccountToken: false" in (ROOT / rel).read_text()


def test_ci_permissions_and_pinned_actions() -> None:
    import re

    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    assert re.search(r"^permissions:\n  contents: read", ci, re.MULTILINE)
    for wf in (ROOT / ".github/workflows").glob("*.yml"):
        for ref in re.findall(r"uses:\s*\S+@(\S+)", wf.read_text()):
            assert re.fullmatch(r"[0-9a-f]{40}", ref), (wf.name, ref)
