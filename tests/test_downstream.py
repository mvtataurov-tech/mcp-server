"""make_service_client: Bearer от имени пользователя + scopes по методу."""

import time
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

from mcp_gateway import downstream
from mcp_gateway.downstream import (
    RateLimitedError,
    UnidentifiableCallerError,
    make_service_client,
)
from mcp_gateway.ratelimit import RateLimiter
from mcp_gateway.service_policy import ServicePolicy
from mcp_gateway.token_exchange import ServiceToken


@dataclass
class FakeAccess:
    """Дакл-тип AccessToken из fastmcp-контекста."""

    token: str = "user-token"
    client_id: str = "agent-1"
    scopes: list[str] = field(default_factory=lambda: ["mcp.invoke"])
    claims: dict[str, Any] = field(default_factory=dict)


class StubExchange:
    """Записывает вызовы обмена и отдаёт предсказуемый токен."""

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


def _policy() -> ServicePolicy:
    return ServicePolicy(
        name="orders",
        base_url="http://orders.test",
        audience="orders-api",
        scopes_read=("orders.read",),
        scopes_write=("orders.write", "orders.refund"),
    )


def _mock_client(
    exchange: StubExchange,
    monkeypatch: pytest.MonkeyPatch,
    captured: list[httpx.Request],
    **client_kwargs: Any,
) -> httpx.AsyncClient:
    """Клиент с MockTransport; auth-hook не трогаем (он и тестируется)."""

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(downstream, "_current_access_token", lambda: FakeAccess())
    client = make_service_client(_policy(), exchange, **client_kwargs)  # type: ignore[arg-type]
    client._transport = httpx.MockTransport(handler)
    return client


async def test_get_uses_read_scopes_and_user_token(monkeypatch: pytest.MonkeyPatch) -> None:
    exchange = StubExchange()
    captured: list[httpx.Request] = []
    client = _mock_client(exchange, monkeypatch, captured)
    await client.get("/orders/1")

    assert captured[0].headers["Authorization"] == "Bearer svc-token"
    subject, audience, scopes = exchange.calls[0]
    assert subject == "user-token"  # от имени пользователя, не общий токен
    assert audience == "orders-api"  # правильная audience сервиса
    assert scopes == ("orders.read",)  # GET → read scopes


async def test_post_uses_write_scopes(monkeypatch: pytest.MonkeyPatch) -> None:
    exchange = StubExchange()
    captured: list[httpx.Request] = []
    client = _mock_client(exchange, monkeypatch, captured)
    await client.post("/orders", json={})

    _, _, scopes = exchange.calls[0]
    assert scopes == ("orders.write", "orders.refund")


async def test_passthrough_without_auth_context(monkeypatch: pytest.MonkeyPatch) -> None:
    """Вне MCP-контекста (dev-mode) запрос идёт без Authorization."""
    exchange = StubExchange()
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(downstream, "_current_access_token", lambda: None)
    client = make_service_client(_policy(), exchange)  # type: ignore[arg-type]
    client._transport = httpx.MockTransport(handler)
    await client.get("/orders/1")

    assert len(captured) == 1
    assert "Authorization" not in captured[0].headers
    assert exchange.calls == []


async def test_rate_limit_blocks_second_call(monkeypatch: pytest.MonkeyPatch) -> None:
    exchange = StubExchange()
    limiter = RateLimiter(limit=1, window_seconds=60.0)
    captured: list[httpx.Request] = []
    client = _mock_client(exchange, monkeypatch, captured, rate_limiter=limiter)

    await client.get("/orders/1")
    with pytest.raises(RateLimitedError):
        await client.get("/orders/2")


async def test_no_context_no_ip_with_limiter_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """FIX(edge-1.2): без identity и без IP проверка лимита не пропускается."""
    monkeypatch.setattr(downstream, "_current_access_token", lambda: None)
    monkeypatch.setattr(downstream, "get_current_client_ip", lambda: None)
    client = make_service_client(
        _policy(),
        StubExchange(),  # type: ignore[arg-type]
        rate_limiter=RateLimiter(limit=5),
    )

    with pytest.raises(UnidentifiableCallerError):
        await client.get("/orders/1")
