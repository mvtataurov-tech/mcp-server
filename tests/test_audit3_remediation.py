"""Тесты исправлений третьего аудита (FIX(audit3-N))."""

import asyncio
import logging
import time
from collections.abc import Iterator
from typing import Any

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mcp_gateway import resilience
from mcp_gateway.auth import (
    AuthRateLimitedError,
    AuthUnavailableError,
    GatewayAuthProvider,
    JwksCache,
)
from mcp_gateway.config import Settings, get_settings
from mcp_gateway.downstream import reset_current_client_ip, set_current_client_ip
from mcp_gateway.health import get_health_router
from mcp_gateway.resilience import (
    BreakerAsyncClient,
    CircuitBreaker,
    CircuitBreakerRegistry,
    CircuitOpenError,
)
from mcp_gateway.server import _validate_startup_config
from mcp_gateway.service_policy import ServicePolicy

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_JWK: dict[str, Any] = jwt.algorithms.RSAAlgorithm.to_jwk(_KEY.public_key(), as_dict=True)
_JWK["kid"] = "a"


def _token(kid: str | None = "a", **claims: Any) -> str:
    payload = {"exp": time.time() + 60, "aud": "x", "iss": "i", "sub": "u", **claims}
    headers = {"kid": kid} if kid else {}
    return jwt.encode(payload, _KEY, algorithm="RS256", headers=headers)


async def _fetch_ok() -> dict[str, Any]:
    return {"keys": [_JWK]}


def _provider(**kw: Any) -> GatewayAuthProvider:
    kw.setdefault("jwks_fetcher", _fetch_ok)
    return GatewayAuthProvider(audience="x", issuer_url="i", **kw)


@pytest.fixture(autouse=True)
def _reset_statuses(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("MCP_DEV_MODE", "true")
    monkeypatch.setenv("MCP_AUTH_ENABLED", "false")
    get_settings.cache_clear()
    yield


# --- audit3-1: лимит не блокирует валидные токены ------------------------------------


async def test_valid_token_passes_when_ip_is_blocked() -> None:
    provider = _provider(fail_limit=3, fail_window=60)
    ctx = set_current_client_ip("10.0.0.1")
    try:
        for _ in range(3):
            assert await provider.verify_token("garbage") is None
        assert await provider.verify_token(_token()) is not None  # валидный проходит
        with pytest.raises(AuthRateLimitedError):
            await provider.verify_token("garbage")  # невалидный — 429
    finally:
        reset_current_client_ip(ctx)


async def test_limiter_not_applied_without_known_ip() -> None:
    provider = _provider(fail_limit=2, fail_window=60)
    for _ in range(10):
        assert await provider.verify_token("garbage") is None  # нет общего ключа ip:unknown


async def test_other_ip_not_affected() -> None:
    provider = _provider(fail_limit=2, fail_window=60)
    ctx = set_current_client_ip("10.0.0.1")
    try:
        for _ in range(2):
            await provider.verify_token("garbage")
    finally:
        reset_current_client_ip(ctx)
    ctx = set_current_client_ip("10.0.0.2")
    try:
        assert await provider.verify_token("garbage") is None
    finally:
        reset_current_client_ip(ctx)


# --- audit3-2: только 502/503/504 — отказ ---------------------------------------------


@respx.mock
async def test_http_500_does_not_open_breaker_but_503_does() -> None:
    breaker = CircuitBreaker(name="s", failure_threshold=2, recovery_timeout=60)
    route = respx.get("http://s.test/x")
    async with BreakerAsyncClient(base_url="http://s.test", breaker=breaker) as client:
        route.mock(return_value=httpx.Response(500))
        for _ in range(5):
            assert (await client.get("/x")).status_code == 500
        assert breaker.state == "closed"
        route.mock(return_value=httpx.Response(503))
        # FIX(sliding-window): 500 учитываются в окне как успехи (сервис ответил);
        # после 5 успехов нужно 5 отказов, чтобы доля 503 достигла 50% (5/10).
        for _ in range(5):
            await client.get("/x")
        assert breaker.state == "open"
        with pytest.raises(CircuitOpenError):
            await client.get("/x")


@respx.mock
async def test_count_500_setting_restores_old_behavior() -> None:
    registry = CircuitBreakerRegistry(count_500=True)
    breaker = CircuitBreaker(name="s", failure_threshold=2, recovery_timeout=60)
    registry.register(breaker)
    respx.get("http://s.test/x").mock(return_value=httpx.Response(500))
    async with BreakerAsyncClient(base_url="http://s.test", breaker=breaker) as client:
        for _ in range(2):
            await client.get("/x")
    assert breaker.state == "open"
    assert Settings(_env_file=None, auth_enabled=False).cb_count_500 is False  # type: ignore[call-arg]


# --- audit3-3/7: /ready и имена breaker'ов ---------------------------------------------


def _ready_client(registry: CircuitBreakerRegistry, required: list[str] | None) -> TestClient:
    app = FastAPI()
    app.include_router(
        get_health_router(
            spec_ready=lambda: True,
            breaker_registry=registry,
            redis_client_provider=lambda: None,
            required_services=required,
        )
    )
    return TestClient(app)


async def _open(breaker: CircuitBreaker) -> None:
    async def boom() -> None:
        raise httpx.ConnectError("x")

    for _ in range(breaker._failure_threshold):
        with pytest.raises(httpx.ConnectError):
            await breaker.call(boom)


async def test_http_breaker_of_required_service_gives_503_optional_degraded() -> None:
    registry = CircuitBreakerRegistry()
    billing = CircuitBreaker(name="billing:http", failure_threshold=1, recovery_timeout=60)
    crm = CircuitBreaker(name="crm:http", failure_threshold=1, recovery_timeout=60)
    registry.register(billing)
    registry.register(crm)
    await _open(crm)
    client = _ready_client(registry, ["billing"])
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json()["degraded"] == ["crm:http"]
    client2 = _ready_client(registry, ["crm"])
    assert client2.get("/ready").status_code == 503


def test_breaker_names_are_distinct() -> None:
    from mcp_gateway.executor import DownstreamExecutor

    policy = ServicePolicy(name="svc", base_url="http://svc.test", audience="a")
    registry = CircuitBreakerRegistry()
    executor = DownstreamExecutor(
        policy,
        token_exchange=None,
        breaker_registry=registry,
        client=httpx.AsyncClient(base_url="http://svc.test"),
    )
    assert set(registry.states()) == {"svc", "svc:http"}
    asyncio.run(executor.aclose())


# --- audit3-4/5/6: JWKS ------------------------------------------------------------------


async def test_stale_keys_dropped_after_max_stale() -> None:
    calls = {"n": 0}

    async def fetch() -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] > 1:
            raise httpx.ConnectError("idp down")
        return {"keys": [_JWK]}

    provider = _provider(jwks_fetcher=fetch, jwks_cache_ttl=0.01, jwks_max_stale=0.05)
    assert await provider.verify_token(_token()) is not None
    await asyncio.sleep(0.02)
    assert await provider.verify_token(_token()) is not None  # ещё в пределах max_stale
    await asyncio.sleep(0.2)
    with pytest.raises(AuthUnavailableError):
        await provider.verify_token(_token())


async def test_stale_keys_kept_without_max_stale() -> None:
    calls = {"n": 0}

    async def fetch() -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] > 1:
            raise httpx.ConnectError("idp down")
        return {"keys": [_JWK]}

    provider = _provider(jwks_fetcher=fetch, jwks_cache_ttl=0.01, jwks_max_stale=0)
    assert await provider.verify_token(_token()) is not None
    await asyncio.sleep(0.05)
    assert await provider.verify_token(_token()) is not None


async def test_unknown_kid_during_idp_outage_is_503_not_401() -> None:
    calls = {"n": 0}

    async def fetch() -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] > 1:
            raise httpx.ConnectError("idp down")
        return {"keys": [_JWK]}

    provider = _provider(jwks_fetcher=fetch, jwks_cache_ttl=0.01)
    assert await provider.verify_token(_token()) is not None
    await asyncio.sleep(0.02)
    with pytest.raises(AuthUnavailableError):
        await provider.verify_token(_token(kid="rotated"))


async def test_unknown_kid_without_outage_is_none() -> None:
    provider = _provider()
    assert await provider.verify_token(_token(kid="other")) is None


@pytest.mark.parametrize("kid", ["a b", "x" * 200, "k\nid", "../etc", "ключ"])
async def test_garbage_kid_rejected_without_refresh(kid: str) -> None:
    calls = {"n": 0}

    async def fetch() -> dict[str, Any]:
        calls["n"] += 1
        return {"keys": [_JWK]}

    provider = _provider(jwks_fetcher=fetch)
    token = jwt.encode({"exp": time.time() + 60}, _KEY, algorithm="RS256", headers={"kid": kid})
    assert await provider.verify_token(token) is None
    assert calls["n"] == 0


async def test_force_refresh_interval_is_short_and_allows_rotation() -> None:
    keys: list[dict[str, Any]] = [_JWK]

    async def fetch() -> dict[str, Any]:
        return {"keys": list(keys)}

    cache = JwksCache(fetch, ttl_seconds=300)
    await cache.entries()
    assert resilience.__name__  # модуль импортируется
    from mcp_gateway import auth

    assert auth._JWKS_FORCE_REFRESH_MIN_INTERVAL <= 2.0
    rotated = dict(_JWK, kid="b")
    keys.append(rotated)
    assert await cache.force_refresh() is True
    assert {e.kid for e in await cache.entries()} == {"a", "b"}


# --- audit3-8: allowlist и проверка списка ---------------------------------------------


def test_allowed_hosts_applies_to_idp_urls() -> None:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        auth_enabled=False,
        allowed_hosts=["svc.example.com"],
        token_exchange_url="https://idp.evil.com/token",
    )
    with pytest.raises(ValueError, match="token_exchange_url"):
        _validate_startup_config(settings, [], None)


def test_unknown_required_service_warned(caplog: pytest.LogCaptureFixture) -> None:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None, auth_enabled=False, ready_required_services=["biling"]
    )
    policy = ServicePolicy(name="billing", base_url="https://b.example.com", audience="a")
    with caplog.at_level(logging.WARNING):
        _validate_startup_config(settings, [policy], None)
    assert "biling" in caplog.text


def test_multiple_services_without_required_list_warned(
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = Settings(_env_file=None, auth_enabled=False)  # type: ignore[call-arg]
    policies = [
        ServicePolicy(name=n, base_url=f"https://{n}.example.com", audience="a") for n in ("a", "b")
    ]
    with caplog.at_level(logging.WARNING):
        _validate_startup_config(settings, policies, None)
    assert "MCP_READY_REQUIRED_SERVICES не задан" in caplog.text
