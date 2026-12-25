"""TokenExchangeClient: RFC 8693 grant, кэш, стратегии клиента и ошибки IdP."""

import base64
import json
import logging
import time
from collections.abc import Callable, Coroutine
from typing import Any

import httpx
import pytest

from mcp_gateway.token_exchange import (
    GRANT_TYPE_TOKEN_EXCHANGE,
    BasicClientAuth,
    PostClientAuth,
    RetryableTokenExchangeError,
    TokenExchangeClient,
    TokenExchangeError,
    _cache_key,
    make_client_authenticator,
)

# FIX(cache-thrashing): ключ кэша строится по идентичности (sub/client_id из JWT
# payload); «слепые» строковые заглушки ("user-token", "subj") дают _cache_key →
# None и полный cache bypass (чтение И запись) — тесты кэширования не видели ни
# set, ни hit. Единый mock-JWT с claim'ом sub для всех subject-токенов.
MOCK_VALID_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0LXVzZXIifQ.fake_signature"


class StubCache:
    """In-memory кэш со счётчиками — проверяем hit/miss и TTL."""

    def __init__(self) -> None:
        self.data: dict[str, tuple[str, float]] = {}
        self.gets = 0
        self.sets = 0
        self.last_ttl: int | None = None

    async def get(self, key: str) -> str | None:
        self.gets += 1
        entry = self.data.get(key)
        if entry is None or time.monotonic() >= entry[1]:
            return None
        return entry[0]

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        self.sets += 1
        self.last_ttl = ttl_seconds
        self.data[key] = (value, time.monotonic() + ttl_seconds)

    async def delete(self, key: str) -> None:
        # FIX: без delete заглушка не удовлетворяет протоколу TokenCache
        # (mypy arg-type на передаче в TokenExchangeClient).
        self.data.pop(key, None)


# MockTransport принимает и sync, и async handler'ы — union обоих callable-типов.
_IdpHandler = (
    Callable[[httpx.Request], httpx.Response]
    | Callable[[httpx.Request], Coroutine[Any, Any, httpx.Response]]
)


def _idp_client(handler: _IdpHandler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _client(
    handler: _IdpHandler,
    cache: StubCache | None = None,
    **kwargs: Any,
) -> TokenExchangeClient:
    return TokenExchangeClient(
        token_url="https://idp.test/token",
        client_id="gw-client",
        client_secret="test-only-secret",  # фикстура, не секрет
        http_client=_idp_client(handler),
        cache=cache,
        **kwargs,
    )


@pytest.fixture
def idp_handler() -> tuple[dict[str, Any], Callable[[httpx.Request], httpx.Response]]:
    """IdP, который считает число обменных запросов."""
    state: dict[str, Any] = {"calls": 0, "requests": []}

    def handler(request: httpx.Request) -> httpx.Response:
        state["calls"] += 1
        state["requests"].append(request)
        return httpx.Response(
            200,
            json={"access_token": f"svc-token-{state['calls']}", "expires_in": 300},
        )

    return state, handler


def _form_of(request: httpx.Request) -> dict[str, str]:
    return dict(httpx.QueryParams(request.content.decode()))


async def test_exchange_request_fields(
    idp_handler: tuple[dict[str, Any], Callable[[httpx.Request], httpx.Response]],
) -> None:
    state, handler = idp_handler
    client = _client(handler, cache=StubCache())
    # FIX: JWT вместо строковой заглушки — иначе cache bypass (см. MOCK_VALID_JWT).
    token = await client.get_service_token(MOCK_VALID_JWT, "orders-api", ["orders.read"])

    assert token.access_token == "svc-token-1"
    request = state["requests"][0]
    form = _form_of(request)
    assert form["grant_type"] == GRANT_TYPE_TOKEN_EXCHANGE
    assert form["subject_token"] == MOCK_VALID_JWT
    assert form["audience"] == "orders-api"
    assert form["scope"] == "orders.read"
    # Basic-авторизация клиента к IdP.
    assert request.headers["Authorization"].startswith("Basic ")


async def test_requested_token_type_sent(
    idp_handler: tuple[dict[str, Any], Callable[[httpx.Request], httpx.Response]],
) -> None:
    """RFC 8693: requested_token_type обязателен в форме обмена."""
    state, handler = idp_handler
    client = _client(handler)
    await client.get_service_token(MOCK_VALID_JWT, "orders-api", ["orders.read"])

    form = _form_of(state["requests"][0])
    assert form["subject_token_type"] == "urn:ietf:params:oauth:token-type:access_token"
    assert form["requested_token_type"] == "urn:ietf:params:oauth:token-type:access_token"


async def test_cache_hit_skips_idp(
    idp_handler: tuple[dict[str, Any], Callable[[httpx.Request], httpx.Response]],
) -> None:
    state, handler = idp_handler
    cache = StubCache()
    client = _client(handler, cache=cache)
    first = await client.get_service_token(MOCK_VALID_JWT, "orders-api", ["orders.read"])
    second = await client.get_service_token(MOCK_VALID_JWT, "orders-api", ["orders.read"])

    assert state["calls"] == 1
    assert second.access_token == first.access_token
    assert cache.sets == 1


async def test_ttl_floor_and_leeway(
    idp_handler: tuple[dict[str, Any], Callable[[httpx.Request], httpx.Response]],
) -> None:
    _, handler = idp_handler
    cache = StubCache()
    client = _client(handler, cache=cache, leeway=30)
    await client.get_service_token(MOCK_VALID_JWT, "orders-api", ["orders.read"])
    # expires_in=300, leeway=30 → TTL 270.
    assert cache.last_ttl == 270


async def test_max_cache_ttl_caps_long_lived_tokens() -> None:
    """TTL = min(expires_in - leeway, max_cache_ttl): долгоживущий токен
    не кладётся в кэш дольшеconfigured потолка."""

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})

    cache = StubCache()
    client = _client(handler, cache=cache, leeway=30, max_cache_ttl=300)
    await client.get_service_token(MOCK_VALID_JWT, "aud", ["read"])
    assert cache.last_ttl == 300  # min(3570, 300), а не 3570


async def test_idp_error_raises_without_token_leak() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "invalid_target", "detail": "nope"})

    client = _client(handler)
    with pytest.raises(TokenExchangeError) as exc_info:
        await client.get_service_token(MOCK_VALID_JWT, "orders-api", ["orders.read"])
    assert exc_info.value.status_code == 400
    # FIX: проверяем утечку именно subject-токена (JWT), а не строковой заглушки.
    assert MOCK_VALID_JWT not in str(exc_info.value)  # subject не утекает в ошибку


async def test_error_mapping_invalid_scope_is_actionable() -> None:
    """invalid_scope → текст с подсказкой про scopes, без токенов."""

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "invalid_scope"})

    client = _client(handler)
    with pytest.raises(TokenExchangeError) as exc_info:
        await client.get_service_token(MOCK_VALID_JWT, "billing-api", ["billing.write"])
    message = str(exc_info.value)
    assert "invalid_scope" in message
    assert "scopes" in message.lower()
    assert MOCK_VALID_JWT not in message


async def test_5xx_is_retryable_but_4xx_not() -> None:
    """5xx IdP → RetryableTokenExchangeError; 4xx invalid_grant — нет."""

    async def handler_503(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="upstream unavailable")

    async def handler_400(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "invalid_grant"})

    with pytest.raises(RetryableTokenExchangeError):
        await _client(handler_503).get_service_token(MOCK_VALID_JWT, "aud", ["read"])

    error = TokenExchangeError("x")  # sanity: базовый класс — не retryable-подкласс
    assert not isinstance(error, RetryableTokenExchangeError)
    with pytest.raises(TokenExchangeError) as exc_info:
        await _client(handler_400).get_service_token(MOCK_VALID_JWT, "aud", ["read"])
    assert not isinstance(exc_info.value, RetryableTokenExchangeError)


def test_cache_key_hides_subject_token() -> None:
    # FIX: JWT с sub — для «слепого» строкового токена _cache_key возвращает
    # None (cache bypass), и `"..." not in key` падало на NoneType.
    key = _cache_key(MOCK_VALID_JWT, "orders-api", ["orders.read"])
    assert key is not None  # JWT с sub → ключ строится
    assert MOCK_VALID_JWT not in key
    # Стабильность и учёт audience.
    assert key == _cache_key(MOCK_VALID_JWT, "orders-api", ["orders.read"])
    other = _cache_key(MOCK_VALID_JWT, "customers-api", ["orders.read"])
    assert other != key


async def test_cached_entry_structure() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": "tok", "expires_in": 120})

    cache = StubCache()
    client = _client(handler, cache=cache)
    await client.get_service_token(MOCK_VALID_JWT, "aud", ["read"])
    raw = next(iter(cache.data.values()))[0]
    data: dict[str, Any] = json.loads(raw)
    assert data["access_token"] == "tok"
    assert data["expires_at"] > time.time()


# --- Стратегии аутентификации клиента перед IdP ------------------------------


async def test_client_secret_post_puts_credentials_in_body() -> None:
    captured: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"access_token": "tok", "expires_in": 300})

    client = _client(handler, client_auth=PostClientAuth("gw-client", "s3cret"))
    await client.get_service_token(MOCK_VALID_JWT, "aud", ["read"])

    request = captured[0]
    form = _form_of(request)
    assert form["client_id"] == "gw-client"
    assert form["client_secret"] == "s3cret"
    # Basic-заголовка нет — креды ушли в тело (dev-режим).
    assert not request.headers.get("Authorization", "").startswith("Basic ")


def test_make_client_authenticator_kinds() -> None:
    basic = make_client_authenticator("basic", client_id="c", client_secret="s")
    post = make_client_authenticator("post", client_id="c", client_secret="s")
    assert isinstance(basic, BasicClientAuth)
    assert isinstance(post, PostClientAuth)
    with pytest.raises(ValueError, match="CLIENT_AUTH"):
        make_client_authenticator("magic", client_id="c")


# --- FIX(edge-1.3): MCP_TOKEN_CACHE_IGNORE_SUB и watchdog ротации sub ----------


def _mock_jwt(claims: dict[str, Any]) -> str:
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{payload}.fake_signature"


def test_cache_key_ignore_sub_merges_subjects_of_one_client() -> None:
    t1 = _mock_jwt({"sub": "u1", "client_id": "c1"})
    t2 = _mock_jwt({"sub": "u2", "client_id": "c1"})
    other = _mock_jwt({"sub": "u1", "client_id": "c2"})

    assert _cache_key(t1, "aud", ["s"], ignore_sub=True) == _cache_key(
        t2, "aud", ["s"], ignore_sub=True
    )
    assert _cache_key(t1, "aud", ["s"], ignore_sub=True) != _cache_key(
        other, "aud", ["s"], ignore_sub=True
    )
    # Дефолт: sub в ключе — разные subject'ы не делят токен.
    assert _cache_key(t1, "aud", ["s"]) != _cache_key(t2, "aud", ["s"])


async def test_ignore_sub_shares_cache_across_subjects(
    idp_handler: tuple[dict[str, Any], Callable[[httpx.Request], httpx.Response]],
) -> None:
    state, handler = idp_handler
    cache = StubCache()
    client = _client(handler, cache, ignore_sub=True)
    t1 = _mock_jwt({"sub": "u1", "client_id": "c1"})
    t2 = _mock_jwt({"sub": "u2", "client_id": "c1"})

    await client.get_service_token(t1, "aud", ["s"])
    await client.get_service_token(t2, "aud", ["s"])

    assert state["calls"] == 1  # второй subject получил кэшированный токен


async def test_default_key_separates_subjects(
    idp_handler: tuple[dict[str, Any], Callable[[httpx.Request], httpx.Response]],
) -> None:
    state, handler = idp_handler
    client = _client(handler, StubCache())
    t1 = _mock_jwt({"sub": "u1", "client_id": "c1"})
    t2 = _mock_jwt({"sub": "u2", "client_id": "c1"})

    await client.get_service_token(t1, "aud", ["s"])
    await client.get_service_token(t2, "aud", ["s"])

    assert state["calls"] == 2


async def test_ignore_sub_without_client_id_bypasses_cache(
    idp_handler: tuple[dict[str, Any], Callable[[httpx.Request], httpx.Response]],
) -> None:
    state, handler = idp_handler
    cache = StubCache()
    client = _client(handler, cache, ignore_sub=True)
    token = _mock_jwt({"sub": "u1"})  # нет client_id/azp

    await client.get_service_token(token, "aud", ["s"])
    await client.get_service_token(token, "aud", ["s"])

    assert state["calls"] == 2
    assert cache.sets == 0  # без идентичности кэш обходится, а не падает на sub


async def test_sub_rotation_warns_about_thrashing(
    caplog: pytest.LogCaptureFixture,
    idp_handler: tuple[dict[str, Any], Callable[[httpx.Request], httpx.Response]],
) -> None:
    state, handler = idp_handler
    client = _client(handler, cache=None)

    with caplog.at_level(logging.WARNING, logger="mcp_gateway.token_exchange"):
        for i in range(6):
            token = _mock_jwt({"sub": f"u{i}", "client_id": "c1"})
            await client.get_service_token(token, "aud", ["s"])

    assert state["calls"] == 6
    warnings = [r for r in caplog.records if "cache thrashing" in r.getMessage()]
    assert len(warnings) == 1  # cooldown: одно предупреждение на клиента
    assert "c1" in warnings[0].getMessage()
    assert "u5" not in warnings[0].getMessage()  # значения sub не логируются


async def test_sub_rotation_warns_on_freshly_booted_host(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    idp_handler: tuple[dict[str, Any], Callable[[httpx.Request], httpx.Response]],
) -> None:
    """Аптайм меньше cooldown не подавляет первое предупреждение."""
    _, handler = idp_handler
    client = _client(handler, cache=None)
    monkeypatch.setattr("mcp_gateway.token_exchange.time.monotonic", lambda: 1.0)

    with caplog.at_level(logging.WARNING, logger="mcp_gateway.token_exchange"):
        for i in range(6):
            client._watch_sub_rotation(_mock_jwt({"sub": f"u{i}", "client_id": "c1"}))

    assert sum("cache thrashing" in r.getMessage() for r in caplog.records) == 1
