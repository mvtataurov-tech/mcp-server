"""GatewayAuthProvider: JWKS-валидация входящих Bearer + 401/403 ошибки."""

import base64
import json
import time
from collections.abc import Callable
from typing import Any

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from mcp_gateway.auth import (
    GatewayAuthProvider,
    _extract_scopes,
    build_auth_provider,
)
from mcp_gateway.config import Settings, get_settings


def _provider(jwks: dict[str, Any], **kwargs: Any) -> GatewayAuthProvider:
    async def fetch() -> dict[str, Any]:
        return jwks

    return GatewayAuthProvider(
        jwks_fetcher=fetch,
        audience=kwargs.pop("audience", "mcp-gateway"),
        issuer_url=kwargs.pop("issuer_url", "https://idp.test"),
        **kwargs,
    )


async def test_valid_token_returns_verified_token(
    jwks: dict[str, Any], make_token: Callable[..., str]
) -> None:
    provider = _provider(jwks)
    verified = await provider.verify_token(make_token())
    assert verified is not None
    assert verified.client_id == "agent-x"
    assert verified.scopes == ["orders.read"]
    assert verified.claims["sub"] == "user-42"


async def test_scope_string_variant(jwks: dict[str, Any], make_token: Callable[..., str]) -> None:
    provider = _provider(jwks)
    token = make_token({"scopes": None, "scope": "orders.read orders.write"})
    verified = await provider.verify_token(token)
    assert verified is not None
    assert verified.scopes == ["orders.read", "orders.write"]


async def test_expired_token_rejected(jwks: dict[str, Any], make_token: Callable[..., str]) -> None:
    provider = _provider(jwks)
    token = make_token({"exp": int(time.time()) - 600})
    assert await provider.verify_token(token) is None


async def test_wrong_audience_rejected(
    jwks: dict[str, Any], make_token: Callable[..., str]
) -> None:
    provider = _provider(jwks)
    token = make_token({"aud": "some-other-service"})
    assert await provider.verify_token(token) is None


async def test_wrong_issuer_rejected(jwks: dict[str, Any], make_token: Callable[..., str]) -> None:
    provider = _provider(jwks)
    token = make_token({"iss": "https://evil.idp"})
    assert await provider.verify_token(token) is None


async def test_bad_signature_rejected(
    jwks: dict[str, Any], other_rsa_keypair: RSAPrivateKey
) -> None:
    """Токен подписан чужим ключом, но kid совпадает — подпись не проходит."""
    provider = _provider(jwks)
    token = pyjwt.encode(
        {
            "iss": "https://idp.test",
            "aud": "mcp-gateway",
            "sub": "user-42",
            "exp": int(time.time()) + 300,
        },
        other_rsa_keypair,
        algorithm="RS256",
        headers={"kid": "test-key-1"},
    )
    assert await provider.verify_token(token) is None


async def test_garbage_token_rejected(jwks: dict[str, Any]) -> None:
    provider = _provider(jwks)
    assert await provider.verify_token("not.a.jwt") is None


async def test_missing_kid_falls_back_to_all_keys(
    jwks: dict[str, Any], rsa_keypair: RSAPrivateKey
) -> None:
    """Токен без kid — пробуем все ключи кэша."""
    provider = _provider(jwks)
    # FIX: в payload не было sub — fallback на sub (см. комментарий ниже)
    # не мог сработать, и assert client_id == "user-42" падал на "unknown".
    token = pyjwt.encode(
        {
            "iss": "https://idp.test",
            "aud": "mcp-gateway",
            "sub": "user-42",
            "exp": int(time.time()) + 300,
        },
        rsa_keypair,
        algorithm="RS256",
    )
    verified = await provider.verify_token(token)
    assert verified is not None
    # client_id отсутствует → fallback на sub.
    assert verified.client_id == "user-42"


# --- handle_auth_error: 401 vs 403 без утечки деталей токена (шаг 8, п.3) ----


async def test_handle_auth_error_scope_maps_to_403(jwks: dict[str, Any]) -> None:
    """Недостаточно scopes → 403: сообщение содержит 'scope'."""
    provider = _provider(jwks)
    response = await provider.handle_auth_error(
        None, RuntimeError("Token lacks required scope for tool call")
    )
    assert response.status_code == 403
    body = json.loads(bytes(response.body))
    assert body["error"] == "invalid_token"


async def test_handle_auth_error_generic_maps_to_401(jwks: dict[str, Any]) -> None:
    provider = _provider(jwks)
    response = await provider.handle_auth_error(None, RuntimeError("Invalid or expired token"))
    assert response.status_code == 401
    body = json.loads(bytes(response.body))
    assert body["error"] == "invalid_token"
    # Ни stacktrace, ни деталей токена в ответе.
    decoded = bytes(response.body).decode()
    assert "eyJ" not in decoded
    assert len(body["error_description"]) <= 300


def test_extract_scopes() -> None:
    assert _extract_scopes({"scopes": ["a", "b"]}) == ["a", "b"]
    assert _extract_scopes({"scope": "a b"}) == ["a", "b"]
    assert _extract_scopes({}) == []


def test_build_auth_provider_dev_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """Без JWKS-URL — None (dev-mode), сервер стартует."""
    monkeypatch.setenv("MCP_AUTH_ENABLED", "true")
    # FIX: валидатор Settings требует явного подтверждения dev-mode,
    # иначе auth_enabled=true без JWKS-URL — fail fast на старте.
    monkeypatch.setenv("MCP_DEV_MODE", "true")
    monkeypatch.delenv("MCP_OIDC_JWKS_URL", raising=False)
    get_settings.cache_clear()
    try:
        assert build_auth_provider(get_settings()) is None
    finally:
        get_settings.cache_clear()


def test_build_auth_provider_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_AUTH_ENABLED", "false")
    monkeypatch.setenv("MCP_OIDC_JWKS_URL", "https://idp.test/certs")
    get_settings.cache_clear()
    try:
        assert build_auth_provider(get_settings()) is None
    finally:
        get_settings.cache_clear()


def test_build_auth_provider_from_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_OIDC_JWKS_URL", "https://idp.test/certs")
    # FIX(N19): при включённом auth и заданном JWKS issuer обязателен (fail fast).
    monkeypatch.setenv("MCP_OIDC_ISSUER_URL", "https://idp.test")
    monkeypatch.setenv("MCP_RESOURCE_AUDIENCE", "mcp-gateway")
    get_settings.cache_clear()
    try:
        provider = build_auth_provider(get_settings())
        assert isinstance(provider, GatewayAuthProvider)
    finally:
        get_settings.cache_clear()


def test_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "MCP_RESOURCE_AUDIENCE",
        "MCP_JWT_ALGORITHM",
        "MCP_RATE_LIMIT_RPM",
        "MCP_AUTH_ENABLED",
    ):
        monkeypatch.delenv(var, raising=False)
    # FIX: auth_enabled=True по умолчанию без JWKS-URL требует dev_mode=True
    # (валидатор _validate_auth_jwks); на проверяемые дефолты не влияет.
    settings = Settings(_env_file=None, dev_mode=True)  # type: ignore[call-arg]
    assert settings.resource_audience == "mcp-gateway"
    assert settings.jwt_algorithm == "RS256"
    assert settings.rate_limit_rpm == 120
    assert settings.auth_enabled is True


# --- FIX(bug-2.3): nbf как строка ---------------------------------------------


async def test_nbf_string_in_future_rejected(
    jwks: dict[str, Any], make_token: Callable[..., str]
) -> None:
    provider = _provider(jwks)
    token = make_token({"nbf": str(int(time.time()) + 600)})
    assert await provider.verify_token(token) is None


async def test_nbf_string_in_past_accepted(
    jwks: dict[str, Any], make_token: Callable[..., str]
) -> None:
    provider = _provider(jwks)
    token = make_token({"nbf": str(int(time.time()) - 600)})
    verified = await provider.verify_token(token)
    assert verified is not None


async def test_nbf_numeric_in_future_rejected(
    jwks: dict[str, Any], make_token: Callable[..., str]
) -> None:
    provider = _provider(jwks)
    token = make_token({"nbf": int(time.time()) + 600})
    assert await provider.verify_token(token) is None


async def test_nbf_bool_not_treated_as_number(
    jwks: dict[str, Any], make_token: Callable[..., str]
) -> None:
    provider = _provider(jwks)
    token = make_token({"nbf": True})
    assert await provider.verify_token(token) is not None


# --- FIX(perf-3.1): структурный фильтр _cheap_precheck до pyjwt ----------------


def _b64url_json(value: Any) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


def test_cheap_precheck_rejects_garbage(jwks: dict[str, Any]) -> None:
    provider = _provider(jwks)
    assert provider._cheap_precheck("not-a-jwt") is False
    assert provider._cheap_precheck("a.b") is False
    assert provider._cheap_precheck("a.b.") is False
    assert provider._cheap_precheck("!!!.e30.sig") is False


def test_cheap_precheck_header_must_be_json_object(jwks: dict[str, Any]) -> None:
    provider = _provider(jwks)
    array_header = base64.urlsafe_b64encode(b"[1,2]").decode().rstrip("=")
    assert provider._cheap_precheck(f"{array_header}.e30.sig") is False


def test_cheap_precheck_bad_kid_rejected(jwks: dict[str, Any]) -> None:
    provider = _provider(jwks)
    header = _b64url_json({"alg": "RS256", "kid": "bad kid\n"})
    assert provider._cheap_precheck(f"{header}.e30.sig") is False


def test_cheap_precheck_valid_token_passes(
    jwks: dict[str, Any], make_token: Callable[..., str]
) -> None:
    provider = _provider(jwks)
    assert provider._cheap_precheck(make_token()) is True


def test_cheap_precheck_expired_rejected(
    jwks: dict[str, Any], make_token: Callable[..., str]
) -> None:
    provider = _provider(jwks)
    assert provider._cheap_precheck(make_token({"exp": int(time.time()) - 600})) is False
