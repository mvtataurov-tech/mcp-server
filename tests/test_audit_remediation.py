"""Тесты исправлений по результатам аудита (S1-S10, B1-B9, P1-P4)."""

import asyncio
import hashlib
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from starlette.requests import Request

from mcp_gateway import server as gateway_server
from mcp_gateway.config import Settings
from mcp_gateway.downstream import (
    RateLimitedError,
    UnauthenticatedError,
    _safe_client_key,
    make_service_client,
)
from mcp_gateway.errors import gateway_error_to_dict
from mcp_gateway.resilience import (
    CircuitBreaker,
    CircuitOpenError,
    counts_as_downstream_failure,
)
from mcp_gateway.route_maps import _EXCLUDED_PATH_RE
from mcp_gateway.service_policy import ServicePolicy, load_service_policies
from mcp_gateway.shaping import project_fields, request_limited
from mcp_gateway.utils import InvalidPathParamError, encode_path_param


def _settings(**kw: Any) -> Settings:
    return Settings(_env_file=None, auth_enabled=False, **kw)  # type: ignore[call-arg]


def _req(headers: dict[str, str], host: str | None = "203.0.113.9") -> Request:
    scope: dict[str, Any] = {
        "type": "http",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }
    if host:
        scope["client"] = (host, 1234)
    return Request(scope)


def _status_error(code: int) -> httpx.HTTPStatusError:
    req = httpx.Request("GET", "http://x.test")
    return httpx.HTTPStatusError("e", request=req, response=httpx.Response(code, request=req))


# --- S1: классификация ошибок breaker ---------------------------------------------


@pytest.mark.parametrize(
    ("code", "counts"),
    [(400, False), (401, False), (404, False), (408, True), (429, True), (500, True), (503, True)],
)
def test_s1_status_classification(code: int, counts: bool) -> None:
    assert counts_as_downstream_failure(_status_error(code)) is counts


def test_s1_transport_error_counts_circuit_open_does_not() -> None:
    assert counts_as_downstream_failure(httpx.ConnectError("x"))
    assert not counts_as_downstream_failure(CircuitOpenError("b", 1.0))


async def test_s1_4xx_does_not_open_breaker() -> None:
    br = CircuitBreaker(failure_threshold=2, recovery_timeout=60, name="t")

    async def bad() -> None:
        raise _status_error(401)

    for _ in range(10):
        with pytest.raises(httpx.HTTPStatusError):
            await br.call(bad)
    assert br.state == "closed"


async def test_s1_5xx_opens_breaker() -> None:
    br = CircuitBreaker(failure_threshold=2, recovery_timeout=60, name="t")

    async def bad() -> None:
        raise _status_error(503)

    for _ in range(2):
        with pytest.raises(httpx.HTTPStatusError):
            await br.call(bad)
    assert br.state == "open"
    with pytest.raises(CircuitOpenError):
        await br.call(bad)


# --- гонки CircuitBreaker ----------------------------------------------------------


async def test_race_parallel_failures_open_exactly_once() -> None:
    br = CircuitBreaker(failure_threshold=3, recovery_timeout=60, name="race")
    calls = 0

    async def bad() -> None:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0)
        raise httpx.ConnectError("down")

    results = await asyncio.gather(*(br.call(bad) for _ in range(50)), return_exceptions=True)
    assert br.state == "open"
    assert all(isinstance(r, (httpx.ConnectError, CircuitOpenError)) for r in results)
    assert calls >= 3


async def test_race_half_open_allows_single_probe() -> None:
    br = CircuitBreaker(failure_threshold=1, recovery_timeout=0.01, name="probe")

    async def bad() -> None:
        raise httpx.ConnectError("down")

    with pytest.raises(httpx.ConnectError):
        await br.call(bad)
    await asyncio.sleep(0.05)
    probes = 0
    gate = asyncio.Event()

    async def slow_ok() -> str:
        nonlocal probes
        probes += 1
        await gate.wait()
        return "ok"

    tasks = [asyncio.create_task(br.call(slow_ok)) for _ in range(20)]
    await asyncio.sleep(0.05)
    gate.set()
    res = await asyncio.gather(*tasks, return_exceptions=True)
    assert probes == 1
    assert sum(1 for r in res if r == "ok") == 1
    assert br.state == "closed"


async def test_race_cancelled_probe_does_not_wedge_breaker() -> None:
    br = CircuitBreaker(failure_threshold=1, recovery_timeout=0.01, name="cancel")

    async def bad() -> None:
        raise httpx.ConnectError("down")

    with pytest.raises(httpx.ConnectError):
        await br.call(bad)
    await asyncio.sleep(0.05)

    async def hang() -> None:
        await asyncio.sleep(60)

    task = asyncio.create_task(br.call(hang))
    await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    async def ok() -> str:
        return "ok"

    await asyncio.sleep(0.05)
    assert await asyncio.wait_for(br.call(ok), timeout=2) == "ok"


# --- S3: path-параметры ------------------------------------------------------------


@pytest.mark.parametrize("bad", ["", ".", "..", "a\nb", "a\x00b", "\x7f"])
def test_s3_encode_path_param_rejects(bad: str) -> None:
    with pytest.raises(InvalidPathParamError):
        encode_path_param(bad)


def test_s3_encode_path_param_quotes() -> None:
    assert encode_path_param("a/b?c#d") == "a%2Fb%3Fc%23d"
    assert encode_path_param(42) == "42"
    assert encode_path_param("...") == "..."


@pytest.mark.parametrize(
    ("path", "excluded"),
    [
        ("/internal/x", True),
        ("/v1/admin/x", True),
        ("/Admin/x", True),
        ("/api/internal", True),
        ("/api/health", True),
        ("/v1/customers", False),
        ("/administrators", False),
    ],
)
def test_s3_route_exclusion(path: str, excluded: bool) -> None:
    assert bool(_EXCLUDED_PATH_RE.match(path)) is excluded


# --- S4: X-Forwarded-For ----------------------------------------------------------


def test_s4_spoofed_xff_ignored_right_to_left() -> None:
    s = _settings(trust_proxy_headers=True, trusted_proxies=["10.0.0.1"])
    req = _req({"X-Forwarded-For": "6.6.6.6, 1.2.3.4"}, host="10.0.0.1")
    assert gateway_server._extract_client_ip(req, s) == "1.2.3.4"


def test_s4_chain_through_multiple_trusted_proxies() -> None:
    s = _settings(trust_proxy_headers=True, trusted_proxies=["10.0.0.0/8"])
    req = _req({"X-Forwarded-For": "6.6.6.6, 1.2.3.4, 10.1.1.1"}, host="10.0.0.2")
    assert gateway_server._extract_client_ip(req, s) == "1.2.3.4"


def test_s4_untrusted_peer_headers_ignored() -> None:
    s = _settings(trust_proxy_headers=True, trusted_proxies=["10.0.0.0/8"])
    req = _req({"X-Forwarded-For": "1.1.1.1"}, host="203.0.113.5")
    assert gateway_server._extract_client_ip(req, s) == "203.0.113.5"


def test_s4_garbage_xff_entries_do_not_crash() -> None:
    s = _settings(trust_proxy_headers=True, trusted_proxies=["10.0.0.1"])
    req = _req({"X-Forwarded-For": "not-an-ip, <script>"}, host="10.0.0.1")
    assert gateway_server._extract_client_ip(req, s) in (None, "10.0.0.1")


def test_s4_disabled_uses_peer() -> None:
    s = _settings(trust_proxy_headers=False)
    req = _req({"X-Forwarded-For": "1.1.1.1"})
    assert gateway_server._extract_client_ip(req, s) == "203.0.113.9"


def test_s4_empty_trusted_proxies_fails_fast() -> None:
    # FIX(sec-4.1): режим «доверять любому peer» запрещён — старт останавливается.
    with pytest.raises(ValueError, match="MCP_TRUSTED_PROXIES"):
        _settings(trust_proxy_headers=True)


def test_s4_trusted_proxies_rightmost_untrusted_is_client() -> None:
    s = _settings(trust_proxy_headers=True, trusted_proxies=["203.0.113.9", "10.0.0.1"])
    req = _req({"X-Forwarded-For": "1.2.3.4, 10.0.0.1"})
    assert gateway_server._extract_client_ip(req, s) == "1.2.3.4"


# --- S5: fail-closed ---------------------------------------------------------------


async def test_s5_require_auth_without_token_fails_closed() -> None:
    policy = ServicePolicy(name="svc", base_url="http://svc.test", audience="svc-api")
    client = make_service_client(policy, None, require_auth=True)
    async with client:
        with pytest.raises(UnauthenticatedError):
            await client.get("/x")


def test_s5_unauthenticated_error_dict() -> None:
    d = gateway_server and gateway_error_to_dict(UnauthenticatedError("no token"))
    assert d is not None
    assert d["error"]  # type: ignore[index]


# --- S2: client_id ----------------------------------------------------------------


@pytest.mark.parametrize("raw", ["sub:alice", "ip:1.2.3.4", "cid:xyz"])
def test_s2_prefixed_client_id_is_hashed(raw: str) -> None:
    key = _safe_client_key(raw)
    assert key == "cid:" + hashlib.sha256(raw.encode()).hexdigest()[:32]


@pytest.mark.parametrize("raw", ["svc:billing\r\n", "a b{c}*[d]", "кириллица", "a'b\"c;--"])
def test_s2_special_chars_are_kept_or_safe(raw: str) -> None:
    assert _safe_client_key(raw) == raw


# --- errors -----------------------------------------------------------------------


def test_errors_mapping() -> None:
    d = gateway_error_to_dict(RateLimitedError("c", 2.0))
    assert d is not None
    assert d["error"] == "rate_limited"
    assert d["retry_after_seconds"] == 2.0
    d2 = gateway_error_to_dict(CircuitOpenError("b", 5.0), service="svc")
    assert d2 is not None
    assert gateway_error_to_dict(ValueError("x")) is None


# --- S9 / shaping -----------------------------------------------------------------


@respx.mock
async def test_s9_request_limited_aborts_on_big_body() -> None:
    respx.get("http://big.test/x").mock(return_value=httpx.Response(200, content=b"a" * 5000))
    async with httpx.AsyncClient() as client:
        resp = await request_limited(client, "GET", "http://big.test/x", max_bytes=100)
    assert len(resp.content) <= 101


@respx.mock
async def test_s9_request_limited_small_body_intact() -> None:
    respx.get("http://s.test/x").mock(return_value=httpx.Response(200, json={"a": 1}))
    async with httpx.AsyncClient() as client:
        resp = await request_limited(client, "GET", "http://s.test/x")
    assert resp.json() == {"a": 1}


def test_b7_project_fields_dotted_and_wrapper() -> None:
    obj = {"items": [{"id": 1, "customer": {"email": "e", "x": 1}, "z": 2}]}
    out = project_fields(obj, ["id", "customer.email"])
    assert out == {"items": [{"id": 1, "customer": {"email": "e"}}]}


# --- B8: strict services.yaml -----------------------------------------------------


def _write(tmp_path: Path, extra: str) -> str:
    p = tmp_path / "services.yaml"
    p.write_text(
        "services:\n  - name: orders\n    base_url: http://orders.test\n"
        f"    audience: orders-api\n{extra}",
        encoding="utf-8",
    )
    return str(p)


def test_b8_bool_string_false_is_false(tmp_path: Path) -> None:
    pol = load_service_policies(_write(tmp_path, "    expose_destructive: 'false'\n"))
    assert pol[0].expose_destructive is False


def test_b8_garbage_bool_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="expose_destructive"):
        load_service_policies(_write(tmp_path, "    expose_destructive: maybe\n"))


def test_b8_bool_as_number_rejected(tmp_path: Path) -> None:
    with pytest.raises((ValueError, TypeError), match="timeout"):
        load_service_policies(_write(tmp_path, "    timeout: true\n"))


# --- интеграционные: /health, /ready, /metrics -----------------------------------


@pytest.fixture
def _env(monkeypatch: pytest.MonkeyPatch) -> Any:
    from mcp_gateway.config import get_settings

    monkeypatch.setenv("MCP_DEV_MODE", "true")
    monkeypatch.setenv("MCP_AUTH_ENABLED", "false")
    get_settings.cache_clear()
    yield monkeypatch
    get_settings.cache_clear()


def _app() -> Any:
    from fastmcp import FastMCP

    from mcp_gateway.config import get_settings
    from mcp_gateway.server import create_app

    get_settings.cache_clear()
    return create_app(server=FastMCP("t"))


def test_metrics_token_required(_env: pytest.MonkeyPatch) -> None:
    _env.setenv("MCP_METRICS_TOKEN", "s3cret")
    with TestClient(_app()) as c:
        assert c.get("/metrics").status_code == 401
        assert c.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert c.get("/metrics", headers={"Authorization": "Bearer s3cret"}).status_code == 200
        assert c.get("/health").status_code == 200


def test_metrics_open_without_token(_env: pytest.MonkeyPatch) -> None:
    with TestClient(_app()) as c:
        assert c.get("/metrics").status_code == 200


def test_trust_proxy_without_trusted_fails_fast(_env: pytest.MonkeyPatch) -> None:
    # FIX(sec-4.1): вместо предупреждения — отказ на старте (валидатор Settings).
    _env.setenv("MCP_TRUST_PROXY_HEADERS", "true")
    with pytest.raises(ValueError, match="MCP_TRUSTED_PROXIES"):
        _app()
