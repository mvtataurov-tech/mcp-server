"""POST /upload: валидация, Bearer/JWKS, token exchange, устойчивость, метрики.

Стиль — test_downstream.py/test_auth.py: реальные JWT через conftest
(make_token/jwks), GatewayAuthProvider с инъектируемым fetcher'ом, StubExchange
записывает вызовы обмена. Downstream мокается httpx.MockTransport: прокси
создаёт свой AsyncClient, поэтому фикстура подменяет фабрику httpx.AsyncClient
на время теста (TestClient использует синхронный Client — не затрагивается).
"""

import asyncio
import time
from collections.abc import Awaitable, Callable, Iterator, Sequence
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mcp_gateway.auth import GatewayAuthProvider
from mcp_gateway.config import Settings, get_settings
from mcp_gateway.metrics import MetricsRegistry
from mcp_gateway.ratelimit import RateLimiter
from mcp_gateway.resilience import CircuitBreakerRegistry
from mcp_gateway.server import _MaxBodyMiddleware, create_app
from mcp_gateway.service_policy import ServicePolicy
from mcp_gateway.token_exchange import ServiceToken, TokenExchangeError
from mcp_gateway.upload import create_upload_router

UPLOAD_PATH = "/api/documents/upload"


class StubExchange:
    """Записывает вызовы обмена и отдаёт предсказуемый токен (стиль test_downstream)."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def get_service_token(
        self,
        subject_token: str,
        audience: str,
        scopes: Sequence[str],
        *,
        tenant: str | None = None,
    ) -> ServiceToken:
        self.calls.append(
            {
                "subject_token": subject_token,
                "audience": audience,
                "scopes": tuple(scopes),
                "tenant": tenant,
            }
        )
        return ServiceToken(access_token="svc-token", expires_at=time.time() + 300)


class RejectingExchange:
    """IdP отклонил обмен (прикладная 4xx — не ретраится)."""

    async def get_service_token(self, **kwargs: Any) -> ServiceToken:
        raise TokenExchangeError("Token exchange отклонён (HTTP 400, error=invalid_grant)")


class DownstreamMock:
    """MockTransport downstream: копит запросы, ответ задаётся handler'ом."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.handler: Callable[[httpx.Request], httpx.Response] = lambda request: httpx.Response(
            200, json={"ok": True}
        )

    def handle(self, request: httpx.Request) -> httpx.Response:
        request.read()  # материализуем стрим multipart до assertions
        self.requests.append(request)
        return self.handler(request)


@pytest.fixture
def downstream(monkeypatch: pytest.MonkeyPatch) -> DownstreamMock:
    mock = DownstreamMock()
    transport = httpx.MockTransport(mock.handle)
    real_async_client = httpx.AsyncClient

    def factory(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    return mock


@pytest.fixture
def settings() -> Settings:
    return Settings(_env_file=None, dev_mode=True)  # type: ignore[call-arg]


@pytest.fixture
def policy() -> ServicePolicy:
    return ServicePolicy(
        name="docs",
        base_url="http://docs.test",
        audience="docs-api",
        scopes_write=("docs.write",),
        api_version="2024-11-01",
    )


@pytest.fixture
def provider(jwks: dict[str, Any]) -> GatewayAuthProvider:
    async def fetch() -> dict[str, Any]:
        return jwks

    return GatewayAuthProvider(
        jwks_fetcher=fetch, audience="mcp-gateway", issuer_url="https://idp.test"
    )


@pytest.fixture
def exchange() -> StubExchange:
    return StubExchange()


def _client(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider | None,
    exchange: Any,
    **router_kwargs: Any,
) -> TestClient:
    app = FastAPI()
    app.include_router(
        create_upload_router(
            settings, [policy], auth_provider=provider, token_exchange=exchange, **router_kwargs
        )
    )
    return TestClient(app, raise_server_exceptions=False)


def _files(payload: bytes, name: str = "report.bin") -> dict[str, Any]:
    return {"file": (name, payload, "application/octet-stream")}


def _data(**overrides: str) -> dict[str, str]:
    return {"service": "docs", "path": UPLOAD_PATH, **overrides}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# --- 1. Позитивные сценарии ---------------------------------------------------


def test_upload_small_file_ok(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    payload = b"x" * 100_000
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(payload), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 200
    assert response.json() == {"ok": True}
    assert len(downstream.requests) == 1
    sent = downstream.requests[0]
    assert sent.method == "POST"
    assert str(sent.url) == "http://docs.test" + UPLOAD_PATH
    assert payload in sent.content
    assert b'name="file"' in sent.content
    assert b'filename="report.bin"' in sent.content
    assert sent.headers["content-type"].startswith("multipart/form-data")
    assert sent.headers["x-request-id"]
    assert sent.headers["x-api-version"] == "2024-11-01"
    assert sent.headers["content-length"] == str(len(sent.content))


def test_tenant_id_forwarded(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    token = make_token({"tenant_id": "t7"})
    client = _client(settings, policy, provider, exchange)
    response = client.post("/upload", files=_files(b"data"), data=_data(), headers=_auth(token))

    assert response.status_code == 200
    assert downstream.requests[0].headers["x-tenant-id"] == "t7"
    assert exchange.calls[0]["tenant"] == "t7"


def test_put_method_forwarded(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(method="PUT"), headers=_auth(make_token())
    )

    assert response.status_code == 200
    assert downstream.requests[0].method == "PUT"


def test_put_retry_replays_file_after_transport_error(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    # FIX(bug-2.1): генератор создаётся заново на попытку (seek(0)) —
    # повтор PUT доставляет файл целиком, а не пустой хвост.
    payload = b"replay-" * 1000

    def flaky(request: httpx.Request) -> httpx.Response:
        if len(downstream.requests) == 1:
            raise httpx.ConnectError("connection refused")
        return httpx.Response(200, json={"ok": True})

    downstream.handler = flaky
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(payload), data=_data(method="PUT"), headers=_auth(make_token())
    )

    assert response.status_code == 200, response.text
    assert len(downstream.requests) == 2
    assert payload in downstream.requests[1].content


# --- 2. Валидация -------------------------------------------------------------


def test_missing_bearer_returns_401(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
) -> None:
    client = _client(settings, policy, provider, exchange)
    response = client.post("/upload", files=_files(b"data"), data=_data())

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert downstream.requests == []


def test_invalid_jwt_returns_401(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
) -> None:
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(), headers=_auth("not-a-jwt")
    )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert downstream.requests == []


def test_missing_required_scope_returns_403(
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    settings = Settings(_env_file=None, dev_mode=True, required_scopes=["upload.write"])  # type: ignore[call-arg]
    client = _client(settings, policy, provider, exchange)
    # Дефолтный токен conftest несёт orders.read — не upload.write.
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 403
    assert downstream.requests == []


def test_unknown_service_returns_400(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(service="nope"), headers=_auth(make_token())
    )

    assert response.status_code == 400
    assert "nope" in response.json()["detail"]
    assert downstream.requests == []


def test_path_with_traversal_returns_400(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload",
        files=_files(b"data"),
        data=_data(path="/api/../secrets"),
        headers=_auth(make_token()),
    )

    assert response.status_code == 400
    assert downstream.requests == []


def test_file_over_limit_returns_413(
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    settings = Settings(_env_file=None, dev_mode=True, upload_max_bytes=1024)  # type: ignore[call-arg]
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(b"x" * 2048), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 413
    assert downstream.requests == []
    assert exchange.calls == []


def test_missing_file_field_returns_422(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    client = _client(settings, policy, provider, exchange)
    response = client.post("/upload", data=_data(), headers=_auth(make_token()))

    assert response.status_code == 422
    assert downstream.requests == []


# --- 3. Token exchange --------------------------------------------------------


def test_exchange_token_used_with_policy_audience_and_write_scopes(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    token = make_token()
    client = _client(settings, policy, provider, exchange)
    response = client.post("/upload", files=_files(b"data"), data=_data(), headers=_auth(token))

    assert response.status_code == 200
    assert downstream.requests[0].headers["authorization"] == "Bearer svc-token"
    assert exchange.calls == [
        {
            "subject_token": token,
            "audience": "docs-api",
            "scopes": ("docs.write",),
            "tenant": None,
        }
    ]


def test_exchange_not_configured_returns_500(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    client = _client(settings, policy, provider, None)
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 500
    assert "token exchange не настроен" in response.json()["detail"]
    assert downstream.requests == []


def test_exchange_rejected_returns_502(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    client = _client(settings, policy, provider, RejectingExchange())
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 502
    assert "invalid_grant" in response.json()["detail"]
    assert downstream.requests == []


# --- 4. Устойчивость ----------------------------------------------------------


def test_rate_limit_exceeded_returns_429_with_retry_after(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    limiter = RateLimiter(limit=1, window_seconds=60.0, namespace="docs:upload")
    client = _client(settings, policy, provider, exchange, rate_limiter_factory=lambda p: limiter)
    headers = _auth(make_token())
    first = client.post("/upload", files=_files(b"data"), data=_data(), headers=headers)
    second = client.post("/upload", files=_files(b"data"), data=_data(), headers=headers)

    assert first.status_code == 200
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1
    assert len(downstream.requests) == 1


def test_downstream_transport_error_returns_502(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    downstream.handler = refuse
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 502
    assert len(downstream.requests) == 1  # POST не ретраится


def test_downstream_500_passed_through_without_retry(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    downstream.handler = lambda request: httpx.Response(500, text="boom")
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 500
    assert response.text == "boom"
    assert len(downstream.requests) == 1


def test_circuit_breaker_open_returns_503(
    settings: Settings,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    policy = ServicePolicy(
        name="docs",
        base_url="http://docs.test",
        audience="docs-api",
        cb_failure_threshold=1,
    )
    registry = CircuitBreakerRegistry()

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    downstream.handler = refuse
    client = _client(settings, policy, provider, exchange, breaker_registry=registry)
    headers = _auth(make_token())
    first = client.post("/upload", files=_files(b"data"), data=_data(), headers=headers)
    second = client.post("/upload", files=_files(b"data"), data=_data(), headers=headers)

    assert first.status_code == 502
    assert registry.open_breakers() == ["docs:upload"]
    assert second.status_code == 503
    assert int(second.headers["retry-after"]) >= 1
    assert len(downstream.requests) == 1  # второй запрос не дошёл до downstream


def test_downstream_timeout_returns_504(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("too slow")

    downstream.handler = slow
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 504


# --- 5. Метрики ---------------------------------------------------------------


def test_success_increments_requests_bytes_latency(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    metrics = MetricsRegistry()
    client = _client(settings, policy, provider, exchange, metrics=metrics)
    payload = b"y" * 4096
    response = client.post(
        "/upload", files=_files(payload), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 200
    snapshot = metrics.snapshot()
    assert snapshot["counters"]["upload_requests_total{service=docs,status=200}"] == 1
    assert snapshot["counters"]["upload_bytes_total{service=docs}"] == len(payload)
    assert snapshot["latency_seconds"]["upload_latency_seconds{service=docs}"]["count"] == 1
    assert "upload_errors_total" not in " ".join(snapshot["counters"])


def test_error_increments_errors_total(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    metrics = MetricsRegistry()
    limiter = RateLimiter(limit=1, window_seconds=60.0, namespace="docs:upload")
    client = _client(
        settings,
        policy,
        provider,
        exchange,
        rate_limiter_factory=lambda p: limiter,
        metrics=metrics,
    )
    headers = _auth(make_token())
    client.post("/upload", files=_files(b"data"), data=_data(), headers=headers)
    second = client.post("/upload", files=_files(b"data"), data=_data(), headers=headers)

    assert second.status_code == 429
    snapshot = metrics.snapshot()
    assert snapshot["counters"]["upload_errors_total{error_type=rate_limited,service=docs}"] == 1
    assert snapshot["counters"]["upload_requests_total{service=docs,status=429}"] == 1


# --- 6. Edge cases ------------------------------------------------------------


def test_empty_file_ok(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    client = _client(settings, policy, provider, exchange)
    response = client.post("/upload", files=_files(b""), data=_data(), headers=_auth(make_token()))

    assert response.status_code == 200
    assert b'name="file"' in downstream.requests[0].content


def test_file_exactly_at_limit_ok(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    payload = b"x" * settings.upload_max_bytes  # ровно 10 МБ (дефолт)
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(payload), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 200
    assert payload in downstream.requests[0].content


def test_file_one_byte_over_limit_returns_413(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    payload = b"x" * (settings.upload_max_bytes + 1)
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(payload), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 413
    assert downstream.requests == []


# --- 7. _MaxBodyMiddleware: per-path лимит /upload ----------------------------


def _recording_app(seen: list[bytes]) -> Any:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        seen.append(body)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    return app


def test_middleware_upload_override_allows_body_over_global_limit() -> None:
    seen: list[bytes] = []
    mw = _MaxBodyMiddleware(_recording_app(seen), max_bytes=20, path_max_bytes={"/upload": 100})
    client = TestClient(mw)  # type: ignore[arg-type]

    assert client.post("/upload", content=b"x" * 50).status_code == 200
    assert seen == [b"x" * 50]
    # Остальные пути сохраняют глобальный лимит.
    assert client.post("/mcp", content=b"x" * 50).status_code == 413
    assert len(seen) == 1


def test_middleware_upload_over_override_rejected_before_app() -> None:
    seen: list[bytes] = []
    mw = _MaxBodyMiddleware(_recording_app(seen), max_bytes=20, path_max_bytes={"/upload": 100})
    client = TestClient(mw)  # type: ignore[arg-type]

    assert client.post("/upload", content=b"x" * 101).status_code == 413
    assert seen == []


def test_middleware_chunked_upload_spooled_and_replayed_intact() -> None:
    # Тело >1 МБ без Content-Length: спулится на диск, приложение получает его целиком.
    payload = b"z" * (2 * 1024 * 1024)
    seen: list[bytes] = []
    mw = _MaxBodyMiddleware(
        _recording_app(seen), max_bytes=20, path_max_bytes={"/upload": 3 * 1024 * 1024}
    )
    client = TestClient(mw)  # type: ignore[arg-type]
    chunks = iter([payload[: 1024 * 1024], payload[1024 * 1024 :]])

    response = client.post("/upload", content=chunks)
    assert response.status_code == 200
    assert seen == [payload]


def test_middleware_chunked_upload_over_limit_not_executed() -> None:
    seen: list[bytes] = []
    mw = _MaxBodyMiddleware(_recording_app(seen), max_bytes=20, path_max_bytes={"/upload": 100})
    client = TestClient(mw)  # type: ignore[arg-type]

    response = client.post("/upload", content=iter([b"a" * 60, b"b" * 60]))
    assert response.status_code == 413
    assert seen == []


# --- 8. Долгоживущие клиенты и cleanup ----------------------------------------


def test_long_lived_clients_closed_via_cleanup(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    cleanup: list[Callable[[], Awaitable[None]]] = []
    second = ServicePolicy(name="crm", base_url="http://crm.test", audience="crm-api")
    app = FastAPI()
    app.include_router(
        create_upload_router(
            settings,
            [policy, second],
            auth_provider=provider,
            token_exchange=exchange,  # type: ignore[arg-type]
            cleanup=cleanup,
        )
    )
    assert len(cleanup) == 2  # по клиенту на сервис
    client = TestClient(app, raise_server_exceptions=False)
    headers = _auth(make_token())

    ok = client.post("/upload", files=_files(b"data"), data=_data(), headers=headers)
    assert ok.status_code == 200
    assert len(downstream.requests) == 1

    async def _close_all() -> None:
        for close in cleanup:
            await close()

    asyncio.run(_close_all())

    closed = client.post("/upload", files=_files(b"data"), data=_data(), headers=headers)
    assert closed.status_code == 500  # клиент закрыт — запрос не отправляется
    assert len(downstream.requests) == 1


# --- 9. Интеграция: create_app + middleware -----------------------------------


@pytest.fixture
def fresh_settings_cache() -> Iterator[None]:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_create_app_upload_large_file_passes_middleware(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    downstream: DownstreamMock,
    fresh_settings_cache: None,
) -> None:
    services = tmp_path / "services.yaml"
    services.write_text(
        "services:\n  - name: docs\n    base_url: http://docs.test\n    audience: docs-api\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("MCP_DEV_MODE", "true")
    monkeypatch.setenv("MCP_UPLOAD_ENABLED", "true")
    monkeypatch.setenv("MCP_SERVICES_CONFIG_PATH", str(services))
    monkeypatch.setenv("MCP_RATE_LIMIT_BACKEND", "off")
    monkeypatch.delenv("MCP_UPLOAD_ALLOWED_SERVICES", raising=False)

    client = TestClient(create_app(), raise_server_exceptions=False)
    payload = b"u" * (2 * 1024 * 1024)  # больше MCP_MAX_REQUEST_BYTES (1 МБ)
    response = client.post("/upload", files=_files(payload), data=_data())

    assert response.status_code == 200, response.text
    assert payload in downstream.requests[0].content
    # /mcp сохраняет глобальный лимит тела: 2 МБ → 413 до приложения.
    big = client.post(
        "/mcp", content=b"x" * (2 * 1024 * 1024), headers={"Content-Type": "application/json"}
    )
    assert big.status_code == 413


# --- 10. Edge cases: chunked, неизвестный размер, dev-mode без IP --------------


def _raw_multipart(file_payload: bytes, boundary: str = "testboundary") -> bytes:
    """Сырое multipart-тело для отправки chunked (без Content-Length)."""
    parts: list[bytes] = []
    for name, value in (("service", "docs"), ("path", UPLOAD_PATH)):
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
            f"{value}\r\n".encode()
        )
    file_header = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="a.bin"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode()
    parts.append(file_header + file_payload + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts)


def test_chunked_upload_within_limit_ok(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    # Chunked без Content-Length: парсер считает file.size при записи чанков.
    body = _raw_multipart(b"chunked-payload")
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload",
        content=iter([body[:20], body[20:]]),
        headers={
            "Content-Type": "multipart/form-data; boundary=testboundary",
            **_auth(make_token()),
        },
    )

    assert response.status_code == 200, response.text
    assert b"chunked-payload" in downstream.requests[0].content


def test_chunked_upload_over_limit_returns_413(
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    settings = Settings(_env_file=None, dev_mode=True, upload_max_bytes=1024)  # type: ignore[call-arg]
    body = _raw_multipart(b"x" * 2048)
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload",
        content=iter([body[:100], body[100:]]),
        headers={
            "Content-Type": "multipart/form-data; boundary=testboundary",
            **_auth(make_token()),
        },
    )

    assert response.status_code == 413
    assert downstream.requests == []
    assert exchange.calls == []


def test_unknown_file_size_returns_413(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # FIX(edge-1.1): неизвестный размер — fail closed. Имитируем парсер,
    # не выставивший size (защита от смены поведения Starlette/парсера).
    from starlette.datastructures import UploadFile

    monkeypatch.setattr(
        UploadFile, "size", property(lambda self: None, lambda self, v: None), raising=False
    )
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(), headers=_auth(make_token())
    )

    assert response.status_code == 413
    assert downstream.requests == []


def test_dev_mode_without_ip_rate_limit_returns_400(
    settings: Settings,
    policy: ServicePolicy,
    exchange: StubExchange,
    downstream: DownstreamMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # FIX(edge-1.2): dev-mode без IP и с лимитером — отказ, а не пропуск проверки.
    monkeypatch.setattr("mcp_gateway.server._extract_client_ip", lambda request, s: None)
    limiter = RateLimiter(limit=5, window_seconds=60.0, namespace="docs:upload")
    client = _client(settings, policy, None, exchange, rate_limiter_factory=lambda p: limiter)
    response = client.post("/upload", files=_files(b"data"), data=_data())

    assert response.status_code == 400
    assert "идентифицировать" in response.json()["detail"]
    assert downstream.requests == []


# --- 11. FIX(sec-4.2): URL-кодированный traversal -------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/api/%2e%2e/secrets",
        "/api/%252e%252e/secrets",  # двойное кодирование
        "/%2f%2fevil.example/x",
        "/api/%2e%2e%2f%2e%2e%2fetc",
    ],
)
def test_encoded_traversal_returns_400(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
    path: str,
) -> None:
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload", files=_files(b"data"), data=_data(path=path), headers=_auth(make_token())
    )

    assert response.status_code == 400
    assert downstream.requests == []


def test_encoded_space_in_path_allowed(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload",
        files=_files(b"data"),
        data=_data(path="/api/my%20docs/upload"),
        headers=_auth(make_token()),
    )

    assert response.status_code == 200


# --- 12. FIX(sec-4.3): multipart-бомбы ------------------------------------------


def test_thousands_of_parts_rejected_413(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    boundary = "bombboundary"
    part = (f'--{boundary}\r\nContent-Disposition: form-data; name="junk"\r\n\r\nx\r\n').encode()
    body = part * 2000 + f"--{boundary}--\r\n".encode()
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload",
        content=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            **_auth(make_token()),
        },
    )

    assert response.status_code == 413
    assert downstream.requests == []


def test_oversized_form_field_rejected_413(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    boundary = "fieldboundary"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="service"\r\n\r\n'
        + "x" * (128 * 1024)
        + f"\r\n--{boundary}--\r\n"
    ).encode()
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload",
        content=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            **_auth(make_token()),
        },
    )

    assert response.status_code == 413
    assert downstream.requests == []


def test_overlong_boundary_rejected_400(
    settings: Settings,
    policy: ServicePolicy,
    provider: GatewayAuthProvider,
    exchange: StubExchange,
    downstream: DownstreamMock,
    make_token: Callable[..., str],
) -> None:
    boundary = "b" * 200
    body = f"--{boundary}--\r\n".encode()
    client = _client(settings, policy, provider, exchange)
    response = client.post(
        "/upload",
        content=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            **_auth(make_token()),
        },
    )

    assert response.status_code == 400
    assert downstream.requests == []
