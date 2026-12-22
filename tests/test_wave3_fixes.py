"""Тесты третьей волны аудита — блок 2 (точечные фиксы, без новых зависимостей).

  * 2.1 Корректный IP клиента за прокси: middleware _client_ip_middleware
      читает X-Forwarded-For / X-Real-IP только при MCP_TRUST_PROXY_HEADERS=true
      и доверенном peer (MCP_TRUSTED_PROXIES); адрес валидируется через
      ipaddress — без этого за балансировщиком все клиенты попадали бы в один
      бакет ip:<proxy_ip> rate-limiter'а;
  * 2.2 CircuitBreaker: CancelledError внутри fn() probe'а не увеличивает
      _failures (отмена — не отказ downstream), флаг _probe_in_flight
      сбрасывается, а сама отмена пробрасывается вызывающему;
  * 2.3 Settings: rate_limit_window < 1 — fail fast на старте (иначе бакет
      пополняется мгновенно и лимит фактически отключён).

Гоночные тесты (критерий приёмки): N параллельных CircuitBreaker.call() в
half_open — ровно один probe, остальные получают CircuitOpenError; отмена
probe-задачи не залипает флагом. Security-тесты: поддельные XFF-заголовки
(unit + TestClient), токен с будущим nbf, client_id со спецсимволами в ключе
rate-limiter'а.

asyncio_mode=auto (pyproject.toml) — декораторы не нужны.
"""

import asyncio
import time
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from fastmcp import FastMCP
from pydantic import ValidationError
from starlette.requests import Request

from mcp_gateway import downstream
from mcp_gateway import server as gateway_server
from mcp_gateway.auth import GatewayAuthProvider
from mcp_gateway.config import Settings, get_settings
from mcp_gateway.ratelimit import RateLimiter, RateLimitResult
from mcp_gateway.resilience import CircuitBreaker, CircuitOpenError


def _settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, auth_enabled=False, **overrides)  # type: ignore[call-arg]


# --- 2.1 IP клиента за прокси --------------------------------------------------


def _make_request(headers: dict[str, str], client_host: str | None = "203.0.113.9") -> Request:
    """Starlette Request из голого scope (headers + peer-адрес соединения)."""
    raw_headers = [(key.lower().encode(), value.encode()) for key, value in headers.items()]
    scope: dict[str, Any] = {"type": "http", "headers": raw_headers}
    if client_host is not None:
        scope["client"] = (client_host, 54321)
    return Request(scope)


def test_extract_client_ip_xff_first_left_is_original_client() -> None:
    """XFF «клиент, доверенный прокси» — первый недоверенный справа = клиент."""
    request = _make_request({"X-Forwarded-For": "1.2.3.4, 10.0.0.1"})
    settings = _settings(trust_proxy_headers=True, trusted_proxies=["203.0.113.9", "10.0.0.1"])
    assert gateway_server._extract_client_ip(request, settings) == "1.2.3.4"


def test_extract_client_ip_real_ip_header() -> None:
    request = _make_request({"X-Real-IP": "5.6.7.8"})
    settings = _settings(trust_proxy_headers=True, trusted_proxies=["203.0.113.9"])
    assert gateway_server._extract_client_ip(request, settings) == "5.6.7.8"


def test_extract_client_ip_ignored_without_trust_flag() -> None:
    """Security: поддельный XFF без trust-флага не влияет на ключ лимитера."""
    request = _make_request({"X-Forwarded-For": "1.2.3.4, 10.0.0.1"})
    assert gateway_server._extract_client_ip(request, _settings()) == "203.0.113.9"


def test_extract_client_ip_invalid_header_falls_back_to_peer() -> None:
    """Security: подделка не-IP значением не попадает в ключ rate-limiter'а."""
    request = _make_request({"X-Forwarded-For": "1.2.3.4, evil.example"})
    settings = _settings(trust_proxy_headers=True, trusted_proxies=["203.0.113.9"])
    assert gateway_server._extract_client_ip(request, settings) == "203.0.113.9"


def test_extract_client_ip_trusted_proxies_whitelist() -> None:
    """Непустой trusted_proxies: заголовок читается только от peer из списка."""
    request = _make_request({"X-Forwarded-For": "1.2.3.4"})
    allowed = _settings(trust_proxy_headers=True, trusted_proxies=["203.0.113.9"])
    assert gateway_server._extract_client_ip(request, allowed) == "1.2.3.4"
    denied = _settings(trust_proxy_headers=True, trusted_proxies=["10.0.0.1"])
    assert gateway_server._extract_client_ip(request, denied) == "203.0.113.9"


def test_extract_client_ip_no_client_and_no_headers() -> None:
    request = _make_request({}, client_host=None)
    settings = _settings(trust_proxy_headers=True, trusted_proxies=["203.0.113.9"])
    assert gateway_server._extract_client_ip(request, settings) is None


def test_trust_proxy_headers_without_trusted_proxies_fails_fast() -> None:
    """FIX(sec-4.1): пустой trusted_proxies при trust=true — ValueError на старте."""
    with pytest.raises(ValueError, match="MCP_TRUSTED_PROXIES"):
        _settings(trust_proxy_headers=True)
    # Выключенный trust с пустым списком — допустим (заголовки не читаются).
    assert _settings(trust_proxy_headers=False).trusted_proxies == []


def test_trusted_proxies_env_comma_split(monkeypatch: pytest.MonkeyPatch) -> None:
    """MCP_TRUSTED_PROXIES="a,b" → список (конвенция env-строк репозитория)."""
    monkeypatch.setenv("MCP_DEV_MODE", "true")
    monkeypatch.setenv("MCP_TRUST_PROXY_HEADERS", "true")
    monkeypatch.setenv("MCP_TRUSTED_PROXIES", "10.0.0.1, 10.0.0.2")
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.trust_proxy_headers is True
        assert settings.trusted_proxies == ["10.0.0.1", "10.0.0.2"]
    finally:
        get_settings.cache_clear()


@pytest.fixture
def make_gateway_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Callable[..., tuple[TestClient, list[str | None]]]]:
    """Фабрика (TestClient, recorded) + spy на set_current_client_ip middleware.

    create_app(server=FastMCP(...)) — минимальная сборка без спеки/IdP;
    get_settings() читает env (lru_cache), поэтому MCP_DEV_MODE/
    MCP_TRUST_PROXY_HEADERS ставятся до сборки, а кэш чистится до и после,
    чтобы настройки не протекали в соседние тесты. ``recorded`` — какие IP
    middleware фактически ставил в contextvar (аргумент сеттера).
    """
    monkeypatch.setenv("MCP_DEV_MODE", "true")
    recorded: list[str | None] = []
    real_setter = gateway_server.set_current_client_ip  # type: ignore[attr-defined]

    def spy(ip: str | None) -> Any:
        recorded.append(ip)
        return real_setter(ip)

    monkeypatch.setattr(gateway_server, "set_current_client_ip", spy)

    def _make(*, trust_proxy_headers: bool) -> tuple[TestClient, list[str | None]]:
        monkeypatch.setenv("MCP_TRUST_PROXY_HEADERS", "true" if trust_proxy_headers else "false")
        # FIX(sec-4.1): trust=true требует явный список доверенных прокси;
        # peer TestClient задаётся реальным IP из этого списка.
        monkeypatch.setenv("MCP_TRUSTED_PROXIES", "192.0.2.1,10.0.0.1")
        get_settings.cache_clear()
        app = gateway_server.create_app(server=FastMCP("wave3"))
        return TestClient(app, client=("192.0.2.1", 50000)), recorded

    yield _make
    get_settings.cache_clear()


def test_middleware_xff_sets_original_client_ip(
    make_gateway_client: Callable[..., tuple[TestClient, list[str | None]]],
) -> None:
    """Регрессия 2.1 (TestClient): XFF «1.2.3.4, 10.0.0.1» → middleware ставит
    в contextvar get_current_client_ip() именно 1.2.3.4, а не peer-адрес прокси."""
    client, recorded = make_gateway_client(trust_proxy_headers=True)
    response = client.get("/health", headers={"X-Forwarded-For": "1.2.3.4, 10.0.0.1"})
    assert response.status_code == 200
    assert recorded[-1] == "1.2.3.4"


def test_middleware_xff_ignored_without_trust(
    make_gateway_client: Callable[..., tuple[TestClient, list[str | None]]],
) -> None:
    """Security (TestClient): поддельный XFF без trust-флага игнорируется."""
    client, recorded = make_gateway_client(trust_proxy_headers=False)
    response = client.get("/health", headers={"X-Forwarded-For": "1.2.3.4, 10.0.0.1"})
    assert response.status_code == 200
    assert recorded[-1] == "192.0.2.1"


# --- 2.2 CircuitBreaker: отмена probe внутри fn() не считается отказом ------------


async def test_probe_cancelled_inside_fn_not_counted_as_failure() -> None:
    """CancelledError в await fn() probe'а: флаг сброшен, _failures не вырос.

    Отмена (shutdown/timeout вызывающего) — не отказ downstream: breaker
    остаётся в half_open (не падает обратно в open), _probe_in_flight снят,
    CancelledError проброшен; следующий успешный вызов закрывает breaker.
    """
    breaker = CircuitBreaker(failure_threshold=1, recovery_timeout=0.05, name="svc")

    async def failing() -> str:
        raise httpx.ConnectError("boom")

    with pytest.raises(httpx.ConnectError):
        await breaker.call(failing)
    assert breaker.state == "open"
    failures_before = breaker._failures
    await asyncio.sleep(0.06)  # recovery_timeout истёк → следующий вызов станет probe'ом

    entered = asyncio.Event()

    async def hanging_probe() -> str:
        entered.set()
        await asyncio.Event().wait()  # висим внутри fn(), ждём отмену
        return "ok"

    task = asyncio.create_task(breaker.call(hanging_probe))
    await asyncio.wait_for(entered.wait(), timeout=2.0)  # probe in flight (fn вызван)
    assert breaker.state == "half_open"

    task.cancel()  # CancelledError доставляется внутрь fn()
    with pytest.raises(asyncio.CancelledError):
        await task

    # Отмена не отказ: _failures не вырос, флаг сброшен, breaker в half_open.
    assert breaker._failures == failures_before
    assert breaker._probe_in_flight is False
    assert breaker.state == "half_open"

    async def ok() -> str:
        return "ok"

    # Следующий вызов снова probe и штатно закрывает breaker.
    assert await asyncio.wait_for(breaker.call(ok), timeout=2.0) == "ok"
    assert breaker.state == "closed"


async def test_parallel_calls_single_probe_and_cancel_releases_flag() -> None:
    """Гонка (критерий приёмки): параллельные call() в half_open + отмена probe.

    N одновременных вызовов: ровно один проходит как probe, остальные получают
    CircuitOpenError (thundering herd закрыт). Отмена probe-задачи не залипает
    флагом _probe_in_flight — следующий вызов снова становится probe'ом и
    штатно закрывает breaker.
    """
    breaker = CircuitBreaker(failure_threshold=1, recovery_timeout=0.05, name="svc")

    async def failing() -> str:
        raise httpx.ConnectError("boom")

    with pytest.raises(httpx.ConnectError):
        await breaker.call(failing)
    assert breaker.state == "open"
    await asyncio.sleep(0.06)  # recovery_timeout истёк → следующий вызов станет probe'ом

    entered = asyncio.Event()

    async def hanging_probe() -> str:
        entered.set()
        await asyncio.Event().wait()  # висим внутри fn(), ждём отмену
        return "ok"

    tasks = [asyncio.create_task(breaker.call(hanging_probe)) for _ in range(8)]
    await asyncio.wait_for(entered.wait(), timeout=2.0)  # probe запущен

    # Остальные запросы должны завершиться CircuitOpenError, пока probe в полёте
    # (bounded wait — детерминизм независимо от планировщика).
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 2.0
    while sum(task.done() for task in tasks) < len(tasks) - 1 and loop.time() < deadline:
        await asyncio.sleep(0.01)

    pending = [task for task in tasks if not task.done()]
    assert len(pending) == 1  # ровно один probe в полёте — лавины проб нет

    pending[0].cancel()  # отмена probe — флаг не должен залипнуть
    results: list[Any] = await asyncio.gather(*tasks, return_exceptions=True)
    cancelled = sum(isinstance(r, asyncio.CancelledError) for r in results)
    open_errors = sum(isinstance(r, CircuitOpenError) for r in results)
    assert cancelled == 1  # отмена проброшена вызывающему
    assert open_errors == len(tasks) - 1

    # Отмена не отказ: флаг сброшен, breaker в half_open; следующий вызов — probe.
    assert breaker._probe_in_flight is False
    assert breaker.state == "half_open"

    async def ok() -> str:
        return "ok"

    assert await asyncio.wait_for(breaker.call(ok), timeout=2.0) == "ok"
    assert breaker.state == "closed"


# --- 2.3 Валидация минимального rate_limit_window ---------------------------------


@pytest.mark.parametrize("window", [0, -5])
def test_rate_limit_window_below_one_rejected(window: int) -> None:
    """Окно < 1s → fail fast: иначе бакет пополняется мгновенно (лимит off)."""
    with pytest.raises(ValidationError, match="RATE_LIMIT_WINDOW"):
        _settings(rate_limit_window=window)


def test_rate_limit_window_min_and_default_ok() -> None:
    assert _settings(rate_limit_window=1).rate_limit_window == 1
    assert _settings().rate_limit_window == 60


# --- Security-регрессии приёмки (auth / ключи rate-limiter'а) ----------------------


async def test_verify_token_rejects_future_nbf(
    jwks: dict[str, Any], make_token: Callable[..., str]
) -> None:
    """Токен с nbf в будущем (дальше leeway) не подтверждается → 401.

    pyjwt проверяет nbf при decode (с учётом leeway); регрессия на то, что
    verify_token не обходит проверку опциями decode.
    """

    async def fetch() -> dict[str, Any]:
        return jwks

    provider = GatewayAuthProvider(
        jwks_fetcher=fetch, audience="mcp-gateway", issuer_url="https://idp.test"
    )
    token = make_token({"nbf": int(time.time()) + 3600})
    assert await provider.verify_token(token) is None


def test_resolve_caller_key_client_id_special_chars() -> None:
    """Спецсимволы в client_id не ломают ключ и не подменяют неймспейсы sub:/ip:."""
    access = SimpleNamespace(client_id="agent:x\r\ninj:ect", claims={})
    assert downstream.resolve_caller_key(access) == "agent:x\r\ninj:ect"


async def test_rate_limiter_subject_special_chars_key_intact() -> None:
    """Ключ лимитера бинарно-безопасен: subject со спецсимволами уходит в backend целиком."""

    class _CapturingBackend:
        def __init__(self) -> None:
            self.key: str | None = None

        async def allow(self, key: str, limit: int, window_seconds: float) -> RateLimitResult:
            self.key = key
            return RateLimitResult(allowed=True, remaining=limit, retry_after=0.0)

    backend = _CapturingBackend()
    limiter = RateLimiter(limit=5, window_seconds=60.0, backend=backend)  # type: ignore[arg-type]
    result = await limiter.check("agent:x\r\ninj:ect")
    assert result.allowed is True
    assert backend.key == "agent:x\r\ninj:ect"  # ни обрезки, ни подмены неймспейса
