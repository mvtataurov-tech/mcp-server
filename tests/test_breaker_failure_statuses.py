"""FIX(bug-2.2): статусы HTTP и circuit breaker.

4xx (400/401/403/404/429 по умолчанию) не инкрементируют счётчик сбоев —
один некорректный запрос пользователя не открывает breaker для всех.
Отказы: транспортные ошибки, 502/503/504 (все 5xx при count_500,
429 при count_429 — opt-in).
"""

import httpx
import pytest

from mcp_gateway.config import Settings
from mcp_gateway.resilience import CircuitBreaker, CircuitBreakerRegistry, guarded_response


def _breaker(registry: CircuitBreakerRegistry) -> CircuitBreaker:
    breaker = CircuitBreaker(name="svc", failure_threshold=1, recovery_timeout=60.0)
    registry.register(breaker)
    return breaker


async def _call(breaker: CircuitBreaker, status: int) -> httpx.Response:
    async def fn() -> httpx.Response:
        return httpx.Response(status)

    return await guarded_response(breaker, fn)


@pytest.mark.parametrize("status", [400, 401, 403, 404, 429])
async def test_4xx_does_not_open_breaker(status: int) -> None:
    breaker = _breaker(CircuitBreakerRegistry())
    for _ in range(3):
        response = await _call(breaker, status)
        assert response.status_code == status
    assert breaker.state == "closed"


@pytest.mark.parametrize("status", [502, 503, 504])
async def test_5xx_opens_breaker_and_passes_response(status: int) -> None:
    breaker = _breaker(CircuitBreakerRegistry())
    response = await _call(breaker, status)
    assert response.status_code == status
    assert breaker.state == "open"


async def test_500_default_lenient_count_500_strict() -> None:
    lenient = _breaker(CircuitBreakerRegistry(count_500=False))
    await _call(lenient, 500)
    assert lenient.state == "closed"

    strict = _breaker(CircuitBreakerRegistry(count_500=True))
    await _call(strict, 500)
    assert strict.state == "open"


async def test_429_count_429_opt_in() -> None:
    default = _breaker(CircuitBreakerRegistry())
    await _call(default, 429)
    assert default.state == "closed"

    strict = _breaker(CircuitBreakerRegistry(count_429=True))
    await _call(strict, 429)
    assert strict.state == "open"


async def test_transport_error_opens_breaker() -> None:
    breaker = _breaker(CircuitBreakerRegistry())

    async def fn() -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    with pytest.raises(httpx.ConnectError):
        await guarded_response(breaker, fn)
    assert breaker.state == "open"


def test_cb_count_429_default_false() -> None:
    settings = Settings(_env_file=None, auth_enabled=False)  # type: ignore[call-arg]
    assert settings.cb_count_429 is False
