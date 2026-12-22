"""FIX(sliding-window): time-based скользящее окно CircuitBreaker + телеметрия.

Критерии приёмки: 4 отказа + 6 успехов (40%) не открывают breaker при пороге
50%, 6 отказов + 4 успеха (60%) — открывают; устаревшие записи окна очищаются;
минимальный объём вызовов защищает от одиночных сбоев; метрики переходов/вызовов
и числовой gauge состояний работают через инъекцию MetricsRegistry.
"""

import asyncio

import httpx
import pytest

from mcp_gateway.config import Settings
from mcp_gateway.metrics import MetricsRegistry
from mcp_gateway.resilience import CircuitBreaker, CircuitBreakerRegistry, CircuitOpenError


async def _fail(breaker: CircuitBreaker) -> None:
    """Один отказ; после открытия breaker допускается CircuitOpenError."""

    async def boom() -> None:
        raise httpx.ConnectError("down")

    with pytest.raises((httpx.ConnectError, CircuitOpenError)):
        await breaker.call(boom)


async def _ok(breaker: CircuitBreaker) -> None:
    async def ok() -> str:
        return "ok"

    assert await breaker.call(ok) == "ok"


async def test_failure_rate_below_threshold_stays_closed() -> None:
    # 4 отказа + 6 успехов = 40% < 50%: доля никогда не достигает порога.
    breaker = CircuitBreaker(name="svc", failure_threshold=5, recovery_timeout=60)
    for action in (_ok, _ok, _fail, _ok, _fail, _ok, _fail, _ok, _fail, _ok):
        await action(breaker)
    assert breaker.state == "closed"


async def test_failure_rate_above_threshold_opens() -> None:
    # 6 отказов + 4 успеха = 60% >= 50%: чередование с успехами не спасает
    # (старый счётчик «подряд» здесь не сработал бы никогда). После открытия
    # оставшиеся отказы отклоняются breaker'ом (_fail допускает оба исхода).
    breaker = CircuitBreaker(name="svc", failure_threshold=5, recovery_timeout=60)
    for _ in range(4):
        await _ok(breaker)
    for _ in range(6):
        await _fail(breaker)
    assert breaker.state == "open"


async def test_acceptance_example_with_min_volume_10() -> None:
    # Буквальный пример из ТЗ: оценка ровно на 10 вызовах (min volume = 10).
    lenient = CircuitBreaker(name="a", failure_threshold=10, recovery_timeout=60)
    for _ in range(4):
        await _fail(lenient)
    for _ in range(6):
        await _ok(lenient)
    assert lenient.state == "closed"  # 40% < 50%

    strict = CircuitBreaker(name="b", failure_threshold=10, recovery_timeout=60)
    for _ in range(5):
        await _fail(strict)
    for _ in range(4):
        await _ok(strict)
    await _fail(strict)  # 10-й вызов: 6 отказов/10 = 60% >= 50% → open
    assert strict.state == "open"


async def test_min_volume_protects_from_single_glitch() -> None:
    # 4 отказа подряд = 100%, но объём окна < failure_threshold=5 — не открываем.
    breaker = CircuitBreaker(name="svc", failure_threshold=5, recovery_timeout=60)
    for _ in range(4):
        await _fail(breaker)
    assert breaker.state == "closed"
    await _fail(breaker)  # 5-й отказ: объём набран, 100% >= 50%
    assert breaker.state == "open"


async def test_expired_outcomes_are_evicted() -> None:
    breaker = CircuitBreaker(
        name="svc", failure_threshold=4, recovery_timeout=60, sliding_window_seconds=0.05
    )
    for _ in range(3):
        await _fail(breaker)
    assert breaker.state == "closed"  # объём 3 < 4
    await asyncio.sleep(0.06)  # все три отказа вышли из окна
    await _fail(breaker)
    # Без очистки было бы 4 отказа/4 вызова = 100% → open; с очисткой объём 1.
    assert breaker.state == "closed"
    for _ in range(3):
        await _fail(breaker)
    assert breaker.state == "open"  # 4 свежих отказа: 100% >= 50%, объём 4


async def _noop() -> None:
    return None


async def test_telemetry_counters_and_gauge() -> None:
    metrics = MetricsRegistry()
    registry = CircuitBreakerRegistry(metrics=metrics)
    breaker = CircuitBreaker(name="svc", failure_threshold=1, recovery_timeout=60)
    registry.register(breaker)

    await _ok(breaker)
    await _fail(breaker)  # открывает (1 отказ, 100%)
    with pytest.raises(CircuitOpenError):
        await breaker.call(_noop)  # отклонён без вызова fn

    snapshot = metrics.snapshot()
    counters = snapshot["counters"]
    assert counters["mcp_circuit_breaker_calls_total{result=success,service=svc}"] == 1
    assert counters["mcp_circuit_breaker_calls_total{result=failure,service=svc}"] == 1
    assert counters["mcp_circuit_breaker_calls_total{result=rejected,service=svc}"] == 1
    assert counters["mcp_circuit_breaker_state_changes_total{service=svc,target_state=open}"] == 1
    assert snapshot["gauges"]["mcp_circuit_breaker_state"] == {"svc": 2}


def test_registry_applies_window_settings() -> None:
    registry = CircuitBreakerRegistry(sliding_window_seconds=10.0, failure_rate_threshold=0.9)
    breaker = CircuitBreaker(name="svc")
    registry.register(breaker)
    assert breaker.sliding_window_seconds == 10.0
    assert breaker.failure_rate_threshold == 0.9


def test_config_defaults_and_validation() -> None:
    settings = Settings(_env_file=None, auth_enabled=False)  # type: ignore[call-arg]
    assert settings.cb_window_seconds == 60
    assert settings.cb_failure_rate_threshold == 0.5
    with pytest.raises(ValueError):
        Settings(_env_file=None, auth_enabled=False, cb_window_seconds=0)  # type: ignore[call-arg]
    with pytest.raises(ValueError):
        Settings(_env_file=None, auth_enabled=False, cb_failure_rate_threshold=1.5)  # type: ignore[call-arg]


def test_breaker_rejects_invalid_window_params() -> None:
    with pytest.raises(ValueError, match="sliding_window_seconds"):
        CircuitBreaker(sliding_window_seconds=0)
    with pytest.raises(ValueError, match="failure_rate_threshold"):
        CircuitBreaker(failure_rate_threshold=0.0)
