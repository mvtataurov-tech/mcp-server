"""In-process реестр метрик (шаг 6).

Counters / latency / gauges в словарях на процесс; ``GET /metrics`` отдаёт
JSON-снимок. Ключи — prometheus-style (``name{label=value}``), поэтому
экспорт в текстовый формат Prometheus — вопрос недели 3, а не переписывания.
Зависимостей нет намеренно: минимальный кастом вместо тянущего prometheus_client.
"""

import logging
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)


def _label_key(name: str, labels: dict[str, Any]) -> str:
    """``name{service=billing}`` — стабильный ключ счётчика/латентности."""
    if not labels:
        return name
    rendered = ",".join(f"{key}={value}" for key, value in sorted(labels.items()))
    return f"{name}{{{rendered}}}"


class MetricsRegistry:
    """Минимальный реестр: counters + latency(count/sum/max) + gauges."""

    def __init__(self) -> None:
        self._counters: dict[str, int] = {}
        # ключ → [count, sum_seconds, max_seconds]
        self._latency: dict[str, list[float]] = {}
        # секция → функция-поставщик gauge-значений
        self._gauges: list[tuple[str, Callable[[], dict[str, Any]]]] = []

    def incr(self, name: str, amount: int = 1, **labels: Any) -> None:
        """Counter += amount (дефолт 1); amount — для сумм вроде upload_bytes_total."""
        key = _label_key(name, labels)
        self._counters[key] = self._counters.get(key, 0) + amount

    def observe_latency(self, name: str, seconds: float, **labels: Any) -> None:
        key = _label_key(name, labels)
        entry = self._latency.setdefault(key, [0.0, 0.0, 0.0])
        entry[0] += 1
        entry[1] += seconds
        entry[2] = max(entry[2], seconds)

    def register_gauge(self, section: str, fn: Callable[[], dict[str, Any]]) -> None:
        """Gauge-секция (напр. circuit_breaker): значение тянется на snapshot."""
        self._gauges.append((section, fn))

    def snapshot(self) -> dict[str, Any]:
        gauges: dict[str, dict[str, Any]] = {}
        for section, fn in self._gauges:
            try:
                gauges.setdefault(section, {}).update(fn())
            except Exception as exc:  # noqa: BLE001 — сбой gauge ≠ падение /metrics
                # FIX: S112 — сбой gauge-провайдера логируем, а не глотаем молча.
                logger.debug("gauge %s не обновлён: %s", section, exc)
                continue
        return {
            "counters": dict(self._counters),
            "latency_seconds": {
                key: {"count": entry[0], "sum": round(entry[1], 6), "max": round(entry[2], 6)}
                for key, entry in self._latency.items()
            },
            "gauges": gauges,
        }

    def reset(self) -> None:
        """Только для тестов/отладки."""
        self._counters.clear()
        self._latency.clear()
