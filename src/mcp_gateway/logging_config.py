"""Production-ready логирование (12-Factor App).

Три компонента поверх stdlib ``logging`` (без тяжёлых фреймворков):

* ``setup_logging(log_level, log_format)`` — единая настройка корневого логгера:
  ``json`` (PROD) — одна JSON-строка на событие с полями ``timestamp``, ``level``,
  ``message``, ``request_id``, ``service`` (python-json-logger); ``text`` (DEV) —
  читаемый формат с request_id. Вывод — stdout, как требует 12-Factor.
  Логгеры uvicorn переводятся на наши хендлеры (propagate, без своего
  dictConfig — в ``main()`` передаётся ``uvicorn.Config(log_config=None)``).

* ``SecretMaskingFilter`` — гарантированное маскирование секретов ДО
  форматирования: Bearer/JWT-токены и присваивания password/secret/api_key
  заменяются на ``***`` в ``record.msg``, ``record.args`` и тексте traceback
  (``exc_info`` рендерится и маскируется заранее). Сбой фильтра не роняет
  приложение: fallback на исходную строку + однократный warning.

* ``RequestIDFilter`` + ``request_id_var`` — сквозной correlation ID:
  middleware (server.py) кладёт в contextvar валидный входящий ``X-Request-ID``
  либо свежий uuid4; фильтр добавляет ``request_id`` и ``service`` в каждую
  запись, включая записи библиотек.

Фильтры вешаются на ХЕНДЛЕР, а не на логгер: так они применяются ко всем
записям, достигающим вывода (включая propagate от uvicorn/httpx), и маскирование
нельзя обойти логгером без хендлера.
"""

import logging
import re
import sys
import traceback
from contextvars import ContextVar

# Сквозной идентификатор запроса; ставится middleware'ом server.py.
request_id_var: ContextVar[str | None] = ContextVar("mcp_request_id", default=None)

SERVICE_NAME = "mcp-gateway"

# Bearer + JWT (header.payload[.signature]) — паттерн из ТЗ.
_BEARER_RE = re.compile(
    r"Bearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.?[A-Za-z0-9\-_]*", re.IGNORECASE
)
# JWT без префикса Bearer (compact serialization начинается с base64url '{"').
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
# Присваивания секретов в свободном тексте (password=..., secret: ...).
_SECRET_ASSIGN_RE = re.compile(
    r"\b(password|passwd|secret|client_secret|api_key)\s*[=:]\s*\S+", re.IGNORECASE
)

# Однократный warning о сбое маскирования (защита от рекурсии/шторма логов).
_masking_failure_reported = False


def _mask_secrets(text: str) -> str:
    """Заменяет токены и секреты на ``***`` (порядок: Bearer → JWT → присваивания)."""
    text = _BEARER_RE.sub("Bearer ***", text)
    text = _JWT_RE.sub("***", text)
    return _SECRET_ASSIGN_RE.sub(r"\1=***", text)


class SecretMaskingFilter(logging.Filter):
    """Маскирует секреты в msg/args/traceback ДО форматирования записи.

    Устойчив к сбоям: при неожиданной ошибке запись остаётся как есть
    (fallback по ТЗ), один раз логируется warning о сбое маскирования.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        global _masking_failure_reported
        try:
            if isinstance(record.msg, str):
                record.msg = _mask_secrets(record.msg)
            if record.args:
                if isinstance(record.args, dict):
                    record.args = {
                        key: _mask_secrets(value) if isinstance(value, str) else value
                        for key, value in record.args.items()
                    }
                elif isinstance(record.args, tuple):
                    record.args = tuple(
                        _mask_secrets(arg) if isinstance(arg, str) else arg for arg in record.args
                    )
            if record.exc_info:
                # Formatter рендерит exc_info при форматировании — маскируем
                # заранее и подменяем готовым текстом (exc_text).
                rendered = "".join(traceback.format_exception(*record.exc_info))
                record.exc_text = _mask_secrets(rendered)
                record.exc_info = None
        except Exception as exc:  # noqa: BLE001 — фильтр не должен ронять вывод логов
            if not _masking_failure_reported:
                _masking_failure_reported = True
                logging.getLogger(__name__).warning(
                    "SecretMaskingFilter: сбой маскирования (%s) — запись оставлена как есть",
                    type(exc).__name__,
                )
        return True


class RequestIDFilter(logging.Filter):
    """Добавляет в запись request_id (из contextvar) и service."""

    def filter(self, record: logging.LogRecord) -> bool:
        # Динамические поля записи (читаются форматтером через record.__dict__);
        # прямое присваивание атрибутов не объявлено в typeshed LogRecord.
        record.__dict__["request_id"] = request_id_var.get() or "-"
        record.__dict__["service"] = SERVICE_NAME
        return True


_PER_REQUEST_SDK_LOGGERS = ("mcp.server.lowlevel.server", "mcp.server.streamable_http")


def setup_logging(log_level: str, log_format: str) -> None:
    """Настраивает корневой логгер: stdout, JSON/text, фильтры request_id/маскирование.

    Идемпотентна: повторный вызов заменяет хендлеры. Логгеры uvicorn
    освобождаются от собственных хендлеров и propagates в корень — форматтеры
    едины для приложения и сервера (uvicorn.Config должен получать
    ``log_config=None``).
    """
    if log_format not in ("text", "json"):
        raise ValueError(f"log_format должен быть 'text' или 'json', получено {log_format!r}")
    numeric_level = logging.getLevelName(log_level.upper())
    if not isinstance(numeric_level, int):
        numeric_level = logging.INFO

    formatter: logging.Formatter
    if log_format == "json":
        try:
            from pythonjsonlogger.json import JsonFormatter
        except ImportError:  # pragma: no cover — python-json-logger 2.x
            # Ветка для python-json-logger 2.x (в lock-версии 4.x не исполняется):
            # модуль-алиас реэкспортирует неявно — mypy strict требует ignore.
            from pythonjsonlogger.jsonlogger import (  # type: ignore[attr-defined]
                JsonFormatter as JsonFormatter,  # noqa: PLC0414 — реэкспорт для mypy
            )

        formatter = JsonFormatter(
            "%(asctime)s %(levelname)s %(message)s %(request_id)s %(service)s",
            rename_fields={"asctime": "timestamp", "levelname": "level"},
        )
    else:
        formatter = logging.Formatter(
            "%(asctime)s %(levelname)-8s [%(request_id)s] %(name)s: %(message)s"
        )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    # Порядок важен: request_id проставляется до маскирования (обе — до форматирования).
    handler.addFilter(RequestIDFilter())
    handler.addFilter(SecretMaskingFilter())

    root = logging.getLogger()
    for existing in root.handlers[:]:
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(numeric_level)

    # SDK пишет по две INFO-строки на каждый запрос (начало и закрытие stateless-
    # транспорта) — основной объём логов под нагрузкой; видны только на DEBUG.
    sdk_level = logging.NOTSET if numeric_level <= logging.DEBUG else logging.WARNING
    for name in _PER_REQUEST_SDK_LOGGERS:
        logging.getLogger(name).setLevel(sdk_level and max(sdk_level, numeric_level))

    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers = []
        uvicorn_logger.propagate = True


def _reset_masking_failure_flag() -> None:
    """Только для тестов: разрешить повторный warning о сбое маскирования."""
    global _masking_failure_reported
    _masking_failure_reported = False


__all__ = [
    "SERVICE_NAME",
    "RequestIDFilter",
    "SecretMaskingFilter",
    "request_id_var",
    "setup_logging",
]
