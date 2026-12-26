"""Production-ready логирование: маскирование секретов, request_id, JSON-вывод."""

import json
import logging
import sys
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mcp_gateway.logging_config import (
    RequestIDFilter,
    SecretMaskingFilter,
    request_id_var,
    setup_logging,
)
from mcp_gateway.server import _RequestIDMiddleware

# acceptance-пример из ТЗ (фикстура, не секрет)
ACCEPTANCE_TOKEN = (
    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)
TOKEN_SIGNATURE = "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


@pytest.fixture(autouse=True)
def restore_root_logging() -> Iterator[None]:
    """setup_logging меняет корневой логгер — возвращаем как было после теста."""
    root = logging.getLogger()
    handlers = root.handlers[:]
    level = root.level
    uvicorn_state = {
        name: (logging.getLogger(name).handlers[:], logging.getLogger(name).propagate)
        for name in ("uvicorn", "uvicorn.error", "uvicorn.access")
    }
    yield
    root.handlers = handlers
    root.setLevel(level)
    for name, (old_handlers, old_propagate) in uvicorn_state.items():
        logger = logging.getLogger(name)
        logger.handlers = old_handlers
        logger.propagate = old_propagate


def _record(msg: str, args: tuple[Any, ...] | None = None) -> logging.LogRecord:
    return logging.LogRecord("test", logging.INFO, __file__, 1, msg, args, None)


# --- SecretMaskingFilter -------------------------------------------------------


def test_masking_bearer_in_msg_and_args() -> None:
    masking = SecretMaskingFilter()

    record = _record("User token: %s", (ACCEPTANCE_TOKEN,))
    assert masking.filter(record) is True
    assert record.args == ("Bearer ***",)

    record = _record(f"User token: {ACCEPTANCE_TOKEN}")
    masking.filter(record)
    assert record.msg == "User token: Bearer ***"
    assert TOKEN_SIGNATURE not in str(record.msg)


def test_masking_standalone_jwt_and_secret_assignments() -> None:
    masking = SecretMaskingFilter()
    record = _record(
        "jwt=%s password=hunter2 client_secret: abc123",
        (ACCEPTANCE_TOKEN.removeprefix("Bearer "),),
    )
    masking.filter(record)
    assert record.args == ("***",)
    assert "hunter2" not in str(record.msg)
    assert "abc123" not in str(record.msg)
    assert "password=***" in str(record.msg)


def test_masking_exc_info_traceback() -> None:
    masking = SecretMaskingFilter()
    try:
        raise ValueError(f"upstream rejected {ACCEPTANCE_TOKEN}")
    except ValueError:
        record = logging.LogRecord(
            "test", logging.ERROR, __file__, 1, "failed", None, sys.exc_info()
        )
    masking.filter(record)
    assert record.exc_info is None  # traceback заранее отрендерен и замаскирован
    assert record.exc_text is not None
    assert "Bearer ***" in record.exc_text
    assert TOKEN_SIGNATURE not in record.exc_text


def test_masking_failure_falls_back_and_warns(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_gateway import logging_config

    logging_config._reset_masking_failure_flag()

    def broken_mask(text: str) -> str:
        raise RuntimeError("regex exploded")

    monkeypatch.setattr(logging_config, "_mask_secrets", broken_mask)
    masking = SecretMaskingFilter()
    record = _record(f"User token: {ACCEPTANCE_TOKEN}")
    with caplog.at_level(logging.WARNING, logger="mcp_gateway.logging_config"):
        assert masking.filter(record) is True  # не роняет приложение
    assert record.msg == f"User token: {ACCEPTANCE_TOKEN}"  # fallback на исходную строку
    assert any("сбой маскирования" in r.message for r in caplog.records)


# --- RequestIDFilter -----------------------------------------------------------


def test_request_id_filter_reads_contextvar() -> None:
    rid = RequestIDFilter()
    token = request_id_var.set("req-abc-123")
    try:
        record = _record("hello")
        assert rid.filter(record) is True
        assert record.__dict__["request_id"] == "req-abc-123"
        assert record.__dict__["service"] == "mcp-gateway"
    finally:
        request_id_var.reset(token)
    record = _record("outside request")
    rid.filter(record)
    assert record.__dict__["request_id"] == "-"


# --- Интеграция: middleware + JSON-вывод ----------------------------------------


def _app_with_log_route() -> FastAPI:
    app = FastAPI()
    app.add_middleware(_RequestIDMiddleware)
    route_logger = logging.getLogger("test.logging.route")

    @app.get("/ping")
    async def ping() -> dict[str, bool]:
        route_logger.info("hello from route")
        return {"ok": True}

    return app


def test_json_output_contains_request_id_and_service(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging("INFO", "json")
    client = TestClient(_app_with_log_route())
    response = client.get("/ping", headers={"X-Request-ID": "test-123"})

    assert response.status_code == 200
    assert response.headers["x-request-id"] == "test-123"
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    record = next(item for item in lines if item.get("message") == "hello from route")
    assert record["request_id"] == "test-123"
    assert record["service"] == "mcp-gateway"
    assert record["level"] == "INFO"
    assert "timestamp" in record


def test_acceptance_masking_in_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging("INFO", "json")
    app = FastAPI()
    app.add_middleware(_RequestIDMiddleware)
    route_logger = logging.getLogger("test.logging.mask")

    @app.get("/leak")
    async def leak() -> dict[str, bool]:
        route_logger.info("User token: %s", ACCEPTANCE_TOKEN)
        return {"ok": True}

    TestClient(app).get("/leak")
    out = capsys.readouterr().out
    assert "User token: Bearer ***" in out
    assert TOKEN_SIGNATURE not in out
    for line in out.splitlines():
        if line.strip():
            json.loads(line)  # каждая строка — валидный JSON


def test_text_output_contains_request_id(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging("INFO", "text")
    client = TestClient(_app_with_log_route())
    client.get("/ping", headers={"X-Request-ID": "test-123"})
    out = capsys.readouterr().out
    assert "[test-123]" in out
    assert "hello from route" in out


def test_malicious_request_id_is_replaced(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging("INFO", "json")
    client = TestClient(_app_with_log_route())
    response = client.get("/ping", headers={"X-Request-ID": "evil\r\ninjected"})
    assert response.status_code == 200
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    record = next(item for item in lines if item.get("message") == "hello from route")
    assert record["request_id"] != "evil\r\ninjected"
    assert len(record["request_id"]) == 32  # свежий uuid4().hex


def test_setup_logging_rejects_unknown_format() -> None:
    with pytest.raises(ValueError, match="log_format"):
        setup_logging("INFO", "xml")


@pytest.mark.parametrize(
    ("level", "shown"),
    [("DEBUG", logging.DEBUG), ("INFO", logging.WARNING), ("ERROR", logging.ERROR)],
)
def test_sdk_per_request_loggers_are_quiet_above_debug(level: str, shown: int) -> None:
    """Две INFO-строки SDK на каждый запрос видны только на DEBUG."""
    setup_logging(level, "text")

    for name in ("mcp.server.lowlevel.server", "mcp.server.streamable_http"):
        assert logging.getLogger(name).getEffectiveLevel() == shown
    setup_logging("INFO", "text")
