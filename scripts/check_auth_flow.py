#!/usr/bin/env python3
"""Шаг 9: локальная end-to-end проверка auth flow в одном процессе.

Без внешних сервисов и без реальных секретов:
  * mock IdP — scripts/dev_idp.py (JWKS + token exchange; RSA-пара генерируется
    в памяти процесса, kid фиксированный);
  * mock billing — FastAPI внутри скрипта: клиенты/платежи + эхо decoded claims
    обменного токена (aud/scope/sub/token_prefix), чтобы видеть, что вниз ушёл
    НЕ входящий токен, а обменный с правильной audience от имени пользователя;
  * gateway — mcp_gateway.server.create_app() c env-конфигом и временным
    services.yaml (billing → mock).

Сценарий: минт JWT (aud=mcp-server) → 401 без токена → tools/list →
find_customer_by_identifier / get_customer_recent_payments → redacted-отчёт
(какие scopes, какая audience вниз, сколько записей, нет ли passthrough).

Запуск:  uv run python scripts/check_auth_flow.py [--keep-alive]
Код возврата: 0 — все проверки, 1 — есть упавшие.
"""

import argparse
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import jwt as pyjwt
import uvicorn
from fastapi import FastAPI, HTTPException, Request

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

from dev_idp import DevIdP, make_handler  # noqa: E402

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    mark = "\033[32mPASS\033[0m" if ok else "\033[31mFAIL\033[0m"
    print(f"  [{mark}] {name}" + (f" — {detail}" if detail else ""), flush=True)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


# --- mock billing ------------------------------------------------------------

_BILLING_CUSTOMERS = [
    {"customer_id": "c-1", "name": "Demo Customer", "email": "demo@example.com"},
]
_BILLING_PAYMENTS = [
    {
        "payment_id": f"pay-{i}",
        "amount": 100.0 * i,
        "currency": "RUB",
        "status": "succeeded",
        "paid_at": f"2026-12-{10 + i:02d}T10:00:00Z",
    }
    for i in range(1, 6)
]


def _auth_echo(request: Request) -> dict[str, Any]:
    """Что реально получил billing по Authorization (claims без проверки подписи).

    Токен целиком никуда не печатается — только префикс и безопасные claims.
    """
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return {"present": False}
    token = header.removeprefix("Bearer ").strip()
    try:
        claims: dict[str, Any] = pyjwt.decode(token, options={"verify_signature": False})
    except Exception:  # noqa: BLE001 — мок не валидирует, а эхо'ит
        claims = {}
    return {
        "present": True,
        "token_prefix": token[:12],
        # FIX: 12-символьный префикс одинаков у любых RS256-JWT (общий base64
        # заголовка) и не различает токены; для проверки «не passthrough»
        # сравниваем SHA-256 (необратим, токен не раскрывается).
        "token_sha256": hashlib.sha256(token.encode()).hexdigest()[:16],
        "aud": claims.get("aud"),
        "scope": claims.get("scope"),
        "sub": claims.get("sub"),
    }


def make_billing_mock() -> FastAPI:
    app = FastAPI(title="billing-mock (check_auth_flow)")

    @app.get("/customers")
    async def search_customers(  # noqa: ANN001 — query-параметры из спеки
        request: Request, email: str | None = None
    ) -> list[dict[str, Any]]:
        found = [c for c in _BILLING_CUSTOMERS if not email or c["email"] == email]
        echo = _auth_echo(request)
        return [{**customer, "downstream_auth": echo} for customer in found]

    @app.get("/customers/{customer_id}")
    async def get_customer(customer_id: str, request: Request) -> dict[str, Any]:
        for customer in _BILLING_CUSTOMERS:
            if customer["customer_id"] == customer_id:
                return {**customer, "downstream_auth": _auth_echo(request)}
        raise HTTPException(status_code=404, detail=f"customer {customer_id} not found")

    @app.get("/customers/{customer_id}/payments")
    async def get_payments(customer_id: str, limit: int = 10) -> list[dict[str, Any]]:
        for customer in _BILLING_CUSTOMERS:
            if customer["customer_id"] == customer_id:
                return _BILLING_PAYMENTS[:limit]
        raise HTTPException(status_code=404, detail=f"customer {customer_id} not found")

    return app


# --- раннеры (uvicorn в фоновых потоках) --------------------------------------


class _ThreadedUvicorn(uvicorn.Server):
    """uvicorn без signal-обработчиков — работаем в фоновом потоке."""

    def install_signal_handlers(self) -> None:
        return None


def _run_uvicorn(app: FastAPI, port: int) -> _ThreadedUvicorn:
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = _ThreadedUvicorn(config)
    threading.Thread(target=server.run, daemon=True).start()
    return server


def _wait_http(url: str, deadline_seconds: float = 30.0) -> bool:
    """Ждёт 200 на url (liveness-подобная проверка своего же мока)."""
    deadline = time.monotonic() + deadline_seconds
    while time.monotonic() < deadline:
        try:
            if httpx.get(url, timeout=2.0).status_code == 200:
                return True
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    return False


def _wait_gateway_ready(url: str, deadline_seconds: float = 30.0) -> bool:
    """/ready всегда 200 — смотрим на тело (status=ready, не not_ready)."""
    deadline = time.monotonic() + deadline_seconds
    while time.monotonic() < deadline:
        try:
            body = httpx.get(url, timeout=2.0).text
            if '"ready"' in body and "not_ready" not in body:
                return True
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    return False


# --- MCP JSON-RPC поверх streamable HTTP (как в smoke.py) ---------------------


def parse_mcp(resp: httpx.Response) -> dict[str, Any] | None:
    """Достаёт JSON-RPC ответ из streamable HTTP (plain json или SSE data:)."""
    text = resp.text.strip()
    if not text:
        return None
    try:
        parsed: Any = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        pass
    for line in text.splitlines():
        if line.startswith("data:"):
            payload = line[len("data:") :].strip()
            try:
                data: Any = json.loads(payload)
            except ValueError:
                continue
            if isinstance(data, dict) and ("result" in data or "error" in data):
                return data
    return None


def rpc(
    gateway: str, method: str, params: dict[str, Any] | None = None, token: str | None = None
) -> httpx.Response:
    headers = dict(MCP_HEADERS)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    return httpx.post(f"{gateway}/mcp", headers=headers, json=body, timeout=30.0)


def result_text(rpc_response: dict[str, Any] | None) -> str:
    """Склеивает content[].text из результата tools/call."""
    if not rpc_response or "result" not in rpc_response:
        return json.dumps(rpc_response or {})
    result = rpc_response["result"]
    chunks: list[str] = []
    for item in result.get("content", []) if isinstance(result, dict) else []:
        if isinstance(item, dict) and item.get("type") == "text":
            chunks.append(str(item.get("text", "")))
    return "\n".join(chunks) or json.dumps(result)


def payload_of(rpc_response: dict[str, Any] | None) -> dict[str, Any]:
    """tools/call → распарсенный dict результата (пустой при мусоре)."""
    try:
        data = json.loads(result_text(rpc_response))
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


# --- main ----------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(description="Локальная проверка auth flow mcp-gateway")
    parser.add_argument(
        "--keep-alive", action="store_true", help="не останавливать стек после отчёта"
    )
    args = parser.parse_args()

    idp_port, billing_port, gateway_port = _free_port(), _free_port(), _free_port()

    print("== 1. Mock IdP (JWKS + token exchange, ключи в памяти) ==")
    idp = DevIdP(idp_port)
    httpd = ThreadingHTTPServer(("127.0.0.1", idp_port), make_handler(idp))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    print("== 2. Mock billing ==")
    _run_uvicorn(make_billing_mock(), billing_port)
    check(
        "mock billing поднялся (openapi.json)",
        _wait_http(f"http://127.0.0.1:{billing_port}/openapi.json"),
        f"port={billing_port}",
    )

    print("== 3. Gateway (auth + token exchange, временные политики) ==")
    with tempfile.TemporaryDirectory(prefix="mcp-gw-check-") as tmpdir:
        services_path = Path(tmpdir) / "services.yaml"
        services_path.write_text(
            "\n".join(
                [
                    "services:",
                    "  - name: billing",
                    f"    base_url: http://127.0.0.1:{billing_port}",
                    "    audience: api://billing",
                    f"    spec_url: http://127.0.0.1:{billing_port}/openapi.json",
                    "    scopes_read: [billing.read]",
                    "    scopes_write: [billing.write]",
                    "    timeout: 15.0",
                ]
            ),
            encoding="utf-8",
        )
        # Секрет — плейсхолдер только для этого процесса (mock IdP его не проверяет).
        os.environ.update(
            {
                "MCP_AUTH_ENABLED": "true",
                "MCP_OIDC_ISSUER_URL": idp.issuer,
                "MCP_OIDC_JWKS_URL": f"{idp.issuer}/jwks.json",
                "MCP_RESOURCE_AUDIENCE": "mcp-server",
                "MCP_TOKEN_EXCHANGE_URL": f"{idp.issuer}/token",
                "MCP_TOKEN_EXCHANGE_CLIENT_ID": "dev-gateway",
                "MCP_TOKEN_EXCHANGE_CLIENT_SECRET": "check-auth-only-not-a-secret",
                "MCP_SERVICES_CONFIG_PATH": str(services_path),
                "MCP_LOG_LEVEL": "WARNING",
            }
        )

        from mcp_gateway.server import create_app  # noqa: E402 — импорт после env-конфига

        gateway_server = _run_uvicorn(create_app(), gateway_port)
        check(
            "gateway /ready → ready",
            _wait_gateway_ready(f"http://127.0.0.1:{gateway_port}/ready"),
            f"port={gateway_port}",
        )

        gateway = f"http://127.0.0.1:{gateway_port}"

        print("== 4. Входящий JWT (минт на mock IdP) ==")
        user_token = idp.mint(
            audience="mcp-server", scopes=["billing.read"], sub="user-42", client_id="agent-x"
        )
        incoming_prefix = user_token[:12]
        incoming_sha256 = hashlib.sha256(user_token.encode()).hexdigest()[:16]

        anon = rpc(
            gateway,
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "check-auth-flow", "version": "0"},
            },
        )
        check("POST /mcp без Bearer → 401", anon.status_code == 401, f"status={anon.status_code}")

        print("== 5. tools/list с Bearer ==")
        listed = parse_mcp(rpc(gateway, "tools/list", token=user_token))
        tool_names: list[str] = []
        if isinstance(listed, dict) and isinstance(listed.get("result"), dict):
            tool_names = [str(t.get("name", "")) for t in listed["result"].get("tools", [])]
        expected_tools = {"find_customer_by_identifier", "get_customer_recent_payments"}
        check(
            "billing-tools в tools/list",
            expected_tools <= set(tool_names),
            f"найдены: {sorted(expected_tools & set(tool_names))}",
        )

        print("== 6. find_customer_by_identifier (user-scoped вызов) ==")
        found = payload_of(
            parse_mcp(
                rpc(
                    gateway,
                    "tools/call",
                    {
                        "name": "find_customer_by_identifier",
                        "arguments": {"identifier": "demo@example.com"},
                    },
                    token=user_token,
                )
            )
        )
        items = found.get("items") if isinstance(found.get("items"), list) else []
        echo: dict[str, Any] = (
            dict(items[0].get("downstream_auth", {})) if items and isinstance(items[0], dict) else {}
        )
        check(
            "вернулся 1 клиент, truncated=false",
            found.get("total") == 1 and found.get("truncated") is False,
            f"total={found.get('total')}",
        )

        print("== 7. get_customer_recent_payments (2 downstream-эндпоинта) ==")
        payments_result = payload_of(
            parse_mcp(
                rpc(
                    gateway,
                    "tools/call",
                    {
                        "name": "get_customer_recent_payments",
                        "arguments": {"customer_id": "c-1"},
                    },
                    token=user_token,
                )
            )
        )
        recent = payments_result.get("recent_payments")
        recent_total = recent.get("total") if isinstance(recent, dict) else None
        check(
            "5 платежей в recent_payments",
            recent_total == 5,
            f"total={recent_total}",
        )

        print()
        print("== Redacted-отчёт ==")
        print(
            "  входящий токен : aud=mcp-server sub=user-42 scopes=['billing.read'] "
            f"prefix={incoming_prefix}…"
        )
        if echo:
            downstream_aud = echo.get("aud")
            downstream_scope = echo.get("scope")
            downstream_sub = echo.get("sub")
            downstream_prefix = echo.get("token_prefix")
            print(
                f"  downstream     : service=billing aud={downstream_aud} "
                f"scope={downstream_scope!r} sub={downstream_sub} prefix={downstream_prefix}…"
            )
            no_passthrough = (
                echo.get("present") is True
                and downstream_aud == "api://billing"
                and "billing.read" in str(downstream_scope or "")
                and downstream_sub == "user-42"
                and echo.get("token_sha256") != incoming_sha256
            )
            check(
                "downstream получил ОБМЕННЫЙ токен (aud=api://billing, sub сохранён)",
                bool(no_passthrough),
                f"aud={downstream_aud} scope={downstream_scope!r}",
            )
        else:
            check("downstream получил обменный токен", False, "нет downstream_auth в ответе")

        failed = [name for name, ok, _ in RESULTS if not ok]
        print()
        if failed:
            print(
                f"\033[31mИТОГ: {len(RESULTS) - len(failed)}/{len(RESULTS)} pass, "
                f"упало: {', '.join(failed)}\033[0m"
            )
        else:
            print(f"\033[32mИТОГ: все {len(RESULTS)} проверок пройдены\033[0m")

        if not args.keep_alive:
            gateway_server.should_exit = True
            httpd.shutdown()

    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()