#!/usr/bin/env python3
"""Dev IdP для локальной проверки mcp-gateway (stdlib + pyjwt, без внешних сервисов).

Три эндпоинта:
  GET  /jwks.json   — публичные ключи (RSA-пара генерируется на старте);
  POST /token       — token endpoint: grant_type=token-exchange (RFC 8693 stub)
                      и client_credentials; выдаёт JWT с aud=<запрошенный>;
  GET  /dev/token   — минт ВХОДЯЩЕГО токена для curl/smoke:
                      ?sub=user-42&client_id=agent-x&scopes=mcp.invoke&aud=mcp-server

Запуск:  uv run python scripts/dev_idp.py [--port 8090]
Секретов нет: ключ генерируется в памяти процесса, kid фиксированный.
"""

import argparse
import base64
import json
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric import rsa

KID = "dev-key-1"
DEFAULT_EXPIRES_IN = 300


def _b64url(value: int) -> str:
    length = (value.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(value.to_bytes(length, "big")).decode().rstrip("=")


class DevIdP:
    def __init__(self, port: int) -> None:
        self.port = port
        self.issuer = f"http://localhost:{port}"
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def jwks(self) -> dict[str, Any]:
        numbers = self._key.public_key().public_numbers()
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": KID,
                    "use": "sig",
                    "alg": "RS256",
                    "n": _b64url(numbers.n),
                    "e": _b64url(numbers.e),
                }
            ]
        }

    def mint(
        self,
        *,
        audience: str,
        scopes: list[str],
        sub: str = "dev-user",
        client_id: str | None = None,
    ) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "aud": audience,
            "sub": sub,
            "scopes": scopes,
            "scope": " ".join(scopes),
            "iat": now,
            "exp": now + DEFAULT_EXPIRES_IN,
        }
        if client_id:
            claims["client_id"] = client_id
        return pyjwt.encode(claims, self._key, algorithm="RS256", headers={"kid": KID})

    @staticmethod
    def _decode_unverified(token: str) -> dict[str, Any]:
        """Claims subject-токена без проверки подписи (stub IdP доверяет себе же)."""
        try:
            claims: dict[str, Any] = pyjwt.decode(
                token, options={"verify_signature": False}
            )
            return claims if isinstance(claims, dict) else {}
        except Exception:  # noqa: BLE001
            return {}

    def handle_token_request(self, form: dict[str, str]) -> dict[str, Any]:
        grant = form.get("grant_type", "")
        audience = form.get("audience") or "default-api"
        scope_raw = form.get("scope", "")
        scopes = scope_raw.split() if scope_raw else []

        sub = "dev-user"
        client_id: str | None = None
        subject_token = form.get("subject_token", "")
        if subject_token:
            subject_claims = self._decode_unverified(subject_token)
            sub = str(subject_claims.get("sub", sub))
            client_id = subject_claims.get("client_id")  # type: ignore[assignment]
            if not scopes:
                raw = subject_claims.get("scopes") or []
                scopes = [str(s) for s in raw] if isinstance(raw, list) else []

        token = self.mint(
            audience=audience, scopes=scopes, sub=sub, client_id=client_id
        )
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": DEFAULT_EXPIRES_IN,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            # grant эхо'ом — удобно смотреть в логах, какой grant пришёл.
            "_debug_grant": grant,
        }


def make_handler(idp: DevIdP) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/jwks.json":
                self._send_json(idp.jwks())
            elif parsed.path == "/dev/token":
                params = dict(urllib.parse.parse_qsl(parsed.query))
                scopes = [s for s in params.get("scopes", "mcp.invoke").split(",") if s]
                token = idp.mint(
                    audience=params.get("aud", "mcp-server"),
                    scopes=scopes,
                    sub=params.get("sub", "dev-user"),
                    client_id=params.get("client_id"),
                )
                self._send_json({"access_token": token, "token_type": "Bearer"})
            else:
                self._send_json({"error": "not_found"}, status=404)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/token":
                self._send_json({"error": "not_found"}, status=404)
                return
            length = int(self.headers.get("Content-Length", 0))
            form = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode()))
            # Токен в логах не печатаем — только grant/audience/scope.
            print(
                f"[dev-idp] POST /token grant={form.get('grant_type')} "
                f"aud={form.get('audience')} scope={form.get('scope')!r}",
                flush=True,
            )
            self._send_json(idp.handle_token_request(form))

        def log_message(self, fmt: str, *args: Any) -> None:
            pass  # приглушаем стандартный access-log

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="Dev IdP для mcp-gateway")
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()

    idp = DevIdP(args.port)
    server = ThreadingHTTPServer(("", args.port), make_handler(idp))
    print(
        f"[dev-idp] issuer={idp.issuer} jwks={idp.issuer}/jwks.json "
        f"token={idp.issuer}/token (Ctrl+C — стоп)",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
