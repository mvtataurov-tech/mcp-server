"""Курированные tools под реальные сценарии (кастомный слой недели 2).

* whoami()        — кто вызвал: client_id, scopes, ключевые claims.
                    Сырой токен НЕ возвращается (гигиена контекста/логов).
* list_services() — подключённые downstream-сервисы и их auth-политики.
"""

import logging
from typing import Any

from fastmcp import FastMCP

from .route_maps import READ_ONLY
from .service_policy import ServicePolicy

logger = logging.getLogger(__name__)

# Claims, которые можно показывать агенту (без токена и служебного мусора).
_SAFE_CLAIMS = ("sub", "client_id", "iss", "exp", "iat", "aud", "tenant_id")


def _current_access_token() -> Any | None:
    try:
        from fastmcp.server.dependencies import get_access_token
    except ImportError:  # pragma: no cover
        return None
    try:
        return get_access_token()
    except Exception:  # noqa: BLE001
        return None


def register_curated_tools(mcp: FastMCP, *, policies: tuple[ServicePolicy, ...] = ()) -> None:
    """Регистрирует whoami и list_services на корневом сервере."""

    async def whoami() -> dict[str, Any]:
        access = _current_access_token()
        if access is None or not getattr(access, "token", None):
            return {
                "error": "no_auth_context",
                "message": ("Запрос пришёл без Bearer-токена (dev-mode) или вне MCP-контекста."),
            }
        claims = getattr(access, "claims", None) or {}
        safe_claims = {
            key: claims[key] for key in _SAFE_CLAIMS if isinstance(claims, dict) and key in claims
        }
        return {
            "client_id": str(getattr(access, "client_id", None) or "unknown"),
            "scopes": list(getattr(access, "scopes", None) or []),
            "claims": safe_claims,
        }

    mcp.tool(
        name="whoami",
        annotations=READ_ONLY,
        description=(
            "Кто вызывает gateway: client_id, scopes и ключевые claims текущего "
            "Bearer-токена. Полезно для отладки авторизации (сырой токен не возвращается)."
        ),
    )(whoami)

    async def list_services() -> list[dict[str, Any]]:
        return [
            {
                "name": policy.name,
                "audience": policy.audience,
                "scopes_read": list(policy.scopes_read),
                "scopes_write": list(policy.scopes_write),
            }
            for policy in policies
        ]

    mcp.tool(
        name="list_services",
        annotations=READ_ONLY,
        description=(
            "Подключённые downstream-сервисы: имя, audience и read/write scopes. "
            "Используйте перед вызовами сервисных инструментов."
        ),
    )(list_services)
