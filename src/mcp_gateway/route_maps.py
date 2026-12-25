"""Route maps для FastMCP.from_openapi — общие и per-service.

Порядок важен: первое совпадение побеждает (семантика fastmcp 2.x):

1. Служебные пути никогда не инструменты (даже с тегом agent).
2. Деструктивные/служебные методы — exclude. TRACE нет в Literal HttpMethod
   fastmcp, но dataclass его не валидирует — runtime ок.
3. Белый список: теги ``agent`` → прямые инструменты.
4. Длинный хвост → exclude (доступен через invoke_operation).

``build_service_route_maps(policy)`` отличается от BASE только пунктом 2:
пока ``expose_destructive=false``, DELETE исключается наряду с TRACE/OPTIONS;
при true DELETE с тегом agent может стать инструментом.
"""

import re

from fastmcp.server.providers.openapi import MCPType, OpenAPITool, RouteMap
from fastmcp.utilities.openapi.models import HttpMethod, HTTPRoute
from mcp.types import ToolAnnotations

from .service_policy import ServicePolicy

# FIX(N3): единый источник правил исключений — используется и route maps,
# и фильтрацией индекса meta-tools (index.build_index), чтобы search/describe/
# invoke не видели служебные пути и деструктивные/служебные методы.
# Покрывает и голый префикс (/health), и вложенные пути (/health/...): служебные
# эндпоинты не должны быть доступны ни прямым инструментом, ни через meta-tools.
# FIX(S2): сегмент служебного имени ловится на ЛЮБОЙ глубине и без учёта регистра
# (/v1/admin/users, /api/internal/jobs, /Admin/x): раньше регулярное выражение
# проверяло только верхний уровень и оставляло такие пути в инструментах/индексе.
_EXCLUDED_PATH_RE = re.compile(r"(?i)^/(?:[^/]+/)*(?:internal|admin|health)(?:/.*)?$")
_ALWAYS_EXCLUDED_METHODS = frozenset({"TRACE", "OPTIONS"})


def is_excluded_path(path: str) -> bool:
    """Служебный путь (сегмент internal/admin/health на любой глубине) — не инструмент."""
    return bool(_EXCLUDED_PATH_RE.match(path))


def is_excluded_method(method: str, expose_destructive: bool = False) -> bool:
    """TRACE/OPTIONS исключены всегда; DELETE — пока не включён expose_destructive."""
    normalized = method.upper()
    if normalized in _ALWAYS_EXCLUDED_METHODS:
        return True
    return normalized == "DELETE" and not expose_destructive


BASE_ROUTE_MAPS: list[RouteMap] = [
    # 1. Служебные пути — никогда не инструменты (единый источник с индексом).
    RouteMap(pattern=_EXCLUDED_PATH_RE.pattern, mcp_type=MCPType.EXCLUDE),
    # 2. Деструктивные/служебные методы.
    RouteMap(methods=["DELETE", "TRACE", "OPTIONS"], mcp_type=MCPType.EXCLUDE),
    # 3. Белый список: прямыми инструментами становятся только теги agent.
    RouteMap(tags={"agent"}, mcp_type=MCPType.TOOL),
    # 4. Длинный хвост — не инструменты, а цель для invoke_operation.
    RouteMap(pattern=r".*", mcp_type=MCPType.EXCLUDE),
]


def build_service_route_maps(policy: ServicePolicy) -> list[RouteMap]:
    """Route maps per-service с учётом ``expose_destructive`` политики."""
    # FIX: fastmcp 2.14+ типизирует RouteMap.methods как list[HttpMethod];
    # list[str] больше не принимается mypy.
    # FIX(N3): правила исключений — из общих хелперов (единый источник с индексом).
    candidates: list[HttpMethod] = ["DELETE", "TRACE", "OPTIONS"]
    excluded_methods = [
        method for method in candidates if is_excluded_method(method, policy.expose_destructive)
    ]
    return [
        RouteMap(pattern=_EXCLUDED_PATH_RE.pattern, mcp_type=MCPType.EXCLUDE),
        RouteMap(methods=excluded_methods, mcp_type=MCPType.EXCLUDE),
        RouteMap(tags={"agent"}, mcp_type=MCPType.TOOL),
        RouteMap(pattern=r".*", mcp_type=MCPType.EXCLUDE),
    ]


_READ_METHODS = frozenset({"GET", "HEAD"})
# Для шлюза: такому инструменту достаточно read-scopes.
READ_ONLY = ToolAnnotations(readOnlyHint=True)


def mark_read_only(route: HTTPRoute, component: object) -> None:
    """``mcp_component_fn`` для from_openapi: GET/HEAD-инструменты — только чтение."""
    if isinstance(component, OpenAPITool) and route.method.upper() in _READ_METHODS:
        component.annotations = READ_ONLY
