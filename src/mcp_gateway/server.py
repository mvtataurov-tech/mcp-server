"""Основной MCP-сервер mcp-gateway.

Собирает корневой FastMCP как OAuth 2.1 resource server (``auth=...``),
регистрирует meta-tools, курированные tools (whoami/list_services + billing)
и монтирует per-service sub-серверы (``FastMCP.from_openapi`` + ``mount``);
транспорт — Streamable HTTP в ASGI-приложении (FastAPI), путь ``/mcp``,
режим stateless. Плюс /health, /ready и /metrics.

Конфигурация недели 2 (всё опционально, дефолты = поведение недели 1):
  * MCP_OIDC_JWKS_URL / MCP_RESOURCE_AUDIENCE — защита входящих Bearer;
  * MCP_REQUIRED_SCOPES — scopes, обязательные для вызова tools;
  * MCP_TOKEN_EXCHANGE_* + MCP_SERVICES_CONFIG_PATH — вызовы сервисам
    от имени пользователя с правильной audience/scopes.

State backends (Redis опционален, docs/state-backends.md):
  * MCP_TOKEN_CACHE_BACKEND=none|memory|redis (дефолт memory);
  * MCP_RATE_LIMIT_BACKEND=off|local|redis   (дефолт local, per-pod);
  * MCP_CIRCUIT_BREAKER_BACKEND=local        (per-pod, всегда);
  * MCP_REDIS_URL — только если какой-то backend=redis (fail fast на старте).

Redis-клиенты бэкендов — свой RESP-клиент (resp_client.py); при остановке
приложения закрываются вместе с httpx-клиентом в cleanup-стеке lifespan.

FIX(S2/S3) wiring (create_app / create_server):
  * http-middleware ставит IP клиента из Starlette Request в contextvar
    (downstream.set_current_client_ip) — fallback-ключ rate-limiter'а, когда у
    токена нет client_id/sub; без него ip:-ветка resolve_caller_key мертва.
    FIX(2.1): за балансировщиком request.client.host — адрес прокси, поэтому
    IP извлекается через _extract_client_ip (X-Forwarded-For / X-Real-IP при
    MCP_TRUST_PROXY_HEADERS=true и доверенном peer из MCP_TRUSTED_PROXIES);
  * CircuitBreakerRegistry агрегирует breaker'ы всех сервисов (legacy,
    per-service, billing-executor); любой breaker в состоянии open → /ready
    отдаёт 503, и Kubernetes выводит pod из балансировки, пока downstream не
    восстановится (half_open probe отказом не считается — см. resilience.py).

FIX(async-spec): load_spec/mount_services/create_server — корутины (async-загрузка
спеки через httpx.AsyncClient вместо блокирующего httpx.get). create_app остаётся
синхронной точкой входа (main(), TestClient, scripts) — async-сборка дефолтного
сервера исполняется через _run_build.
"""

import asyncio
import functools
import hmac
import ipaddress
import logging
import re
import signal
import tempfile
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager, suppress
from typing import Any, TypeVar
from urllib.parse import urlparse

import httpx
import uvicorn
from fastapi import APIRouter, FastAPI
from fastmcp import FastMCP
from fastmcp.server.auth import AuthProvider
from fastmcp.server.http import StarletteWithLifespan, create_streamable_http_app
from fastmcp.server.providers.openapi import RouteMap
from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .auth import GatewayAuthProvider, build_auth_provider
from .backends import (
    build_rate_limiter_backend,
    build_token_cache,
    describe_backends,
    warn_if_redis_insecure,
)
from .billing_tools import register_billing_tools
from .config import Settings, check_secure_url, get_settings
from .curated_tools import register_curated_tools
from .downstream import (
    make_service_client,
    reset_current_client_ip,
    set_current_client_ip,
)
from .health import get_health_router
from .index import build_index
from .logging_config import request_id_var, setup_logging
from .meta_limit import MetaToolRateLimitMiddleware
from .meta_tools import register_meta_tools
from .metrics import MetricsRegistry
from .preprocess import preprocess_spec
from .ratelimit import RateLimiter
from .resilience import CircuitBreaker, CircuitBreakerRegistry
from .route_maps import BASE_ROUTE_MAPS, mark_read_only
from .service_policy import ServicePolicy, load_service_policies
from .services_server import mount_services
from .spec_loader import load_spec
from .token_exchange import (
    TokenExchangeClient,
    make_client_authenticator,
)
from .upload import UPLOAD_BODY_OVERHEAD_BYTES, create_upload_router

logger = logging.getLogger(__name__)

# Алиас для существующих тестов/отладки; источник истины — route_maps.py.
ROUTE_MAPS: list[RouteMap] = BASE_ROUTE_MAPS

T = TypeVar("T")


def _run_build(coro: Coroutine[Any, Any, T]) -> T:
    """Исполняет корутину сборки из синхронной фабрики create_app.

    FIX(async-spec): load_spec/mount_services/create_server стали асинхронными
    (httpx.AsyncClient вместо блокирующего httpx.get), но create_app остаётся
    синхронной точкой входа (main(), TestClient-тесты, scripts/check_auth_flow).
    Без запущенного loop'а корутина исполняется через asyncio.run; если create_app
    вызвали изнутри работающего loop'а — блокирующий wait внутри чужого loop'а
    невозможен, поэтому сборка уезжает в отдельный поток со своим loop'ом.

    Loop-safety: все создаваемые при сборке объекты (httpx.AsyncClient, FastMCP,
    RespClient с asyncio.Lock) ленивы к соединениям — привязка к loop'у происходит
    при первом использовании, а не при создании, поэтому cross-loop передача
    результатов сборки безопасна.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _base_url(spec: dict[str, Any]) -> str | None:
    """Базовый URL из servers[0] спеки (None, если серверы не объявлены)."""
    servers = spec.get("servers") or []
    if not isinstance(servers, list) or not servers:
        return None
    first = servers[0]
    url = str(first.get("url", "")) if isinstance(first, dict) else ""
    if "{" in url:
        # Шаблонизированный сервер (https://{env}.api...): подстановку переменных
        # не делаем — фиксируем как есть и просим объявить конкретный URL.
        logger.warning("servers[0].url содержит шаблонные переменные: %s", url)
    return url or None


def _enforce_allowed_host(url: str, settings: Settings, label: str) -> None:
    """FIX(audit2-8): хост URL должен входить в MCP_ALLOWED_HOSTS (если список задан)."""
    allowed = {host.lower() for host in settings.allowed_hosts}
    if not allowed:
        return
    host = (urlparse(url).hostname or "").lower()
    if host not in allowed:
        raise ValueError(f"{label}: хост {host!r} не входит в MCP_ALLOWED_HOSTS")


def _validate_startup_config(
    settings: Settings,
    policies: Sequence[ServicePolicy],
    token_exchange: TokenExchangeClient | None,
) -> None:
    """Проверки конфигурации на старте (FIX(audit2-2/8/10)).

    * auth включён, сервисы заданы, а token exchange нет — вызовы сервисов будут
      отклонены (TokenExchangeNotConfiguredError); громкая ошибка в лог;
    * base_url сервисов проверяются по MCP_ALLOWED_HOSTS; http:// предупреждается;
    * открытый /metrics при включённом auth — предупреждение.
    """
    if settings.auth_enabled and policies and token_exchange is None:
        logger.error(
            "MCP_AUTH_ENABLED=true и services.yaml задан, но token exchange не настроен "
            "(MCP_TOKEN_EXCHANGE_URL/CLIENT_ID/CLIENT_SECRET): вызовы сервисов будут отклонены"
        )
    if settings.openapi_spec_url:
        if not settings.allow_insecure_urls:
            check_secure_url(settings.openapi_spec_url, "MCP_OPENAPI_SPEC_URL")  # FIX(audit4-3)
        _enforce_allowed_host(settings.openapi_spec_url, settings, "openapi_spec_url")
    for policy in policies:
        _enforce_allowed_host(policy.base_url, settings, f"сервис {policy.name}")
        if policy.spec_url:
            # FIX(audit4-3): спека сервиса — тоже доверенный вход (набор инструментов).
            if not settings.allow_insecure_urls:
                check_secure_url(policy.spec_url, f"spec_url сервиса {policy.name}")
            _enforce_allowed_host(policy.spec_url, settings, f"spec_url сервиса {policy.name}")
        if urlparse(policy.base_url).scheme == "http" and token_exchange is not None:
            logger.warning(
                "Сервис %s: base_url по http:// — обменный токен уходит без TLS", policy.name
            )
    # FIX(audit3-8): allowlist хостов распространяется и на URL IdP/JWKS.
    for label, url in (
        ("token_exchange_url", settings.token_exchange_url),
        ("oidc_jwks_url", settings.oidc_jwks_url),
    ):
        if url:
            _enforce_allowed_host(str(url), settings, label)
    # FIX(audit3-8): опечатка в списке критичных сервисов молча отключала бы проверку.
    known = {policy.name for policy in policies} | {"legacy"}
    unknown = [name for name in settings.ready_required_services if name not in known]
    if unknown:
        logger.warning("MCP_READY_REQUIRED_SERVICES: неизвестные сервисы %s", unknown)
    # Опечатка в upload-allowlist молча отключала бы upload для сервиса.
    if settings.upload_enabled and settings.upload_allowed_services:
        policy_names = {policy.name for policy in policies}
        unknown_upload = [n for n in settings.upload_allowed_services if n not in policy_names]
        if unknown_upload:
            logger.warning("MCP_UPLOAD_ALLOWED_SERVICES: неизвестные сервисы %s", unknown_upload)
    # FIX(audit3-3): без списка критичных сервисов отказ любого из них выводит под из
    # балансировки; при нескольких сервисах это стоит задать явно.
    if len(policies) > 1 and not settings.ready_required_services:
        logger.warning(
            "MCP_READY_REQUIRED_SERVICES не задан: открытый breaker любого сервиса даст /ready 503"
        )
    if settings.auth_enabled and settings.ready_verbose_errors:
        logger.warning(
            "MCP_READY_VERBOSE_ERRORS=true: /ready раскрывает тексты ошибок; в production задайте false"
        )
    if settings.auth_enabled and not settings.metrics_token:
        logger.warning("/metrics открыт без токена: задайте MCP_METRICS_TOKEN")


def _make_http_client(
    base_url: str | None, timeout: float, limits: httpx.Limits | None = None
) -> httpx.AsyncClient:
    """Фабрика клиента: в свежем httpx base_url=None больше не принимается,
    поэтому передаём ключ только когда URL реально есть."""
    kwargs: dict[str, Any] = {}
    if base_url:
        kwargs["base_url"] = base_url
    if limits is not None:
        kwargs["limits"] = limits
    return httpx.AsyncClient(timeout=timeout, **kwargs)


def _make_jwks_probe(jwks_url: str) -> Callable[[], Awaitable[None]]:
    """Probe JWKS для /ready (шаг 7): один GET, бросает при не-2xx."""

    async def probe() -> None:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(jwks_url)
            response.raise_for_status()

    return probe


def _valid_ip(candidate: str) -> bool:
    """Корректный ли IP-адрес (валидация заголовков прокси, FIX 2.1)."""
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def _parse_networks(
    entries: Sequence[str],
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """trusted_proxies → сети (одиночный IP = /32 или /128; CIDR поддержан, FIX(S4)).

    Некорректные записи пропускаются с предупреждением (не роняют запрос).
    """
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in entries:
        try:
            networks.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError:
            logger.warning("trusted_proxies: некорректная запись %r пропущена", entry)
    return networks


def _ip_in(
    candidate: str, networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]
) -> bool:
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return any(addr in net for net in networks if net.version == addr.version)


def _extract_client_ip(request: Request, settings: Settings) -> str | None:
    """IP клиента с учётом заголовков доверенного прокси (FIX 2.1, FIX(S4)).

    За балансировщиком ``request.client.host`` — адрес самого прокси. При
    ``trust_proxy_headers=true`` IP берётся из X-Forwarded-For / X-Real-IP,
    но только если peer — доверенный прокси.

    FIX(S4): при непустом ``trusted_proxies`` (одиночные IP и CIDR) цепочка XFF
    разбирается справа налево: доверенные прокси пропускаются, первый
    недоверенный адрес и есть клиент. Левый элемент XFF задаёт сам клиент, и
    брать его вслепую нельзя (подделка ключа rate limiter'а). FIX(sec-4.1):
    ``trust_proxy_headers=true`` с пустым ``trusted_proxies`` запрещено
    валидатором Settings (fail fast на старте) — прежний режим «доверять
    любому peer» позволял подделку IP напрямую с клиента. Ветка пустого
    списка ниже оставлена только для совместимости с прямыми вызовами.

    Returns:
        IP клиента либо None, если неизвестен (нет client и нет заголовков).
    """
    peer = request.client.host if request.client else None
    if not settings.trust_proxy_headers:
        return peer
    networks = _parse_networks(settings.trusted_proxies)
    restricted = bool(settings.trusted_proxies)
    if restricted and not (peer is not None and _ip_in(peer, networks)):
        return peer
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        hops = [hop.strip() for hop in forwarded_for.split(",") if hop.strip()]
        if restricted:
            for hop in reversed(hops):
                if not _valid_ip(hop):
                    logger.warning(
                        "X-Forwarded-For: некорректный IP %r (peer=%s) — откат на client.host",
                        hop,
                        peer,
                    )
                    return peer
                if not _ip_in(hop, networks):
                    return hop
            return peer
        candidate = hops[0] if hops else ""
        if _valid_ip(candidate):
            return candidate
        logger.warning(
            "X-Forwarded-For: некорректный IP %r (peer=%s) — откат на client.host",
            candidate,
            peer,
        )
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        candidate = real_ip.strip()
        if _valid_ip(candidate):
            return candidate
        logger.warning(
            "X-Real-IP: некорректный IP %r (peer=%s) — откат на client.host", candidate, peer
        )
    return peer


# Входящий X-Request-ID принимается только в безопасном формате (защита от
# log injection через заголовок); иначе генерируется свежий uuid4.
_REQUEST_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")


class _RequestIDMiddleware:
    """Сквозной correlation ID для логов (чистый ASGI, logging_config.py).

    Берёт валидный входящий ``X-Request-ID`` или генерирует uuid4, ставит в
    contextvar на время запроса (finally/reset) и эхом возвращает в ответе.
    RequestIDFilter добавляет request_id в каждую запись лога.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(
        self, scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        incoming = Headers(scope=scope).get("x-request-id", "")
        request_id = incoming if _REQUEST_ID_RE.fullmatch(incoming) else uuid.uuid4().hex
        token = request_id_var.set(request_id)

        async def _send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["X-Request-ID"] = request_id
            await send(message)

        try:
            await self.app(scope, receive, _send)
        finally:
            request_id_var.reset(token)


# Chunked-тело до 1 МБ живёт в памяти spool'а, больше — на диске (FIX(upload)).
_SPOOL_MAX_SIZE = 1_048_576
# Chunk-размер replay'а спуленного тела приложению.
_REPLAY_CHUNK_BYTES = 64 * 1024


class _MaxBodyMiddleware:
    """Лимит размера тела входящего запроса (чистый ASGI, FIX(audit6-3)).

    Проверяет ``Content-Length`` и считает байты при потоковом чтении (chunked);
    при превышении отвечает 413, не дочитывая тело. ``max_bytes <= 0`` — без лимита.

    FIX(upload): ``path_max_bytes`` — per-path лимиты (точное совпадение пути):
    /upload получает MCP_UPLOAD_MAX_BYTES + запас на multipart-обвязку, остальные
    роуты сохраняют глобальный лимит. Chunked-тело спулится в SpooledTemporaryFile
    (>1 МБ — на диск): 10-МБ загрузка без Content-Length не буферизуется в RAM;
    семантика FIX(audit8-1) сохранена (избыточный хвост → 413 без вызова приложения).
    """

    def __init__(
        self, app: Any, max_bytes: int, path_max_bytes: Mapping[str, int] | None = None
    ) -> None:
        self.app = app
        self._max = max_bytes
        self._path_max = dict(path_max_bytes or {})

    async def __call__(
        self, scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        max_bytes = self._path_max.get(scope.get("path", ""), self._max)
        if max_bytes <= 0:
            await self.app(scope, receive, send)
            return
        declared = Headers(scope=scope).get("content-length")
        if (
            declared is not None
            and declared.isascii()
            and declared.isdigit()
            and int(declared) > max_bytes
        ):
            await self._reject(send)
            return
        if declared is None:
            # FIX(audit8-1): тело без Content-Length (chunked) читаем целиком до лимита и
            # только потом отдаём приложению. Иначе валидный префикс, за которым идёт
            # избыточный хвост, исполнялся бы (tool-вызов), а клиент получал 413.
            with tempfile.SpooledTemporaryFile(max_size=_SPOOL_MAX_SIZE) as spool:
                total = 0
                while True:
                    message = await receive()
                    if message["type"] != "http.request":
                        # disconnect до конца тела: приложению нечего исполнять.
                        return
                    chunk = message.get("body", b"")
                    total += len(chunk)
                    if total > max_bytes:
                        logger.warning(
                            "Тело запроса превысило лимит (%d байт); запрос отклонён", max_bytes
                        )
                        await self._reject(send)
                        return
                    spool.write(chunk)
                    if not message.get("more_body", False):
                        break
                spool.seek(0)
                remaining = total
                exhausted = False

                async def _replay() -> Any:
                    nonlocal remaining, exhausted
                    if exhausted:
                        return await receive()
                    data = spool.read(min(_REPLAY_CHUNK_BYTES, remaining)) if remaining else b""
                    remaining -= len(data)
                    exhausted = remaining <= 0
                    return {"type": "http.request", "body": data, "more_body": not exhausted}

                await self.app(scope, _replay, send)
            return
        received = 0
        exceeded = False
        rejected = False

        async def _receive() -> Any:
            nonlocal received, exceeded
            if exceeded:
                return {"type": "http.request", "body": b"", "more_body": False}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > max_bytes:
                    # Исключение из receive приложение превращает в 400/500, а disconnect
                    # даёт трассировку в слое mcp: отдаём пустой конец тела, ответ 413
                    # подставляем в _send.
                    exceeded = True
                    return {"type": "http.request", "body": b"", "more_body": False}
            return message

        async def _send(message: Any) -> None:
            nonlocal rejected
            if exceeded:
                if not rejected:
                    rejected = True
                    await self._reject(send)
                return
            await send(message)

        try:
            await self.app(scope, _receive, _send)
        except Exception as exc:
            if not exceeded:
                raise
            # FIX(audit7-3): одна строка вместо трассировки слоя fastmcp/anyio.
            logger.warning(
                "Тело запроса превысило лимит; приложение прервано: %s", type(exc).__name__
            )
        if exceeded and not rejected:
            await self._reject(send)

    async def _reject(self, send: Callable[..., Any]) -> None:
        body = b'{"error":"request_too_large"}'
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class _ClientIPMiddleware:
    """Ставит IP клиента в contextvar на время запроса (чистый ASGI, FIX(P4))."""

    def __init__(self, app: Any, settings: Settings) -> None:
        self.app = app
        self._settings = settings

    async def __call__(
        self, scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]
    ) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        token = set_current_client_ip(_extract_client_ip(Request(scope), self._settings))
        try:
            await self.app(scope, receive, send)
        finally:
            reset_current_client_ip(token)


def _register_backend_cleanup(cleanup: list[Callable[[], Awaitable[None]]], *backends: Any) -> None:
    """Redis-клиенты state-бэкендов — в cleanup-стек приложения.

    RedisTokenCache/RedisRateLimiter держат по соединению своего RespClient
    на процесс; при остановке закрываем их вместе с httpx-клиентом. Объекты
    без ``aclose()`` (memory/local/off/noop) молча пропускаются.
    """
    for backend in backends:
        if backend is None:
            continue
        aclose = getattr(backend, "aclose", None)
        if callable(aclose):
            cleanup.append(aclose)


def _build_token_exchange(
    settings: Settings, metrics: MetricsRegistry | None = None
) -> TokenExchangeClient | None:
    """TokenExchangeClient из настроек; None — dev-mode без обмена.

    Секрет берётся только из env (MCP_TOKEN_EXCHANGE_CLIENT_SECRET);
    стратегия аутентификации клиента — MCP_TOKEN_EXCHANGE_CLIENT_AUTH;
    кэш — build_token_cache(settings): none|memory|redis (Redis опционален,
    backend=redis без URL падает ещё на валидации Settings).

    FIX(N6): ``metrics`` — для counter сбоев кэша (деградация видна в /metrics).
    """
    if not (
        settings.token_exchange_url
        and settings.token_exchange_client_id
        and settings.token_exchange_client_secret
    ):
        logger.info(
            "Token exchange не настроен (MCP_TOKEN_EXCHANGE_*) — "
            "вызовы сервисам пойдут без Bearer (dev-mode)"
        )
        return None
    return TokenExchangeClient(
        token_url=settings.token_exchange_url,
        client_id=settings.token_exchange_client_id,
        client_secret=settings.token_exchange_client_secret,
        cache=build_token_cache(settings),
        leeway=settings.token_cache_safety_margin_seconds,
        client_auth=make_client_authenticator(
            settings.token_exchange_client_auth,
            client_id=settings.token_exchange_client_id,
            client_secret=settings.token_exchange_client_secret,
        ),
        max_cache_ttl=settings.token_cache_max_ttl_seconds,
        metrics=metrics,
        limits=settings.http_limits(),
        ignore_sub=settings.token_cache_ignore_sub,
    )


async def create_server(
    spec: dict[str, Any] | None = None,
    *,
    client: httpx.AsyncClient | None = None,
    settings: Settings | None = None,
    services: Sequence[ServicePolicy] = (),
    service_specs: dict[str, dict[str, Any]] | None = None,
    token_exchange: TokenExchangeClient | None = None,
    rate_limiter: RateLimiter | None = None,
    rate_limiter_factory: Callable[[ServicePolicy], Any] | None = None,
    auth_provider: AuthProvider | None = None,
    metrics: MetricsRegistry | None = None,
    cleanup: list[Callable[[], Awaitable[None]]] | None = None,
    breaker_registry: CircuitBreakerRegistry | None = None,
) -> FastMCP:
    """Создаёт корневой FastMCP: meta-tools + curated tools + mount сервисов.

    Если ``spec`` не передана (или упала на загрузке) — сервер стартует
    только с meta-tools; проблема специфицируется вызывающей стороной и
    попадает в лог/отчёт, а не чинится самописным резолвером.

    ``auth_provider`` передаётся в конструктор/from_openapi: transport-level
    защиту (401 на /mcp) и проброс claims делает fastmcp.

    FIX(N2): при наличии legacy-спеки и настроенном token exchange meta-tools
    (и from_openapi) получают клиент через ``make_service_client`` — вызовы
    идут через scopes → rate limit → token exchange → breaker, а не «голый»
    httpx. Без audience для legacy — fail closed (invoke_operation вернёт
    actionable error-dict). Dev-mode (без exchange) сохраняет passthrough.

    FIX(N7): ``cleanup`` — стек очистки; внутренний/legacy клиент и клиенты
    сервисов/billing регистрируются и закрываются при shutdown.

    FIX(S3): ``breaker_registry`` — реестр readiness-пробы /ready; legacy-
    breaker регистрируется здесь же и пробрасывается в billing-tools и
    смонтированные сервисы (их breaker'ы агрегируются в /ready → 503 при open).

    FIX(async-spec): ``async def`` — mount_services грузит спеки сервисов через
    httpx.AsyncClient; вызывающая сторона обязана await'нуть (create_app делает
    это через _run_build, тесты — напрямую).
    """
    settings = settings or get_settings()
    registry = metrics if metrics is not None else MetricsRegistry()
    operations = build_index(spec) if spec is not None else []
    # FIX(S5): auth включён (передан провайдер) → отсутствие токена вызывающего
    # в downstream-хуках — отказ, а не passthrough без Bearer.
    require_auth = auth_provider is not None

    # FIX(N2): legacy-спека → auth-пайплайн вместо «голого» http_client.
    legacy_audience_missing = False
    http_client = client
    if http_client is None:
        if spec is not None:
            # FIX(audit2-8): явный MCP_LEGACY_BASE_URL приоритетнее servers[0] спеки
            # (источник спеки не должен определять, куда уйдёт обменный токен).
            base_url = settings.legacy_base_url or _base_url(spec)
            if base_url:
                _enforce_allowed_host(base_url, settings, "legacy base_url")
            if token_exchange is not None:
                legacy_policy = ServicePolicy(
                    name="legacy",
                    base_url=base_url or "",
                    audience=settings.legacy_audience or "",
                    scopes_read=tuple(settings.legacy_scopes_read),
                    scopes_write=tuple(settings.legacy_scopes_write),
                )
                if not settings.legacy_audience:
                    # Fail closed: exchange настроен, но audience не назначена —
                    # invoke_operation вернёт error-dict, а не анонимный вызов.
                    legacy_audience_missing = True
                    logger.warning(
                        "Token exchange настроен, но MCP_LEGACY_AUDIENCE не задан — "
                        "invoke_operation будет fail closed (legacy-сервису не назначена audience)"
                    )
                    http_client = _make_http_client(
                        base_url, settings.request_timeout, settings.http_limits()
                    )
                else:
                    legacy_limiter = (
                        rate_limiter_factory(legacy_policy)
                        if rate_limiter_factory is not None
                        else rate_limiter
                    )
                    # FIX(S3): legacy-breaker — под наблюдением /ready.
                    legacy_breaker = CircuitBreaker(name="legacy")
                    if breaker_registry is not None:
                        breaker_registry.register(legacy_breaker)
                    # FIX(audit2-3): breaker HTTP-вызова legacy-сервиса.
                    legacy_http_breaker = CircuitBreaker(name="legacy:http")
                    if breaker_registry is not None:
                        breaker_registry.register(legacy_http_breaker)
                    http_client = make_service_client(
                        legacy_policy,
                        token_exchange,
                        rate_limiter=legacy_limiter,
                        breaker=legacy_breaker,
                        http_breaker=legacy_http_breaker,
                        required_scopes=settings.required_scopes,
                        require_auth=require_auth,
                        limits=settings.http_limits(),
                    )
            else:
                http_client = _make_http_client(
                    base_url, settings.request_timeout, settings.http_limits()
                )
        else:
            http_client = _make_http_client(None, settings.request_timeout, settings.http_limits())
        # FIX(N7): внутренний клиент create_server (ветка client=None) — в cleanup.
        if cleanup is not None:
            cleanup.append(http_client.aclose)

    if spec is not None:
        # Весь OpenAPI-конвейер (парсер, $ref, pydantic-схемы) — заслуга fastmcp.
        mcp: FastMCP = FastMCP.from_openapi(
            openapi_spec=preprocess_spec(spec, forbidden_headers=settings.forbidden_headers),
            client=http_client,
            name="mcp-gateway",
            route_maps=ROUTE_MAPS,
            mcp_component_fn=mark_read_only,
            auth=auth_provider,
        )
    else:
        logger.warning("OpenAPI-спека отсутствует — стартуем только с meta-tools")
        mcp = FastMCP("mcp-gateway", auth=auth_provider)

    register_meta_tools(
        mcp,
        operations=operations,
        client=http_client,
        limit=settings.default_list_limit,
        max_chars=settings.max_response_chars,
        legacy_audience_missing=legacy_audience_missing,
        forbidden_headers=settings.forbidden_headers,
    )
    if rate_limiter is not None:
        # FIX(audit2-14): meta-tools без downstream-вызова тоже под лимитом.
        mcp.add_middleware(MetaToolRateLimitMiddleware(rate_limiter))
    register_curated_tools(mcp, policies=tuple(services))
    # Курированные tools первого реального сервиса (шаг 5): None и лог,
    # если в политиках нет billing — тогда просто не регистрируются.
    register_billing_tools(
        mcp,
        policies=services,
        token_exchange=token_exchange,
        rate_limiter_factory=rate_limiter_factory,
        metrics=registry,
        required_scopes=settings.required_scopes,
        limit=settings.default_list_limit,
        max_chars=settings.max_response_chars,
        cleanup=cleanup,
        breaker_registry=breaker_registry,
        require_auth=require_auth,
    )

    mounted: list[FastMCP] = []
    if services:
        # FIX(async-spec): mount_services — корутина (async-загрузка спеки сервисов).
        failed_policies: list[ServicePolicy] = []
        mounted = await mount_services(
            mcp,
            list(services),
            failed=failed_policies,
            token_exchange=token_exchange,
            rate_limiter=rate_limiter,
            rate_limiter_factory=rate_limiter_factory,
            specs=service_specs,
            required_scopes=settings.required_scopes,
            cleanup=cleanup,
            breaker_registry=breaker_registry,
            require_auth=require_auth,
            forbidden_headers=settings.forbidden_headers,
            limits=settings.http_limits(),
        )
    # FIX(N8): фактическое число смонтированных сервисов (не просто наличие
    # политик в YAML) — create_app считает по нему services_ready. Динамический
    # атрибут на экземпляре FastMCP (без слома его контракта); mypy не знает поле.
    mcp.gateway_mounted_count = len(mounted)  # type: ignore[attr-defined]

    if services and failed_policies:
        # FIX(audit2-13): сервисы со сбойной спекой не остаются размонтированными
        # до рестарта — фоновая задача create_app периодически повторяет загрузку.
        async def _retry_mount() -> int:
            pending = list(failed_policies)
            if not pending:
                return 0
            still_failed: list[ServicePolicy] = []
            newly = await mount_services(
                mcp,
                pending,
                failed=still_failed,
                token_exchange=token_exchange,
                rate_limiter=rate_limiter,
                rate_limiter_factory=rate_limiter_factory,
                required_scopes=settings.required_scopes,
                cleanup=cleanup,
                breaker_registry=breaker_registry,
                require_auth=require_auth,
                forbidden_headers=settings.forbidden_headers,
                limits=settings.http_limits(),
            )
            failed_policies[:] = still_failed
            mcp.gateway_mounted_count += len(newly)  # type: ignore[attr-defined]
            return len(failed_policies)

        mcp.gateway_retry_mount = _retry_mount  # type: ignore[attr-defined]
    return mcp


async def _retry_mount_loop(
    retry: Callable[[], Awaitable[int]], *, base_delay: float = 15.0, max_delay: float = 300.0
) -> None:
    """Повторяет монтирование не загрузившихся сервисов с экспоненциальной паузой."""
    delay = base_delay
    while True:
        await asyncio.sleep(delay)
        try:
            remaining = await retry()
        except Exception as exc:  # noqa: BLE001 — фоновая задача не должна падать
            logger.warning("Повтор монтирования сервисов не удался: %s", exc)
            remaining = 1
        if remaining == 0:
            logger.info("Все сервисы смонтированы")
            return
        delay = min(max_delay, delay * 2)


def _build_lifespan(
    mcp_app: StarletteWithLifespan,
    cleanup: Sequence[Callable[[], Awaitable[None]]] = (),
    background: Sequence[Callable[[], Awaitable[None]]] = (),
) -> Callable[[FastAPI], AbstractAsyncContextManager[dict[str, Any]]]:
    """Lifespan родителя: пробрасывает lifespan смонтированного Starlette
    (session manager) и выполняет очистку ресурсов при остановке.

    Возвращаемый тип — фабрика контекст-менеджеров (@asynccontextmanager),
    а не AsyncIterator: именно такой сигнатуры ждёт FastAPI(lifespan=...)."""

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[dict[str, Any]]:
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(mcp_app.lifespan(mcp_app))
            logger.info("mcp-gateway: MCP доступен на /mcp (streamable http, stateless)")
            # FIX(audit2-13): фоновые задачи (повтор монтирования сервисов).
            tasks: list[asyncio.Task[None]] = [asyncio.ensure_future(job()) for job in background]
            try:
                yield {}
            finally:
                for task in tasks:
                    task.cancel()
                for task in tasks:
                    with suppress(asyncio.CancelledError):
                        await task
                for close in cleanup:
                    try:
                        await close()
                    except Exception as exc:  # noqa: BLE001
                        logger.warning("Ошибка при очистке ресурсов: %s", exc)

    return lifespan


def create_app(
    *,
    spec: dict[str, Any] | None = None,
    server: FastMCP | None = None,
) -> FastAPI:
    """Создаёт основное ASGI-приложение (FastAPI) для запуска через uvicorn.

    FIX(async-spec): остаётся синхронной фабрикой (main(), TestClient, scripts),
    хотя сборка дефолтного сервера внутри асинхронна — исполняется через _run_build.
    """
    settings = get_settings()
    cleanup: list[Callable[[], Awaitable[None]]] = []

    # Readiness: достаточно legacy-спеки ИЛИ смонтированных сервисов.
    policies: list[ServicePolicy] = []
    # POST /upload: собирается в _build_default_server при MCP_UPLOAD_ENABLED=true
    # (нужны policies/auth_provider); None — выключен или внешний server=,
    # роут не регистрируется.
    upload_router: APIRouter | None = None
    registry = MetricsRegistry()
    jwks_probe: Callable[[], Awaitable[None]] | None = None
    # FIX(S3): реестр circuit breaker'ов процесса — создаётся до сборки сервера,
    # пробрасывается в create_server (регистрация legacy/per-service/billing
    # breaker'ов) и в health-router (/ready → 503 при любом open-breaker).
    cb_registry = CircuitBreakerRegistry(
        count_500=settings.cb_count_500,
        count_429=settings.cb_count_429,
        sliding_window_seconds=float(settings.cb_window_seconds),
        failure_rate_threshold=settings.cb_failure_rate_threshold,
        metrics=registry,
    )
    # FIX(3.3): redis-бэкенды процесса (RedisTokenCache/RedisRateLimiter) —
    # /ready пингует уже открытое соединение бэкенда вместо нового RespClient
    # на каждую проверку; заполняется внутри _build_default_server.
    redis_backends: list[Any] = []

    def _provide_redis_client() -> Any | None:
        """Первый RespClient из redis-бэкендов; None — legacy-путь /ready.

        FIX(3.3): соединение принадлежит бэкенду (закрывается его cleanup-стеком);
        health-router только пингует его под локом RespClient — конкурентно с
        командами кэша/лимитера это безопасно.
        """
        for backend in redis_backends:
            client = getattr(backend, "redis_client", None)
            if client is not None:
                return client
        return None

    if server is None:

        async def _build_default_server() -> tuple[FastMCP, dict[str, Any] | None]:
            """Сборка сервера из конфигурации (async — FIX(async-spec)).

            load_spec/mount_services/create_server корутины (httpx.AsyncClient
            вместо блокирующего httpx.get), поэтому вся сборка дефолтного
            сервера — корутина; policies/jwks_probe/spec обновляются через
            nonlocal и возвращаются наружу вместе с сервером.
            """
            nonlocal policies, jwks_probe, spec, upload_router

            policies = load_service_policies(settings.services_config_path)
            token_exchange = _build_token_exchange(settings, registry)
            _validate_startup_config(settings, policies, token_exchange)
            logger.info("State backends: %s", describe_backends(settings))
            # FIX(N14): warning при backend=redis и URL без TLS (токены plaintext).
            warn_if_redis_insecure(settings)

            # Rate limit: off → лимитера нет вовсе; local/redis → общий backend
            # (одно соединение Redis на процесс при backend=redis).
            rate_limiter: RateLimiter | None = None
            rl_backend: Any = None
            limiter_factory: Callable[[ServicePolicy], Any] | None = None
            upload_limiter_factory: Callable[[ServicePolicy], RateLimiter | None] | None = None
            if settings.rate_limit_backend != "off":
                rl_backend = build_rate_limiter_backend(settings)
                rate_limiter = RateLimiter(
                    limit=settings.rate_limit_rpm,
                    window_seconds=float(settings.rate_limit_window),
                    backend=rl_backend,
                    # FIX(N6): явная политика при сбое backend'а + метрика.
                    on_error=settings.rate_limit_on_error,
                    metrics=registry,
                )

                def limiter_factory(policy: ServicePolicy) -> RateLimiter | None:
                    """Per-service лимитер: override из политики или глобальный дефолт.

                    Namespace = имя сервиса: счётчики разных сервисов не пересекаются.
                    Backend общий (одно соединение на процесс, не на сервис).
                    """
                    return RateLimiter(
                        limit=policy.rate_limit_per_minute or settings.rate_limit_rpm,
                        window_seconds=float(settings.rate_limit_window),
                        namespace=policy.name,
                        backend=rl_backend,
                        on_error=settings.rate_limit_on_error,
                        metrics=registry,
                    )

                def upload_limiter_factory(policy: ServicePolicy) -> RateLimiter:
                    """Лимитер POST /upload: бакет {service}:upload, backend общий.

                    Upload'ы не делят квоту с обычными MCP-вызовами сервиса;
                    лимит — override политики или глобальный MCP_RATE_LIMIT_RPM.
                    """
                    return RateLimiter(
                        limit=policy.rate_limit_per_minute or settings.rate_limit_rpm,
                        window_seconds=float(settings.rate_limit_window),
                        namespace=f"{policy.name}:upload",
                        backend=rl_backend,
                        on_error=settings.rate_limit_on_error,
                        metrics=registry,
                    )

            # FIX(3.3): redis-клиенты state-бэкендов — readiness пингует их
            # соединения (по одному на процесс), а не открывает новое на каждый /ready.
            for backend in (
                rl_backend,
                token_exchange.cache if token_exchange is not None else None,
            ):
                if backend is not None:
                    redis_backends.append(backend)

            # Свой RESP-клиент redis-бэкендов + httpx-клиент token exchange —
            # закрываем при остановке (без aclose() объекты пропускаются).
            _register_backend_cleanup(
                cleanup,
                rl_backend,
                token_exchange.cache if token_exchange is not None else None,
                token_exchange,
            )

            auth_provider = build_auth_provider(settings)
            if isinstance(auth_provider, GatewayAuthProvider):
                # FIX(P1): readiness по состоянию кэша JWKS провайдера (без
                # отдельного GET к IdP с каждого пода); fetcher закрывается в cleanup.
                jwks_probe = auth_provider.jwks_probe
                cleanup.append(auth_provider.aclose)
            elif settings.oidc_jwks_url:
                # Шаг 7: readiness проверяет доступность JWKS IdP; результат
                # кэшируется на checks_cache_ttl секунд внутри роутера.
                jwks_probe = _make_jwks_probe(settings.oidc_jwks_url)

            # POST /upload — opt-in (MCP_UPLOAD_ENABLED, дефолт false): роутер
            # не собирается и не подключается вовсе. Зависимости общие с /mcp:
            # auth_provider (JWKS-кэш и лимит неудач по IP), TokenExchangeClient
            # (кэш обменных токенов), backend лимитов (бакеты {service}:upload),
            # реестр breaker'ов /ready и метрик. Allowlist сервисов —
            # MCP_UPLOAD_ALLOWED_SERVICES (пусто = все политики).
            if settings.upload_enabled:
                allowed = set(settings.upload_allowed_services)
                upload_policies = [p for p in policies if not allowed or p.name in allowed]
                upload_router = create_upload_router(
                    settings,
                    upload_policies,
                    auth_provider=auth_provider,
                    token_exchange=token_exchange,
                    rate_limiter_factory=upload_limiter_factory,
                    breaker_registry=cb_registry,
                    metrics=registry,
                    cleanup=cleanup,
                )

            if spec is None:
                try:
                    # FIX(async-spec): async-загрузка спеки — httpx.get блокировал бы event loop.
                    spec = await load_spec(settings)
                except Exception as exc:  # noqa: BLE001 — спека сломана ≠ сервер не стартует
                    logger.warning("Спека не загружена (%s) — только meta-tools", exc)
                    spec = None
            # FIX(N2/N7): клиент строит create_server (legacy auth-hook при настроенном
            # exchange) и сам регистрирует его в cleanup-стеке — здесь не создаём.
            built = await create_server(
                spec=spec,
                settings=settings,
                services=policies,
                token_exchange=token_exchange,
                rate_limiter=rate_limiter,
                rate_limiter_factory=limiter_factory,
                auth_provider=auth_provider,
                metrics=registry,
                cleanup=cleanup,
                breaker_registry=cb_registry,
            )
            return built, spec

        # FIX(async-spec): синхронная точка входа исполняет async-сборку здесь.
        server, spec = _run_build(_build_default_server())

    # Streamable HTTP транспорт MCP (не stdio). Stateless — несколько реплик
    # в K8s без sticky-сессий. Внутри mcp_app роут уже "/mcp"
    # (streamable_http_path), поэтому mount("/mcp", ...) дал бы рабочий URL
    # /mcp/mcp: Starlette срезает префикс mount'а, и клиент на /mcp получал 404
    # → McpError("Session terminated"). Монтируем в корень, а /health, /ready
    # и /metrics регистрируем ДО mount'а (Starlette матчит роуты по порядку).
    mcp_app = create_streamable_http_app(
        server=server,
        streamable_http_path="/mcp",
        stateless_http=True,
        # FIX: fastmcp 2.14+ включает auth-middleware (401 без Bearer, RequireAuthMiddleware,
        # проброс AccessToken в contextvar) только при явном auth=; без него /mcp
        # оставался открытым, а executor работал в passthrough без обменного токена.
        auth=server.auth,
    )

    # FIX(audit2-10): интерактивная документация FastAPI раскрывает поверхность
    # API без аутентификации — по умолчанию выключена (MCP_ENABLE_DOCS=true).
    retry_mount = getattr(server, "gateway_retry_mount", None)
    background: list[Callable[[], Awaitable[None]]] = []
    if retry_mount is not None:
        background.append(functools.partial(_retry_mount_loop, retry_mount))

    app = FastAPI(
        title="mcp-gateway",
        description="MCP Streamable HTTP Gateway",
        lifespan=_build_lifespan(mcp_app, cleanup, background),
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url="/redoc" if settings.enable_docs else None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )

    # FIX(S2): IP клиента текущего запроса → contextvar (downstream.py).
    # Fallback-ключ rate-limiter'а, когда у токена нет client_id/sub — вместо
    # общего "anonymous"-бакета. FastMCP исполняет tool-вызовы внутри
    # ASGI-request того же task chain, поэтому contextvar виден downstream-hook'
    # и DownstreamExecutor'у. Reset в finally — токен ContextVar возвращается
    # к предыдущему значению (loop-safety при параллельных запросах).
    # FIX(2.1): за балансировщиком request.client.host — адрес прокси; IP
    # извлекается через _extract_client_ip (X-Forwarded-For / X-Real-IP при
    # trust_proxy_headers и доверенном peer), иначе все клиенты делили бы
    # один бакет ip:<proxy_ip>.
    # FIX(sec-4.1): сочетание trust_proxy_headers=true с пустым trusted_proxies
    # отсекается валидатором Settings на старте — warning здесь недостижим.

    # FIX(P4): чистый ASGI-middleware вместо @app.middleware("http")
    # (BaseHTTPMiddleware запускает приложение в отдельной задаче, буферизует
    # стримы и добавляет накладные расходы на каждый запрос, в т.ч. SSE).
    app.add_middleware(_ClientIPMiddleware, settings=settings)
    # FIX(audit6-3) + FIX(upload): /upload — отдельный лимит тела (файл +
    # multipart-обвязка), остальные роуты сохраняют MCP_MAX_REQUEST_BYTES.
    app.add_middleware(
        _MaxBodyMiddleware,
        max_bytes=settings.max_request_bytes,
        path_max_bytes=(
            {"/upload": settings.upload_max_bytes + UPLOAD_BODY_OVERHEAD_BYTES}
            if settings.upload_enabled
            else None
        ),
    )
    # Внешний слой: request_id доступен всем внутренним middleware и роутам.
    app.add_middleware(_RequestIDMiddleware)

    # FIX(N8): services_ready по факту монтирования, а не наличия YAML-политик.
    # Политики есть, но все спеки битые → mounted=0 → not_ready. Для внешнего
    # server без атрибута — прежний fallback (bool(policies) or spec).
    def _services_ready() -> bool:
        # FIX(audit2-13): считается динамически — после фонового повтора
        # монтирования /ready становится зелёным без рестарта.
        count = getattr(server, "gateway_mounted_count", None)
        if count is None:
            return bool(policies) or spec is not None
        return (spec is not None) or bool(count)

    # FIX(S3): breaker_registry в readiness — любой open-breaker (downstream не
    # восстанавливается) → /ready 503, K8s выводит pod из балансировки.
    # FIX(3.3): redis_client_provider — /ready пингует соединение state-бэкенда
    # вместо нового RespClient на каждую проверку (fallback — legacy-путь).
    app.include_router(
        get_health_router(
            spec_ready=_services_ready,
            jwks_probe=jwks_probe,
            breaker_registry=cb_registry,
            redis_client_provider=_provide_redis_client,
            required_services=settings.ready_required_services or None,
            verbose_errors=settings.ready_verbose_errors,
        )
    )

    @app.get("/metrics", response_model=None)
    async def metrics_snapshot(request: Request) -> Response | dict[str, Any]:
        """JSON-снимок метрик (шаг 6): counters/latency/gauges per process.

        FIX(S7): при заданном MCP_METRICS_TOKEN требуется Bearer-токен
        (сравнение за постоянное время).
        """
        expected = settings.metrics_token
        if expected:
            header = request.headers.get("authorization", "")
            scheme, _, supplied = header.partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(
                supplied.strip().encode(), expected.encode()
            ):
                return JSONResponse(
                    {"error": "unauthorized"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
        return registry.snapshot()

    # POST /upload — до mount'а: Starlette матчит роуты по порядку, иначе
    # запрос ушёл бы в MCP-приложение (как /health, /ready, /metrics выше).
    if upload_router is not None:
        app.include_router(upload_router)

    app.mount("/", mcp_app)
    return app


class _GracefulUvicornServer(uvicorn.Server):
    """Не даёт uvicorn переустанавливать signal-обработчики при serve(),
    чтобы наши (с логом и drain) оставались активными."""

    def install_signal_handlers(self) -> None:
        return None


def main() -> None:
    """Точка входа: запуск сервера через uvicorn + graceful shutdown по SIGTERM."""
    settings = get_settings()
    setup_logging(settings.log_level, settings.log_format)
    logger.info("Starting mcp-gateway on %s:%s", settings.host, settings.port)

    app = create_app()
    config = uvicorn.Config(
        app,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
        # Наши хендлеры/форматтеры (setup_logging); uvicorn не переконфигурирует
        # логирование своим dictConfig.
        log_config=None,
        # FIX(B9): без таймаута долгие SSE-потоки подвешивали остановку до SIGKILL.
        timeout_graceful_shutdown=settings.shutdown_timeout,
    )
    server = _GracefulUvicornServer(config)

    def _handle_signal(signum: int, _frame: Any) -> None:
        name = signal.Signals(signum).name
        logger.info("Получен %s — graceful shutdown (drain + закрытие клиентов)", name)
        server.should_exit = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    server.run()


if __name__ == "__main__":
    main()
