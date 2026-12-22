"""POST /upload: проксирование файлов в downstream-сервисы, минуя MCP-протокол.

Роутер собирается фабрикой ``create_upload_router(settings, policies,
auth_provider, token_exchange)`` и регистрируется в create_app ДО
``app.mount("/", mcp_app)`` (Starlette матчит роуты по порядку).

Аутентификация — та же, что на /mcp: зависимость ``require_authenticated_user``
извлекает Bearer из Authorization и вызывает ``GatewayAuthProvider.verify_token``
на ТОМ ЖЕ экземпляре провайдера (общий JWKS-кэш и лимит неудач по IP).
Ошибки маппятся как в auth-middleware /mcp: 401 + WWW-Authenticate (нет/невалидный
токен), 503 + Retry-After (JWKS недоступен), 429 + Retry-After (лимит неудач).
MCP_REQUIRED_SCOPES: у токена должен быть хотя бы один из обязательных scopes,
иначе 403. IP клиента извлекается тем же server._extract_client_ip (учитывает
MCP_TRUST_PROXY_HEADERS / MCP_TRUSTED_PROXIES) и ставится в contextvar на время
запроса — лимит неудач провайдера и будущий rate limit получают ключ.
Dev-mode (auth_provider=None) — passthrough без Bearer, как /mcp без auth.

Контракт endpoint'а (multipart/form-data):
  * ``file``    — обязательный файл (UploadFile);
  * ``service`` — обязательное имя сервиса из services.yaml;
  * ``path``    — обязательный путь на downstream (начинается с ``/``, без ``..``);
  * ``method``  — HTTP-метод вызова downstream: POST (дефолт) | PUT | PATCH.

Ответ — passthrough: status code, заголовки и тело downstream как есть
(4xx/5xx пробрасываются); тело обрезается до MCP_MAX_RESPONSE_CHARS с
текстовой пометкой и заголовком X-Truncated. Ошибки валидации — 400/413,
недоступность downstream — 502/504, token exchange не настроен — 500.

Token exchange (RFC 8693) — образец DownstreamExecutor: входящий Bearer как
subject_token, audience из политики, scopes_write (upload — запись), tenant из
claims через parse_tenant; retry только транспорта и 5xx IdP
(RetryableTokenExchangeError), прикладные 4xx IdP не повторяются.

Потоковая передача: Starlette спулит файл >1 МБ на диск (SpooledTemporaryFile);
httpx ``files=`` стримит file-like объект чанками по 64 КБ (FileField.render_data)
и сам считает Content-Length — файл не держится в памяти целиком. UploadFile
напрямую в files= передавать нельзя (его read() асинхронный) — передаётся
``file.file``. Trade-off: чтения spool-файла синхронные (короткие блокировки
loop'а на чанк); неблокирующий вариант — async-генератор через UploadFile.read.

Лимит размера (MCP_UPLOAD_MAX_BYTES, дефолт 10 МБ) проверяется по ``file.size``
до вызова downstream.

Устойчивость и наблюдаемость (образец DownstreamExecutor):
  * rate limit — RateLimiter с namespace ``{service}:upload`` (отдельный бакет,
    upload'ы не делят квоту с MCP-вызовами), ключ resolve_caller_key
    (client_id → sub → IP); лимит из политики или MCP_RATE_LIMIT_RPM; 429 +
    Retry-After; сбой backend'а при fail_closed — 503;
  * circuit breaker — per-service ``{service}:upload``, регистрируется в
    CircuitBreakerRegistry (/ready учитывает open); HTTP-вызов под
    guarded_response; open → 503 + Retry-After;
  * retry — только PUT (идемпотентен), одна попытка, только транспортные
    ошибки (5xx не ретраится: файл уже мог быть обработан); POST/PATCH — без
    повторов; повтор безопасен: FileField.render_data делает seek(0);
  * метрики — upload_requests_total{service,status},
    upload_errors_total{service,error_type}, upload_latency_seconds{service},
    upload_bytes_total{service} + gauge upload_circuit_breaker;
  * лог — service/path/размер/IP/status/latency; содержимое файла и токены
    не логируются.

httpx-клиент — долгоживущий, один на сервис (timeout из политики), создаётся
при сборке роутера и закрывается через cleanup-стек create_app. Лимит тела
для /upload в _MaxBodyMiddleware — отдельный (MCP_UPLOAD_MAX_BYTES + запас на
multipart-обвязку), chunked-тело спулится на диск (см. server.py).
"""

import functools
import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import urlparse

import httpx
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
)
from fastmcp.server.auth import AuthProvider

from .auth import AuthRateLimitedError, AuthUnavailableError
from .config import Settings
from .downstream import (
    InsufficientScopesError,
    InvalidTenantError,
    RateLimitedError,
    TokenExchangeNotConfiguredError,
    UnidentifiableCallerError,
    get_current_client_ip,
    parse_tenant,
    reset_current_client_ip,
    resolve_caller_key,
    set_current_client_ip,
)
from .metrics import MetricsRegistry
from .ratelimit import RateLimitBackendError, RateLimiter
from .resilience import (
    CircuitBreaker,
    CircuitBreakerRegistry,
    CircuitOpenError,
    guarded_response,
    retry_async,
)
from .service_policy import ServicePolicy
from .shaping import request_limited
from .token_exchange import (
    RetryableTokenExchangeError,
    TokenExchangeClient,
    TokenExchangeError,
)

logger = logging.getLogger(__name__)

_ALLOWED_METHODS = frozenset({"POST", "PUT", "PATCH"})
_MAX_FILENAME_LEN = 128
_DEFAULT_CONTENT_TYPE = "application/octet-stream"
# Запас к MCP_UPLOAD_MAX_BYTES для лимита тела /upload в _MaxBodyMiddleware:
# multipart-обвязка (boundary, заголовки части) + поля формы service/path/method.
UPLOAD_BODY_OVERHEAD_BYTES = 64 * 1024
# Заголовки downstream, которые нельзя пробрасывать клиенту как есть:
# hop-by-hop и длина/кодировка (тело могло быть обрезано и перекодировано).
_NON_PASSTHROUGH_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "content-encoding",
    }
)
# error_type для upload_errors_total по статусу HTTPException.
_ERROR_TYPE_BY_STATUS = {
    400: "validation",
    401: "unauthenticated",
    403: "forbidden",
    413: "too_large",
    429: "rate_limited",
    500: "exchange_not_configured",
    502: "upstream_error",
    503: "unavailable",
    504: "timeout",
}


def _validate_method(method: str) -> str:
    """POST/PUT/PATCH (без учёта регистра); остальное — 400."""
    normalized = method.strip().upper()
    if normalized not in _ALLOWED_METHODS:
        raise HTTPException(
            status_code=400,
            detail=f"Недопустимый method {method!r}: разрешены POST, PUT, PATCH",
        )
    return normalized


def _validate_path(path: str) -> None:
    """Путь на downstream: относительный, без traversal и подмены хоста.

    Помимо обязательных проверок (ведущий ``/``, отсутствие ``..``) отсекаются
    protocol-relative URL (``//host``), схема (``://``), backslash и управляющие
    символы (CRLF-injection в запрос/логи).
    """
    if not path.startswith("/") or path.startswith("//"):
        raise HTTPException(status_code=400, detail="path должен начинаться с '/' (и не с '//')")
    if ".." in path:
        raise HTTPException(status_code=400, detail="path не должен содержать '..'")
    if "\\" in path or "://" in path:
        raise HTTPException(status_code=400, detail="path не должен содержать схему URL или '\\'")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise HTTPException(status_code=400, detail="path содержит управляющие символы")


def _safe_filename(raw: str | None) -> str:
    """Имя файла для Content-Disposition downstream: basename, без CRLF/кавычек."""
    name = (raw or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch != '"')
    return name[:_MAX_FILENAME_LEN] or "upload.bin"


def _safe_content_type(raw: str | None) -> str:
    """Content-Type файла: без управляющих символов (header-injection в multipart)."""
    value = (raw or "").strip()
    if not value or len(value) > 255 or not value.isprintable():
        return _DEFAULT_CONTENT_TYPE
    return value


@dataclass(frozen=True)
class AuthenticatedCaller:
    """Верифицированный вызывающий POST /upload.

    ``token`` — сырой входящий Bearer (subject_token для token exchange);
    ``client_ip`` — IP с учётом доверенных прокси (ключ rate-limiter'а).
    """

    token: str
    sub: str | None
    client_id: str
    scopes: tuple[str, ...]
    claims: dict[str, Any]
    client_ip: str | None


async def proxy_to_downstream(
    policy: ServicePolicy,
    method: str,
    path: str,
    file: UploadFile,
    *,
    client: httpx.AsyncClient,
    caller: AuthenticatedCaller | None,
    token_exchange: TokenExchangeClient | None,
    breaker: CircuitBreaker | None = None,
    extra_fields: Mapping[str, str] | None = None,
) -> httpx.Response:
    """Обмен токена (RFC 8693) + потоковая отправка файла в downstream.

    Пайплайн — образец DownstreamExecutor.call(): tenant из claims → exchange
    под audience/scopes_write политики (retry транспорта и 5xx IdP) → заголовки
    Authorization/X-Request-ID/X-Tenant-ID/X-API-Version → HTTP-вызов под
    breaker'ом сервиса (guarded_response). Retry — только PUT (идемпотентен),
    одна дополнительная попытка, только транспортные ошибки: 5xx не ретраится,
    файл уже мог быть обработан. Повтор безопасен: FileField.render_data
    делает seek(0) перед чтением. Ответ читается с капом MAX_BODY_BYTES
    (request_limited) и возвращается как есть, включая 4xx/5xx.

    Dev-mode (caller=None) — вызов без Bearer, как passthrough executor'а.
    Ошибки маппятся в HTTPException: 500 (exchange не настроен), 502 (IdP
    отклонил обмен / downstream недоступен), 504 (таймаут), 503 (breaker
    открыт), 400 (битый tenant).
    """
    url = policy.base_url + path
    # Защита в глубину: склейка не должна менять целевой хост политики.
    if urlparse(url).hostname != urlparse(policy.base_url).hostname:
        raise HTTPException(status_code=400, detail="path меняет целевой хост сервиса")

    headers = {"X-Request-ID": uuid.uuid4().hex}
    if policy.api_version:
        headers["X-API-Version"] = policy.api_version

    if caller is not None:
        try:
            tenant = parse_tenant(caller.claims.get("tenant_id"), policy.name)
        except InvalidTenantError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if tenant:
            headers["X-Tenant-ID"] = tenant

        if token_exchange is None:
            # FIX(audit2-2)-семантика: есть токен вызывающего, обмена нет — fail closed.
            not_configured = TokenExchangeNotConfiguredError(policy.name)
            raise HTTPException(status_code=500, detail=str(not_configured)) from not_configured

        try:
            service_token = await retry_async(
                functools.partial(
                    token_exchange.get_service_token,
                    subject_token=caller.token,
                    audience=policy.audience,
                    # Upload — запись: write-scopes политики независимо от метода.
                    scopes=policy.scopes_write,
                    tenant=tenant,
                ),
                attempts=policy.max_retries,
                retry_on=(httpx.TransportError, RetryableTokenExchangeError),
            )
        except TokenExchangeError as exc:
            # Сообщение уже санитизировано TokenExchangeClient (без токенов).
            logger.warning("upload: token exchange отклонён для %s: %s", policy.name, exc)
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except httpx.TransportError as exc:
            logger.warning("upload: IdP недоступен при обмене токена (%s)", type(exc).__name__)
            raise HTTPException(status_code=502, detail="IdP недоступен при обмене токена") from exc
        headers["Authorization"] = f"Bearer {service_token.access_token}"

    if extra_fields:
        for name in extra_fields:
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
                raise HTTPException(
                    status_code=400, detail="Имя поля формы содержит управляющие символы"
                )

    try:

        async def _send() -> httpx.Response:
            # files= стримит spool-файл чанками 64 КБ и сам ставит
            # Content-Length; UploadFile целиком в память не читается.
            return await request_limited(
                client,
                method,
                url,
                files={
                    "file": (
                        _safe_filename(file.filename),
                        file.file,
                        _safe_content_type(file.content_type),
                    )
                },
                data=dict(extra_fields) if extra_fields else None,
                headers=headers,
            )

        guarded = functools.partial(guarded_response, breaker, _send) if breaker else _send
        response = await retry_async(
            guarded,
            attempts=1 if method.upper() == "PUT" else 0,
            base_delay=0.25,
            retry_on=(httpx.TransportError,),
        )
    except CircuitOpenError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
            headers={"Retry-After": str(max(1, int(exc.retry_after)))},
        ) from exc
    except httpx.TimeoutException as exc:
        logger.warning("upload: таймаут сервиса %s (%s %s)", policy.name, method, path)
        raise HTTPException(
            status_code=504, detail=f"Сервис '{policy.name}' не ответил за {policy.timeout}s"
        ) from exc
    except httpx.TransportError as exc:
        logger.warning(
            "upload: сервис %s недоступен (%s %s): %s",
            policy.name,
            method,
            path,
            type(exc).__name__,
        )
        raise HTTPException(status_code=502, detail=f"Сервис '{policy.name}' недоступен") from exc
    finally:
        await file.close()

    return response


def _passthrough_response(response: httpx.Response, settings: Settings) -> Response:
    """Ответ downstream как есть: status, заголовки, тело; кап MCP_MAX_RESPONSE_CHARS."""
    body = response.text
    headers = {
        key: value
        for key, value in response.headers.items()
        if key.lower() not in _NON_PASSTHROUGH_HEADERS
    }
    if len(body) > settings.max_response_chars:
        body = (
            body[: settings.max_response_chars]
            + f"\n…[ответ обрезан до {settings.max_response_chars} символов (MCP_MAX_RESPONSE_CHARS)]"
        )
        headers["X-Truncated"] = "true"
    return Response(content=body, status_code=response.status_code, headers=headers)


def create_upload_router(
    settings: Settings,
    policies: Sequence[ServicePolicy],
    auth_provider: AuthProvider | None = None,
    token_exchange: TokenExchangeClient | None = None,
    *,
    rate_limiter_factory: Callable[[ServicePolicy], RateLimiter | None] | None = None,
    breaker_registry: CircuitBreakerRegistry | None = None,
    metrics: MetricsRegistry | None = None,
    cleanup: list[Callable[[], Awaitable[None]]] | None = None,
) -> APIRouter:
    """Роутер POST /upload с внедрёнными настройками, политиками и зависимостями.

    ``auth_provider`` — тот же экземпляр GatewayAuthProvider, что защищает /mcp
    (общий JWKS-кэш и лимит неудач по IP); None — dev-mode без Bearer-защиты.
    ``token_exchange`` — общий TokenExchangeClient шлюза (кэш обменных токенов);
    None при auth-вызывающем означает fail closed (500), в dev-mode — passthrough.
    ``rate_limiter_factory`` — per-service лимитер с namespace ``{name}:upload``
    (общий backend с MCP-лимитами, отдельный бакет); None — rate limit выключен.
    ``breaker_registry`` — реестр /ready: upload-breaker'ы сервисов участвуют
    в readiness наравне с MCP-breaker'ами. ``metrics`` — общий MetricsRegistry.
    ``cleanup`` — стек очистки create_app: долгоживущие httpx-клиенты сервисов
    закрываются при остановке приложения.
    """
    router = APIRouter()
    by_name = {policy.name: policy for policy in policies}

    breakers: dict[str, CircuitBreaker] = {}
    limiters: dict[str, RateLimiter] = {}
    clients: dict[str, httpx.AsyncClient] = {}
    for policy in policies:
        breaker = CircuitBreaker(
            name=f"{policy.name}:upload",
            failure_threshold=policy.cb_failure_threshold,
            recovery_timeout=policy.cb_recovery_seconds,
        )
        if breaker_registry is not None:
            breaker_registry.register(breaker)
        breakers[policy.name] = breaker
        if rate_limiter_factory is not None:
            limiter = rate_limiter_factory(policy)
            if limiter is not None:
                limiters[policy.name] = limiter
        # Долгоживущий клиент на сервис (timeout из политики). Loop-safety:
        # соединения ленивы — привязка к loop'у при первом запросе, поэтому
        # сборка в отдельном loop'е (_run_build) безопасна (см. server.py).
        client = httpx.AsyncClient(timeout=policy.timeout, limits=settings.http_limits())
        clients[policy.name] = client
        if cleanup is not None:
            cleanup.append(client.aclose)
    if metrics is not None and breakers:
        metrics.register_gauge(
            "upload_circuit_breaker",
            lambda: {name: item.state for name, item in breakers.items()},
        )

    async def require_authenticated_user(
        request: Request,
    ) -> AsyncIterator[AuthenticatedCaller | None]:
        """Bearer JWT через GatewayAuthProvider.verify_token (как на /mcp).

        IP клиента ставится в contextvar на время запроса (finally/reset) —
        лимит неудач провайдера ключуется по IP даже без _ClientIPMiddleware.
        Dev-mode (провайдера нет) — None, passthrough как у /mcp без auth.
        """
        # Ленивый импорт: server.py импортирует этот модуль (wiring роутера),
        # импорт на верхнем уровне дал бы цикл — приём как в auth.py → downstream.
        from .server import _extract_client_ip

        client_ip = _extract_client_ip(request, settings)
        ip_token = set_current_client_ip(client_ip)
        try:
            if auth_provider is None:
                yield None
                return

            header = request.headers.get("authorization", "")
            scheme, _, raw_token = header.partition(" ")
            token = raw_token.strip()
            if scheme.lower() != "bearer" or not token:
                raise HTTPException(
                    status_code=401,
                    detail="Требуется Bearer-токен (Authorization: Bearer <token>)",
                    headers={"WWW-Authenticate": "Bearer"},
                )

            try:
                access = await auth_provider.verify_token(token)
            except AuthUnavailableError as exc:
                # IdP/JWKS недоступен — 503, а не «неверный токен» (как /mcp).
                raise HTTPException(
                    status_code=503,
                    detail="Сервис аутентификации временно недоступен",
                    headers={"Retry-After": "10"},
                ) from exc
            except AuthRateLimitedError as exc:
                raise HTTPException(
                    status_code=429,
                    detail=str(exc),
                    headers={"Retry-After": str(max(1, int(exc.retry_after)))},
                ) from exc
            if access is None:
                raise HTTPException(
                    status_code=401,
                    detail="Неверный или просроченный access token",
                    headers={"WWW-Authenticate": "Bearer"},
                )

            scopes = tuple(str(scope) for scope in (access.scopes or []))
            if settings.required_scopes and not set(scopes) & set(settings.required_scopes):
                raise HTTPException(
                    status_code=403,
                    detail=str(
                        InsufficientScopesError("upload", settings.required_scopes, sorted(scopes))
                    ),
                )

            claims = dict(access.claims or {})
            raw_sub = claims.get("sub")
            yield AuthenticatedCaller(
                token=token,
                sub=str(raw_sub) if raw_sub else None,
                client_id=str(access.client_id or "unknown"),
                scopes=scopes,
                claims=claims,
                client_ip=client_ip,
            )
        finally:
            reset_current_client_ip(ip_token)

    @router.post("/upload")
    async def upload(
        file: Annotated[UploadFile, File(...)],
        service: Annotated[str, Form(...)],
        path: Annotated[str, Form(...)],
        method: Annotated[str, Form()] = "POST",
        caller: Annotated[AuthenticatedCaller | None, Depends(require_authenticated_user)] = None,
    ) -> Response:
        started = time.monotonic()
        service_label = "unknown"
        status_code = 500
        error_type: str | None = "internal"
        try:
            http_method = _validate_method(method)
            policy = by_name.get(service)
            if policy is None:
                raise HTTPException(
                    status_code=400,
                    detail=f"Неизвестный сервис {service!r}; доступны: {sorted(by_name)}",
                )
            service_label = policy.name
            _validate_path(path)

            if file.size is not None and file.size > settings.upload_max_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=(
                        f"Файл больше лимита {settings.upload_max_bytes} байт "
                        "(MCP_UPLOAD_MAX_BYTES)"
                    ),
                )

            # Rate limit: ключ тот же, что у MCP-вызовов (client_id → sub → IP),
            # но бакет отдельный — namespace {service}:upload.
            limiter = limiters.get(policy.name)
            if limiter is not None:
                caller_key: str | None
                if caller is not None:
                    caller_key = resolve_caller_key(caller)
                    if caller_key is None:
                        raise HTTPException(
                            status_code=400,
                            detail=str(UnidentifiableCallerError(policy.name)),
                        )
                else:
                    # Dev-mode без auth-контекста: лимит по IP, как в hook-пути.
                    anon_ip = get_current_client_ip()
                    caller_key = f"ip:{anon_ip}" if anon_ip else None
                if caller_key is not None:
                    try:
                        decision = await limiter.check(caller_key)
                    except RateLimitBackendError as exc:
                        raise HTTPException(status_code=503, detail=str(exc)) from exc
                    if not decision.allowed:
                        raise HTTPException(
                            status_code=429,
                            detail=str(RateLimitedError(caller_key, decision.retry_after)),
                            headers={"Retry-After": str(max(1, int(decision.retry_after)))},
                        )

            response = await proxy_to_downstream(
                policy,
                http_method,
                path,
                file,
                client=clients[policy.name],
                caller=caller,
                token_exchange=token_exchange,
                breaker=breakers.get(policy.name),
            )
            if metrics is not None and file.size:
                metrics.incr("upload_bytes_total", file.size, service=policy.name)
            status_code = response.status_code
            error_type = f"downstream_{status_code // 100}xx" if status_code >= 400 else None
            logger.info(
                "upload: service=%s method=%s path=%s bytes=%s caller=%s ip=%s "
                "downstream_status=%d latency=%.3fs",
                policy.name,
                http_method,
                path,
                file.size,
                caller.client_id if caller is not None else "anonymous",
                (caller.client_ip if caller is not None else None) or get_current_client_ip(),
                status_code,
                time.monotonic() - started,
            )
            return _passthrough_response(response, settings)
        except HTTPException as exc:
            status_code = exc.status_code
            error_type = _ERROR_TYPE_BY_STATUS.get(status_code, "http_error")
            raise
        finally:
            if metrics is not None:
                metrics.incr(
                    "upload_requests_total", service=service_label, status=str(status_code)
                )
                metrics.observe_latency(
                    "upload_latency_seconds", time.monotonic() - started, service=service_label
                )
                if error_type is not None:
                    metrics.incr(
                        "upload_errors_total", service=service_label, error_type=error_type
                    )

    return router
