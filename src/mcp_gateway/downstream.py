"""Per-service httpx-клиент: Bearer от имени пользователя + resilience.

Event hook на запрос добавляет ``Authorization`` из контекста текущего
MCP-вызова (``get_access_token()`` — contextvar, который заполняет fastmcp):

1. REQUIRED_SCOPES: у вызывающего должен быть хотя бы один из обязательных
   scopes gateway'а (иначе InsufficientScopesError до похода к IdP).
2. Rate limit по ключу вызывающего (+ namespace сервиса) — backend off|local|redis.
   FIX(S2): ключ строится как client_id → sub claim → IP запроса (contextvar,
   ставит middleware в server.py); общего "anonymous"-бакета больше нет —
   исчерпать лимит всех через него нельзя. Валидный JWT без identity и без
   IP отклоняется (UnidentifiableCallerError). Тот же резолв ключа
   использует DownstreamExecutor (executor.py) на своём пути rate-limit.
3. Scopes по методу: GET/HEAD → scopes_read, остальные → scopes_write.
4. Token exchange (subject = входящий токен пользователя) через breaker+retry;
   ретраятся только транспортные ошибки и 5xx IdP (RetryableTokenExchangeError);
   tenant из claims уходит в ключ кэша обменного токена.

Без auth-контекста (dev-mode, фоновые задачи) запрос идёт без Bearer —
passthrough; при наличии limiter'а и известном IP он лимитируется по ip:<addr>.
Токены в логах не фигурируют: hook логирует только на уровне
TokenExchangeClient (префикс cache-key).

FIX(fragile-import): ``get_access_token`` резолвится один раз лениво по списку
известных путей импорта (результат кэшируется, включая провал); при полном
провале — явный logger.error и fallback на прямой парсинг Authorization из
Request Starlette (``get_http_request``), чтобы переезд символа в новой версии
fastmcp не превращал gateway в silent passthrough без Bearer.
"""

import hashlib
import importlib
import json
import logging
from collections.abc import Callable, Sequence
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Any

import httpx

from .resilience import BreakerAsyncClient, CircuitBreaker, retry_async
from .service_policy import ServicePolicy
from .shaping import MAX_BODY_BYTES
from .token_exchange import (
    RetryableTokenExchangeError,
    ServiceToken,
    TokenExchangeClient,
)

logger = logging.getLogger(__name__)

# FIX(S2): IP клиента текущего HTTP-запроса — ставит middleware в server.py из
# Starlette Request. Fallback-ключ rate-limiter'а, когда у токена нет ни
# client_id, ни sub (вместо общего "anonymous"-бакета на всех).
_client_ip_var: ContextVar[str | None] = ContextVar("mcp_gateway_client_ip", default=None)

# Значения client_id, которые считаем отсутствующей identity: auth.py ставит
# "unknown" последним fallback'ом AccessToken.client_id, а DownstreamExecutor
# (executor.py) — "anonymous" при отсутствии auth-контекста. Общий бакет
# любого из этих значений так же allows исчерпание лимита всем, как и
# "anonymous", поэтому все плейсхолдеры трактуются как «identity нет».
_PLACEHOLDER_CLIENT_IDS = frozenset({"", "unknown", "anonymous"})


def set_current_client_ip(ip: str | None) -> Token[str | None]:
    """Ставит IP клиента текущего запроса в contextvar.

    Args:
        ip: Адрес клиента (``Request.client.host`` либо X-Forwarded-For /
            X-Real-IP от доверенного прокси — см. server._extract_client_ip,
            FIX 2.1) или None, если неизвестен.

    Returns:
        Токен ContextVar для ``reset_current_client_ip``.
    """
    return _client_ip_var.set(ip)


def reset_current_client_ip(token: Token[str | None]) -> None:
    """Возвращает IP клиента к предыдущему значению (finally в middleware)."""
    _client_ip_var.reset(token)


def get_current_client_ip() -> str | None:
    """IP клиента из contextvar; None — вне request-контекста."""
    return _client_ip_var.get()


class RateLimitedError(RuntimeError):
    """Rate limit вызывающего исчерпан — до похода в downstream-сервис."""

    def __init__(self, client_id: str, retry_after: float) -> None:
        super().__init__(
            f"Rate limit для {client_id} исчерпан; повторите через ~{retry_after:.0f}s"
        )
        self.client_id = client_id
        self.retry_after = retry_after


class InsufficientScopesError(RuntimeError):
    """У вызывающего нет ни одного из обязательных scopes gateway'а.

    Текст — actionable-подсказка для LLM: какие scopes нужны и что есть.
    """

    def __init__(self, service: str, required: Sequence[str], granted: Sequence[str]) -> None:
        super().__init__(
            f"Недостаточно scopes для вызова сервиса '{service}': нужен один из "
            f"[{', '.join(required)}]; у вызывающего токена есть "
            f"[{', '.join(granted) or 'ничего из требуемых'}]. "
            "Запросите недостающий scope на IdP (token с audience gateway'а)."
        )
        self.service = service
        self.required = tuple(required)


class UnidentifiableCallerError(RuntimeError):
    """Валидный JWT, но нет identity для ключа rate-limiter'а (client_id/sub/IP).

    FIX(S2): без ключа вызывающий попал бы в общий бакет — злоумышленник мог
    бы исчерпать квоту всех через него. Отклоняем, а не делим бакет.
    """

    def __init__(self, service: str) -> None:
        super().__init__(
            f"Не удалось идентифицировать вызывающего для сервиса '{service}': "
            "в токене нет client_id/sub, и IP запроса неизвестен — ключ "
            "rate-limiter'а не строится; вызов отклонён (защита от общего "
            "anonymous-бакета)."
        )
        self.service = service


class InvalidTenantError(RuntimeError):
    """Claim ``tenant_id`` имеет недопустимый тип или формат.

    tenant уходит в ключ кэша обменного токена, поэтому «приведение к строке»
    произвольной структуры (list/dict → ``"['a']"``) недопустимо. Вызов
    отклоняется, а не выполняется без tenant: иначе токены разных tenant'ов
    делили бы один ключ кэша.
    """

    def __init__(self, service: str, reason: str) -> None:
        super().__init__(f"Недопустимый claim tenant_id для сервиса '{service}': {reason}.")
        self.service = service


_MAX_TENANT_LEN = 128


def parse_tenant(raw: Any, service: str = "") -> str | None:
    """Строгая нормализация claim ``tenant_id``.

    Допустимы только ``str`` (непустая, без управляющих символов, до
    128 символов) и ``int`` (не ``bool``). Пустые/отсутствующие значения
    (``None``, ``""``, ``0``, пустые контейнеры) = «tenant не задан».
    Всё остальное — ``InvalidTenantError``.
    """
    if not raw and not isinstance(raw, bool):
        return None
    if isinstance(raw, bool) or not isinstance(raw, str | int):
        raise InvalidTenantError(
            service, f"ожидается строка или целое, получено {type(raw).__name__}"
        )
    value = str(raw).strip() if isinstance(raw, str) else str(raw)
    if not value:
        return None
    if len(value) > _MAX_TENANT_LEN:
        raise InvalidTenantError(service, f"длина больше {_MAX_TENANT_LEN}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise InvalidTenantError(service, "содержит управляющие символы")
    return value


class UnauthenticatedError(RuntimeError):
    """Auth включён, но токена вызывающего в контексте нет (FIX(S5): fail closed).

    Раньше любая неудача получения токена превращалась в passthrough: запрос
    уходил без Bearer, без проверки scopes и без rate limit.
    """

    def __init__(self, service: str) -> None:
        super().__init__(
            f"Для сервиса '{service}' требуется аутентификация: access token "
            "вызывающего недоступен в контексте запроса — вызов отклонён."
        )
        self.service = service


# --- Резолв access-токена из MCP-контекста -------------------------------------------


class TokenExchangeNotConfiguredError(RuntimeError):
    """Есть токен вызывающего, но обмен токенов (RFC 8693) не настроен (FIX(audit2-2))."""

    def __init__(self, service: str) -> None:
        super().__init__(
            f"Сервис '{service}': token exchange не настроен (MCP_TOKEN_EXCHANGE_URL и "
            "учётные данные клиента), вызов отклонён."
        )
        self.service = service


@dataclass(frozen=True)
class _FallbackAccessToken:
    """Минимальный AccessToken-эквивалент для fallback-пути.

    client_id/scopes/claims намеренно отсутствуют: без верифицированного JWT
    идентичность неизвестна — resolve_caller_key дойдёт до ip:<addr> (или
    отклонит вызов при наличии limiter'а), required_scopes сработает
    консервативно, tenant не определится.
    """

    token: str


# Известные пути импорта get_access_token по версиям fastmcp; перебираются при
# первом резолве, результат кэшируется (включая провал — повторять importlib на
# каждый запрос незачем). Новый путь в будущей версии fastmcp добавляется сюда.
_GET_ACCESS_TOKEN_IMPORTS: tuple[tuple[str, str], ...] = (
    ("fastmcp.server.dependencies", "get_access_token"),  # fastmcp >= 2.x
)

_get_access_token_fn: Callable[[], Any] | None = None
_import_resolved = False


def _resolve_get_access_token() -> Callable[[], Any] | None:
    """Ленивый резолв get_access_token; результат кэшируется (включая провал).

    FIX(fragile-import): прежний ``try/except ImportError`` глотал переезд
    символа в новой версии fastmcp молча на КАЖДОМ запросе — gateway тихо
    деградировал до passthrough без Bearer (деградация была видна только по
    401 от downstream). Теперь провал резолва логируется явным logger.error
    один раз и переключает hook на fallback-путь.

    Loop-safety: гонка первого вызова безопасна — в теле нет await, поэтому
    параллельные корутины не вытесняют друг друга внутри цикла; повторный
    расчёт (теоретически возможный при гонке до установки флага) идемпотентен.
    """
    global _get_access_token_fn, _import_resolved
    if not _import_resolved:
        for module_path, attr in _GET_ACCESS_TOKEN_IMPORTS:
            try:
                module = importlib.import_module(module_path)
            except ImportError:
                continue
            candidate = getattr(module, attr, None)
            if callable(candidate):
                _get_access_token_fn = candidate
                break
        else:
            # for-else: ни один путь не дал callable — явный сигнал, а не
            # silent-failure (видим в логах сразу, не только по 401 downstream).
            logger.error(
                "fastmcp: get_access_token не найден ни по одному известному пути %s — "
                "включаю fallback на парсинг Authorization из Request Starlette; "
                "проверьте совместимость версии fastmcp",
                [path for path, _ in _GET_ACCESS_TOKEN_IMPORTS],
            )
        _import_resolved = True
    return _get_access_token_fn


def _token_from_starlette_request() -> _FallbackAccessToken | None:
    """Fallback: Bearer-токен из Authorization заголовка Request'а Starlette.

    FastMCP под Streamable HTTP исполняет tool-вызовы внутри ASGI-request, а
    ``get_http_request`` отдаёт Starlette Request из contextvar'ов сервера —
    парсим заголовок напрямую, без зависимости от get_access_token.

    Возвращает None, если fallback-импорт недоступен, HTTP-контекста нет вовсе
    (stdio/dev-mode) или заголовок не Bearer. Идентичность (client_id/scopes/
    claims) из голого токена не восстанавливается — см. _FallbackAccessToken.
    """
    try:
        from fastmcp.server.dependencies import get_http_request
    except ImportError:  # pragma: no cover — сборка fastmcp без dependencies
        return None
    try:
        request = get_http_request()
    except Exception:  # noqa: BLE001 — нет HTTP-контекста ≠ падение запроса
        return None
    headers = getattr(request, "headers", None)
    header = str(headers.get("authorization", "")) if headers is not None else ""
    scheme, _, raw_token = header.partition(" ")
    if scheme.lower() != "bearer":
        return None
    token = raw_token.strip()
    return _FallbackAccessToken(token=token) if token else None


def _current_access_token() -> Any | None:
    """AccessToken из контекста fastmcp либо None (вне MCP-вызова).

    Порядок: get_access_token (кэшированный резолв по списку путей импорта) →
    fallback на парсинг Authorization из Request Starlette. None — когда
    auth-контекста нет вовсе (dev-mode, фоновые задачи) или обе ветки не
    сработали.
    """
    getter = _resolve_get_access_token()
    if getter is not None:
        try:
            return getter()
        except Exception:  # noqa: BLE001 — нет контекста ≠ падение запроса
            return None
    return _token_from_starlette_request()


_RESERVED_KEY_PREFIXES = ("sub:", "ip:", "cid:", "pair:")


def _safe_client_key(client_id: str) -> str:
    """client_id → ключ лимитера (FIX(B8)).

    Обычные идентификаторы (включая спецсимволы — ключ бинарно-безопасен для
    backend'ов) возвращаются как есть. Значение, начинающееся с зарезервированного
    префикса пространства имён (``sub:``/``ip:``), хэшируется в ``cid:<sha256>``:
    иначе client_id="ip:1.2.3.4" совпал бы с бакетом анонимного клиента с этим
    IP, а "sub:x" — с бакетом субъекта x.
    """
    if client_id.lower().startswith(_RESERVED_KEY_PREFIXES):
        digest = hashlib.sha256(client_id.encode("utf-8", "replace")).hexdigest()[:32]
        return f"cid:{digest}"
    return client_id


def resolve_caller_key(access: Any) -> str | None:
    """Ключ rate-limiter'а вызывающего: client_id → sub claim → IP запроса.

    Если токен несёт и ``client_id``, и отличный от него ``sub`` (токен,
    обменянный общим клиентом вроде mcp-gateway), квота считается на пару:
    иначе все пользователи клиента делят один бакет.

    FIX(S2): вместо глобального fallback "anonymous" — общий бакет позволял
    одному атакующему исчерпать квоту всех. Префиксы (``sub:``/``ip:``)
    неймспейсят источник identity, чтобы разные субъекты не коллидировали.

    Args:
        access: AccessToken fastmcp (или дакл-тип с client_id/claims;
            ExecutorContext из executor.py совместим по атрибутам).

    Returns:
        Строка-ключ либо None, если identity неразрешима — вызывающая сторона
        решает (отклонить или fallback).
    """
    claims = getattr(access, "claims", None) or {}
    client_id = str(getattr(access, "client_id", None) or "")
    sub = claims.get("sub") if hasattr(claims, "get") else None
    if client_id and client_id not in _PLACEHOLDER_CLIENT_IDS:
        if sub and str(sub) != client_id:
            return f"pair:{json.dumps([client_id, str(sub)])}"
        return _safe_client_key(client_id)
    if sub:
        return f"sub:{sub}"
    ip = get_current_client_ip()
    if ip:
        return f"ip:{ip}"
    return None


def make_service_client(
    policy: ServicePolicy,
    token_exchange: TokenExchangeClient | None = None,
    *,
    rate_limiter: Any | None = None,
    breaker: CircuitBreaker | None = None,
    required_scopes: Sequence[str] = (),
    require_auth: bool = False,
    http_breaker: CircuitBreaker | None = None,
    limits: httpx.Limits | None = None,
) -> httpx.AsyncClient:
    """AsyncClient для сервиса с auth-hook'ом (base_url из политики).

    FIX(S5): ``require_auth=True`` (auth включён на сервере) — отсутствие токена
    вызывающего это отказ (UnauthenticatedError), а не passthrough без Bearer.
    """

    async def _attach_auth(request: httpx.Request) -> None:
        access = _current_access_token()
        token_value = getattr(access, "token", None)
        if (access is None or not token_value) and require_auth:
            raise UnauthenticatedError(policy.name)
        if access is None or not token_value:
            # dev-mode / нет auth-контекста — passthrough. FIX(S2): если есть
            # limiter и известен IP вызывающего (middleware), лимитируем по
            # ip:<addr> — анонимный трафик не падает в общий бакет со всеми.
            # FIX(edge-1.2): без IP и без identity проверка не пропускается —
            # неидентифицируемый вызов отклоняется (неконтролируемый канал).
            if rate_limiter is not None:
                anon_ip = get_current_client_ip()
                if anon_ip is None:
                    raise UnidentifiableCallerError(policy.name)
                subject = f"ip:{anon_ip}"
                result = await rate_limiter.check(subject)
                if not result.allowed:
                    raise RateLimitedError(subject, result.retry_after)
            return

        # FIX(S2): ключ client_id → sub → IP; общего "anonymous"-бакета нет.
        caller_key = resolve_caller_key(access)

        # Scopes gateway'а: хотя бы один из required_scopes (шаг 1 ТЗ).
        if required_scopes:
            granted = {str(scope) for scope in (getattr(access, "scopes", None) or [])}
            if not granted & set(required_scopes):
                raise InsufficientScopesError(policy.name, list(required_scopes), sorted(granted))

        if rate_limiter is not None:
            if caller_key is None:
                # Валидный JWT без identity и без IP — отклоняем, а не сажаем
                # в общий бакет (иначе лимит всех исчерпывается одним).
                raise UnidentifiableCallerError(policy.name)
            result = await rate_limiter.check(caller_key)
            if not result.allowed:
                raise RateLimitedError(caller_key, result.retry_after)

        scopes = policy.scopes_for_method(request.method)
        claims = getattr(access, "claims", None) or {}
        raw_tenant = claims.get("tenant_id") if hasattr(claims, "get") else None
        tenant = parse_tenant(raw_tenant, policy.name)

        async def _exchange() -> ServiceToken:
            # FIX(audit2-2): вместо assert — управляемая ошибка конфигурации.
            if token_exchange is None:
                raise TokenExchangeNotConfiguredError(policy.name)
            exchange = token_exchange
            return await retry_async(
                lambda: exchange.get_service_token(
                    subject_token=str(token_value),
                    audience=policy.audience,
                    scopes=scopes,
                    tenant=tenant,
                ),
                attempts=policy.max_retries,
                # Повторяем только безопасное: транспорт и 5xx IdP.
                retry_on=(httpx.TransportError, RetryableTokenExchangeError),
            )

        service_token = await (breaker.call(_exchange) if breaker is not None else _exchange())
        request.headers["Authorization"] = f"Bearer {service_token.access_token}"

    kwargs: dict[str, Any] = {
        "timeout": policy.timeout,
        "event_hooks": {"request": [_attach_auth]},
    }
    if policy.base_url:
        kwargs["base_url"] = policy.base_url
    if limits is not None:
        kwargs["limits"] = limits
    # FIX(audit2-3): breaker сервиса (http_breaker) оборачивает сам HTTP-вызов,
    # а ``breaker`` — только обмен токена у IdP.
    return BreakerAsyncClient(breaker=http_breaker, max_response_bytes=MAX_BODY_BYTES, **kwargs)
