"""OAuth 2.1 resource server: валидация входящих Bearer-токенов.

Переиспользование FastMCP: провайдер — подкласс ``fastmcp.server.auth.AuthProvider``
и передаётся в конструктор ``FastMCP(..., auth=...)``; transport-level защита
(401 на запросах к /mcp и проброс claims в contextvar для ``get_access_token()``)
делается самим fastmcp. Кастомно — только подтверждение JWT под нашу IdP:

* JWKS с TTL-кэшем (ключи публичные, секрета нет);
* проверка iss/aud/exp/nbf + leeway;
* scopes из ``scopes`` (list) или ``scope`` (space-separated string).

Если kid из заголовка не найден в кэше — пробуем все ключи (защита от ротации,
когда JWKS обновился между подписанием и запросом). Подпись — только RS256:
в ``_parse_jwk`` явная фильтрация ``kty == \"RSA\"`` до парсинга JWK
(algorithm pinning + защита от algorithm confusion) — EC/oct/симметричные ключи
из JWKS пропускаются явно, а не по исключению pyjwt (FIX(S1), PR #4).

FIX(perf): JwksCache хранит не только сырые словари, но и уже сконвертированные
RSAAlgorithm.from_jwk → RSAPublicKey объекты — hot path verify_token на каждый
входящий запрос больше не парсит JSON и не строит RSA-кривые; конвертация
происходит один раз на fetch/ротацию JWKS. Политика логов: per-key диагностика
живёт в момент парсинга (один раз на fetch), а не в цикле перебора ключей —
иначе при атаках со случайными токенами или ротациях это N записей в I/O на
каждый запрос; финальный результат («ни один ключ не подошёл») логируется один
раз в verify_token.

FIX(4.1): условные запросы JWKS (ETag / If-None-Match). Дефолтный fetcher
(``_DefaultJwksFetcher``) запоминает ETag последнего полного ответа и шлёт его
как ``If-None-Match`` на последующих GET; 304 Not Modified не перепарсивает
документ, а только продлевает TTL кэша — меньше трафика при ротациях ключей
и периодических пробах. Legacy-контракт ``Callable[[], Awaitable[dict]]``
(инъектируемые fetcher'ы в тестах) поддерживается как прежде: JwksCache
определяет поддержку ETag по маркеру ``supports_etag``.
"""

import asyncio
import base64
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol, cast

import httpx
import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from fastmcp.server.auth import AccessToken, AuthProvider
from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend
from starlette.authentication import AuthenticationError
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.responses import JSONResponse, Response

from .config import Settings

logger = logging.getLogger(__name__)

JwksFetcher = Callable[[], Awaitable[dict[str, Any]]]

# FIX(audit2-6): токен без kid проверяется не более чем N ключами JWKS —
# верификация RSA дорогая, перебор всех ключей даёт CPU-амплификацию.
_MAX_KEY_ATTEMPTS = 5
_AUTH_LIMITER_MAX_KEYS = 10_000


class AuthUnavailableError(AuthenticationError):
    """IdP/JWKS недоступен, проверить токен нельзя (FIX(audit2-4)) → HTTP 503."""


class AuthRateLimitedError(AuthenticationError):
    """Слишком много неуспешных попыток аутентификации с одного IP → HTTP 429."""

    def __init__(self, retry_after: float) -> None:
        super().__init__("Слишком много неуспешных попыток аутентификации")
        self.retry_after = retry_after


class AuthFailureLimiter:
    """Окно неуспешных попыток аутентификации по IP (FIX(audit2-6)).

    Считаются только отказы; успешные токены лимит не расходуют. Память
    ограничена (LRU по ключам), ``limit <= 0`` — выключено.
    """

    def __init__(self, limit: int, window_seconds: float) -> None:
        self._limit = limit
        self._window = max(1.0, float(window_seconds))
        self._state: dict[str, tuple[float, int]] = {}

    def blocked_for(self, key: str) -> float:
        """Секунд до конца блокировки (0 — разрешено)."""
        if self._limit <= 0:
            return 0.0
        entry = self._state.get(key)
        if entry is None:
            return 0.0
        started, count = entry
        now = time.monotonic()
        if now - started >= self._window:
            self._state.pop(key, None)
            return 0.0
        return (self._window - (now - started)) if count >= self._limit else 0.0

    def record_failure(self, key: str) -> None:
        if self._limit <= 0:
            return
        now = time.monotonic()
        entry = self._state.get(key)
        if entry is None or now - entry[0] >= self._window:
            if len(self._state) >= _AUTH_LIMITER_MAX_KEYS:
                self._state.pop(next(iter(self._state)))  # самый старый
            self._state[key] = (now, 1)
        else:
            # FIX(audit7-6): обновлённый ключ — в конец порядка (вытесняется самый давно
            # неактивный, а не самый давно вставленный).
            self._state.pop(key, None)
            self._state[key] = (entry[0], entry[1] + 1)


# FIX: короткий backoff при сбое fetch'а JWKS (защита от JWKS storm): пока IdP
# недоступен, кэш не дёргает его на каждом входящем запросе.
_JWKS_ERROR_BACKOFF_SECONDS = 10.0
# FIX(N9): минимальный интервал между принудительными обновлениями JWKS (при
# неизвестном kid). Переиспользует величину backoff'а — защита от абьюза
# случайными kid: шторм не дёргает IdP чаще этого интервала.
# FIX(audit3-6): отдельный, более короткий интервал: запрос условный (ETag → 304),
# а длинный общий интервал позволял атакующему случайным kid занять «слот» и задержать
# подхват ротации ключей для легитимных токенов.
_JWKS_FORCE_REFRESH_MIN_INTERVAL = 2.0
_KID_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,128}$")


@dataclass(frozen=True)
class JwksFetchResult:
    """Результат fetch'а JWKS с поддержкой ETag (FIX 4.1).

    ``data is None`` — IdP подтвердил наш ETag (HTTP 304 Not Modified): ключи
    не изменились, достаточно продлить TTL кэша. ``etag`` — значение заголовка
    ETag ответа; на последующих запросах уходит как If-None-Match.
    """

    data: dict[str, Any] | None
    etag: str | None = None


class EtagAwareJwksFetcher(Protocol):
    """Fetcher с поддержкой условных запросов (ETag / If-None-Match).

    Маркерный атрибут ``supports_etag`` отличает такие fetcher'ы от legacy-контракта
    ``Callable[[], Awaitable[dict]]`` (инъектируемые в тестах/внешнем коде):
    JwksCache шлёт ETag только fetcher'ам, явно заявившим о поддержке.
    """

    supports_etag: bool

    async def __call__(self, etag: str | None) -> JwksFetchResult: ...


# Fetcher'ы, которые принимает JwksCache/GatewayAuthProvider: legacy-контракт
# без аргументов либо ETag-aware (FIX 4.1). Union — обратная совместимость.
JwksFetcherLike = JwksFetcher | EtagAwareJwksFetcher


class _DefaultJwksFetcher:
    """GET JWKS-документа IdP с поддержкой ETag/If-None-Match (FIX 4.1).

    Вызываем и без аргументов (legacy-совместимость ``await fetch()``), и с etag.
    ``transport`` — точка инъекции для тестов (httpx.MockTransport); None —
    дефолтный транспорт httpx.
    """

    supports_etag = True

    def __init__(self, jwks_url: str, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._jwks_url = jwks_url
        self._transport = transport
        # FIX(P1): один долгоживущий клиент вместо нового AsyncClient на каждый fetch
        # (экономит TLS-handshake и аллокации); создаётся лениво в рабочем loop.
        self._client: httpx.AsyncClient | None = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            kwargs: dict[str, Any] = {"timeout": 10.0}
            if self._transport is not None:
                kwargs["transport"] = self._transport
            self._client = httpx.AsyncClient(**kwargs)
        return self._client

    async def aclose(self) -> None:
        """Закрыть общий HTTP-клиент (вызывается при остановке приложения)."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    async def __call__(self, etag: str | None = None) -> JwksFetchResult:
        headers = {"If-None-Match": etag} if etag else {}
        response = await self._get_client().get(self._jwks_url, headers=headers)
        if response.status_code == 304:
            # Ключи не изменились — кэш обслуживает их; продлеваем только TTL.
            return JwksFetchResult(data=None, etag=etag)
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        return JwksFetchResult(data=data, etag=response.headers.get("ETag"))


def _default_jwks_fetcher(
    jwks_url: str, *, transport: httpx.AsyncBaseTransport | None = None
) -> JwksFetcherLike:
    """Fetcher по умолчанию: GET JWKS-документа IdP (ETag/If-None-Match — FIX 4.1).

    Возвращает объект, вызываемый и с нулём аргументов (прежний контракт), и с
    etag; JwksCache определяет поддержку условных запросов по маркеру
    ``supports_etag``.
    """
    return _DefaultJwksFetcher(jwks_url, transport=transport)


@dataclass(frozen=True)
class JwkEntry:
    """JWK-документ + заранее сконвертированный публичный RSA-ключ.

    FIX(perf): ``public_key`` строится один раз при парсинге JWKS (fetch /
    force_refresh), а не на каждый входящий запрос в ``_try_decode`` —
    RSAAlgorithm.from_jwk парсит n/e и собирает RSAPublicNumbers, что на
    горячем пути валидации каждого HTTP-запроса заметно.

    ``public_key is None`` — ключ не сконвертировался (kty ≠ RSA по явной
    фильтрации S1, битый JWK, приватные компоненты d/p/q): запись остаётся
    в кэше для совместимости ``keys()``, но в цикле верификации пропускается.
    """

    raw: dict[str, Any]
    kid: str | None
    public_key: RSAPublicKey | None


def _parse_jwk(raw: dict[str, Any]) -> tuple[str | None, RSAPublicKey | None]:
    """JWK-словарь → (kid, сконвертированный RSAPublicKey или None).

    FIX(perf): единственное место конвертации JWK → ключ; вызывается при
    fetch/ротации JWKS, а не на каждый запрос. Per-key debug-диагностика
    («не RSA», «не публичный RSA», «битый JWK») живёт здесь — один раз на
    fetch, без I/O-шпагов в цикле перебора ключей verify_token.

    FIX(S1) (PR #4): явная фильтрация kty (algorithm confusion) ДО парсинга —
    не полагаемся на то, что pyjwt бросит исключение на non-RSA ключе: EC/oct/
    JW* ключи из JWKS пропускаются сразу, ``RSAAlgorithm.from_jwk`` вызывается
    только при ``kty == \"RSA\"``. Вместе с algorithm pinning (self._algorithm)
    это закрывает HS/RSA-confusion с обеих сторон. Порт S1 в новую архитектуру:
    раньше проверка жила в _try_decode(dict), теперь конвертация вынесена сюда.
    """
    raw_kid = raw.get("kid")
    kid = str(raw_kid) if raw_kid else None
    if raw.get("kty") != "RSA":
        logger.debug(
            "JWK kid=%s: kty=%r — не RSA, пропущен без парсинга",
            kid,
            raw.get("kty"),
        )
        return kid, None
    try:
        candidate = pyjwt.algorithms.RSAAlgorithm.from_jwk(raw)
    except (pyjwt.PyJWTError, ValueError, TypeError) as exc:
        logger.debug("JWK kid=%s: from_jwk не удался (%s)", kid, exc)
        return kid, None
    if not isinstance(candidate, RSAPublicKey):
        # FIX: pyjwt 2.15+ типизирует from_jwk как RSAPrivateKey|RSAPublicKey,
        # а decode ждёт только публичные ключи. Принимаем лишь RSAPublicKey:
        # JWKS с приватными компонентами (d/p/q) — аномалия.
        logger.debug("JWK kid=%s не является публичным RSA-ключом", kid)
        return kid, None
    return kid, candidate


class JwksCache:
    """Кэш JWKS с TTL: публичные ключи меняются редко (rotation).

    FIX(perf): хранит ``JwkEntry`` (сырой словарь + сконвертированный
    RSAPublicKey); ``keys()`` сохранён для совместимости, hot path верификации
    использует ``entries()``.

    FIX(4.1): условные запросы — ETag-aware fetcher'ы получают If-None-Match из
    последнего полного ответа; 304 Not Modified не перепарсивает документ, а
    только продлевает TTL (меньше трафика при ротациях ключей).
    """

    def __init__(
        self,
        fetcher: JwksFetcherLike,
        ttl_seconds: float = 300.0,
        max_stale_seconds: float = 0.0,
    ) -> None:
        self._fetcher = fetcher
        self._ttl = ttl_seconds
        # FIX(audit3-4): сколько после последнего успешного fetch'а можно пользоваться
        # устаревшими ключами при недоступном IdP (0 — без предела).
        self._max_stale = max_stale_seconds
        self._last_success: float = 0.0
        self._entries: list[JwkEntry] | None = None
        self._expires_at: float = 0.0
        # FIX(N9): время последнего принудительного refresh (rate-limit от абьюза).
        self._last_force_at: float = 0.0
        # FIX(4.1): ETag последнего полного ответа JWKS (None — legacy-fetcher /
        # первый load; If-None-Match шлётся только когда он известен).
        self._etag: str | None = None
        # FIX(P1): single-flight — один параллельный fetch на процесс; остальные
        # либо ждут результат (холодный кэш), либо отдают устаревшие ключи.
        self._lock = asyncio.Lock()
        # FIX(audit2-4): последний fetch завершился ошибкой (IdP недоступен).
        self.last_fetch_failed = False

    @property
    def has_keys(self) -> bool:
        """В кэше есть хотя бы один JWK (даже устаревший)."""
        return bool(self._entries)

    def age_info(self) -> tuple[bool, float]:
        """(есть ключи, секунд до истечения TTL; отрицательное — устарел)."""
        return self.has_keys, self._expires_at - time.monotonic()

    def _store(self, data: Any) -> int:
        """JWKS-документ → сконвертированные записи в кэш; вернуть число ключей."""
        raw = data.get("keys") if isinstance(data, dict) else None
        entries: list[JwkEntry] = []
        for key in raw or []:
            if not isinstance(key, dict):
                continue
            kid, public_key = _parse_jwk(key)
            entries.append(JwkEntry(raw=key, kid=kid, public_key=public_key))
        self._entries = entries
        return len(entries)

    async def _fetch(self) -> JwksFetchResult:
        """Один fetch → нормализованный результат (данные + etag); 304 → data=None.

        FIX(4.1): ETag-aware fetcher'ы (маркер ``supports_etag``) получают наш
        ETag как If-None-Match; legacy-контракт вызывается без аргументов, и его
        dict-результат нормализуется в JwksFetchResult.
        """
        fetcher = self._fetcher
        if getattr(fetcher, "supports_etag", False):
            # ETag шлём только когда в кэше есть что подтверждать: на холодном
            # старте (entries=None) If-None-Match не к чему приложить.
            etag = self._etag if self._entries else None
            return await cast(EtagAwareJwksFetcher, fetcher)(etag)
        raw = await cast(JwksFetcher, fetcher)()
        if isinstance(raw, JwksFetchResult):
            return raw
        return JwksFetchResult(data=raw)

    def _apply(self, result: JwksFetchResult, now: float) -> int | None:
        """Применить результат fetch'а к кэшу; None — 304 (ключи не изменились)."""
        if result.data is None:
            # FIX(4.1): 304 Not Modified — ключи те же, продлеваем только TTL.
            self._expires_at = now + self._ttl
            self._last_success = now
            logger.debug("JWKS 304 Not Modified — ключи не изменились, TTL продлён")
            return None
        # FIX(audit7-5): документ без пригодных ключей (IdP вернул 200 с пустым/битым
        # телом) не заменяет непустой кэш — иначе все токены отклонялись бы до TTL.
        # Ключи считаются «не обновлёнными»: _last_success не двигаем, предел
        # устаревания (jwks_max_stale) продолжает работать.
        raw_keys = result.data.get("keys") if isinstance(result.data, dict) else None
        if self._entries and not (isinstance(raw_keys, list) and raw_keys):
            logger.error("JWKS: ответ IdP без ключей — прежний кэш сохранён")
            self._expires_at = now + _JWKS_ERROR_BACKOFF_SECONDS
            return None
        count = self._store(result.data)
        self._etag = result.etag
        self._expires_at = now + self._ttl
        self._last_success = now
        return count

    async def _ensure_fresh(self) -> None:
        """Fetch по TTL-истечении; сбой fetch'а → короткий backoff (без storm)."""
        if self.last_fetch_failed:
            self._drop_if_too_stale(time.monotonic())  # FIX(audit3-4): и в окне backoff'а
        if time.monotonic() < self._expires_at:
            return
        # FIX(P1): single-flight. Пока кто-то уже обновляет JWKS, запросы с
        # непустым (устаревшим) кэшем не ждут IdP, а используют старые ключи.
        if self._lock.locked() and self._entries:
            return
        async with self._lock:
            now = time.monotonic()
            # Double-check: пока ждали лок, fetch мог завершить другой запрос.
            # FIX: disjunct `_entries is None` обходил backoff при пустом кэше —
            # холодный старт с недоступным IdP давал storm на каждом вызове.
            # Начальный _expires_at=0.0 сам гарантирует первый fetch; после сбоя
            # уважаем короткий backoff независимо от наличия закэшированных ключей.
            if now < self._expires_at:
                return
            try:
                result = await self._fetch()
            except Exception as exc:  # noqa: BLE001 — любой сбой fetch'а → backoff
                # FIX: JWKS storm — при ошибке _fetcher (таймаут IdP) _expires_at
                # не обновлялся, и каждый новый вызов keys() лавинообразно шёл
                # в IdP. Короткий backoff снижает нагрузку до восстановления;
                # ранее закэшированные ключи продолжают обслуживать запросы.
                logger.warning(
                    "JWKS fetch failed (%s); повтор не раньше чем через %.0fs",
                    exc,
                    _JWKS_ERROR_BACKOFF_SECONDS,
                )
                self._expires_at = now + _JWKS_ERROR_BACKOFF_SECONDS
                self.last_fetch_failed = True
                self._drop_if_too_stale(now)
            else:
                self.last_fetch_failed = False
                count = self._apply(result, now)
                if count is not None:
                    logger.debug("JWKS обновлён: %d ключей", count)

    def _drop_if_too_stale(self, now: float) -> None:
        """FIX(audit3-4): слишком старые ключи не используем (отозванный ключ не живёт вечно)."""
        if self._max_stale > 0 and self._entries and now - self._last_success > self._max_stale:
            logger.error(
                "JWKS не обновлялся более %.0f с — устаревшие ключи отброшены", self._max_stale
            )
            self._entries = None
            self._etag = None

    async def keys(self) -> list[dict[str, Any]]:
        """Сырые JWK-словари (совместимость контракта; hot path — entries())."""
        await self._ensure_fresh()
        return [entry.raw for entry in (self._entries or [])]

    async def entries(self) -> list[JwkEntry]:
        """Сконвертированные ключи — горячий путь верификации JWT."""
        await self._ensure_fresh()
        return list(self._entries or [])

    async def force_refresh(self) -> bool:
        """FIX(N9): принудительное обновление JWKS (ротация ключа / неизвестный kid).

        Не чаще ``_JWKS_FORCE_REFRESH_MIN_INTERVAL`` — шторм случайных kid не
        дёргает IdP чаще интервала. При сбое fetch'а уважаем backoff (как keys()).

        FIX(4.1): запрос условный (If-None-Match) для ETag-aware fetcher'ов;
        304 Not Modified означает, что ключи не изменились — кэш продлён, но
        перепарсен не был.
        Возвращает True, если кэш реально обновлён (304 → False: повторный поиск
        kid в тех же ключах бессмысленен).
        """
        now = time.monotonic()
        if now - self._last_force_at < _JWKS_FORCE_REFRESH_MIN_INTERVAL:
            return False
        self._last_force_at = now
        async with self._lock:  # FIX(P1): не параллелим с плановым обновлением
            try:
                result = await self._fetch()
            except Exception as exc:  # noqa: BLE001 — любой сбой fetch'а → backoff
                logger.warning(
                    "JWKS force_refresh failed (%s); повтор не раньше чем через %.0fs",
                    exc,
                    _JWKS_ERROR_BACKOFF_SECONDS,
                )
                self._expires_at = now + _JWKS_ERROR_BACKOFF_SECONDS
                self.last_fetch_failed = True
                self._drop_if_too_stale(now)
                return False
            self.last_fetch_failed = False
            count = self._apply(result, now)
        if count is not None:
            logger.debug("JWKS принудительно обновлён: %d ключей", count)
        return count is not None


def _extract_scopes(claims: dict[str, Any]) -> list[str]:
    """Scopes из ``scopes`` (list) или ``scope`` (space-separated), иначе []."""
    scopes = claims.get("scopes")
    if isinstance(scopes, list):
        return [str(scope) for scope in scopes]
    scope = claims.get("scope")
    if isinstance(scope, str) and scope.strip():
        return scope.split()
    return []


class GatewayAuthProvider(AuthProvider):
    """JWT-провайдер: RS256 + JWKS(IdP), audience — наш resource identifier.

    Реализует единственный абстрактный метод ``verify_token`` базового
    AuthProvider; остальное (401/WWW-Authenticate, проброс claims) делает fastmcp.
    """

    def __init__(
        self,
        *,
        jwks_fetcher: JwksFetcherLike | None = None,
        jwks_url: str | None = None,
        issuer_url: str | None = None,
        audience: str | None = None,
        algorithm: str = "RS256",
        # FIX(3.4): дефолт 10 вместо 30 секунд — leeway расширяет окно replay
        # для уже истёкших токенов (протухший на N секунд принимается ещё N +
        # leeway). Источник истины в проде — Settings.jwt_leeway (MCP_JWT_LEEWAY);
        # дефолт конструктора выровнен по нему.
        leeway: int = 10,
        jwks_cache_ttl: float = 300.0,
        jwks_max_stale: float = 0.0,
        required_typ: str | None = None,
        require_sub: bool = False,
        fail_limit: int = 0,
        fail_window: float = 60.0,
    ) -> None:
        # FIX: fastmcp 2.14+ AuthProvider.__init__ задаёт base_url/required_scopes
        # и служебные поля (_mcp_path/_resource_url) — без вызова super() они
        # отсутствуют и get_routes()/middleware падают на AttributeError.
        super().__init__()
        if jwks_fetcher is None and not jwks_url:
            raise ValueError("Нужен jwks_fetcher или jwks_url")
        self._jwks_fetcher = jwks_fetcher or _default_jwks_fetcher(str(jwks_url))
        self._jwks = JwksCache(
            self._jwks_fetcher, ttl_seconds=jwks_cache_ttl, max_stale_seconds=jwks_max_stale
        )
        self._issuer_url = issuer_url
        self._audience = audience
        self._algorithm = algorithm
        self._leeway = leeway
        self._required_typ = required_typ.lower() if required_typ else None
        self._require_sub = require_sub
        self._fail_limiter = AuthFailureLimiter(fail_limit, fail_window)

    def _client_key(self) -> str | None:
        """Ключ лимита неудач; None — IP неизвестен (лимит не применяется, FIX(audit3-1))."""
        from .downstream import get_current_client_ip  # локально: нет цикла импортов

        ip = get_current_client_ip()
        return f"ip:{ip}" if ip else None

    async def verify_token(self, access_token: str) -> AccessToken | None:
        """Обёртка: лимит неуспешных попыток по IP (FIX(audit2-6)) + проверка токена.

        FIX(audit3-1): токен проверяется всегда — валидный токен проходит даже при
        исчерпанном лимите (один мусорный поток с общего IP/NAT не блокирует
        остальных). Лимит режет только невалидные токены (429). Без известного IP
        лимит не применяется (общий ключ позволял бы глобальный DoS).
        """
        key = self._client_key()
        retry_after = self._fail_limiter.blocked_for(key) if key else 0.0
        if retry_after > 0 and not self._cheap_precheck(access_token):
            # FIX(audit4-5): IP в блокировке — заведомо негодные токены отсекаем дёшево,
            # без проверки подписи и обновления JWKS (нет CPU-амплификации).
            self._fail_limiter.record_failure(key or "")
            raise AuthRateLimitedError(retry_after)
        result = await self._verify(access_token)
        if result is None and key is not None:
            self._fail_limiter.record_failure(key)
            if retry_after > 0:
                raise AuthRateLimitedError(retry_after)
        return result

    def _cheap_precheck(self, token: str) -> bool:
        """Дешёвая проверка без подписи: формат, kid, typ, наличие и срок exp, aud/iss.

        False — токен заведомо невалиден (можно отказать сразу). True — выглядит
        правдоподобно, нужна полная проверка.

        FIX(perf-3.1): сверхбыстрый структурный фильтр ДО pyjwt — мусорные
        токены (DoS с заблокированного IP) отсекаются без парсинга payload:
        ровно 3 непустые части, header — base64url JSON-объект, kid допустимого
        формата. До pyjwt.decode доходят только структурно годные токены.
        """
        parts = token.split(".")
        if len(parts) != 3 or not all(parts):
            return False
        try:
            padded = parts[0] + "=" * (-len(parts[0]) % 4)
            header: Any = json.loads(base64.urlsafe_b64decode(padded))
        except (ValueError, TypeError):
            return False
        if not isinstance(header, dict):
            return False
        kid = header.get("kid")
        if kid is not None and not _KID_RE.match(str(kid)):
            return False
        try:
            claims = pyjwt.decode(
                token,
                options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
            )
        except pyjwt.PyJWTError:
            return False
        exp = claims.get("exp")
        if not isinstance(exp, (int, float)) or exp < time.time() - self._leeway:
            return False
        if self._issuer_url and claims.get("iss") != self._issuer_url:
            return False
        if self._audience:
            aud = claims.get("aud")
            audiences = aud if isinstance(aud, list) else [aud]
            if self._audience not in audiences:
                return False
        return True

    async def _verify(self, access_token: str) -> AccessToken | None:
        """Подтверждает JWT и возвращает AccessToken либо None (→ 401).

        FIX: fastmcp 2.14+ переименовал VerifiedToken → AccessToken
        (модель SDK: token/client_id/scopes + claims); старый импорт
        ломал старт сервера (ImportError).
        """
        try:
            header = pyjwt.get_unverified_header(access_token)
        except pyjwt.PyJWTError:
            return None
        if self._required_typ is not None and str(header.get("typ", "")).lower() not in (
            self._required_typ,
            f"application/{self._required_typ}",
        ):
            return None

        kid = header.get("kid")
        kid_str = str(kid) if kid else None
        if kid_str is not None and not _KID_RE.match(kid_str):
            return None  # FIX(audit3-6): мусорный kid не тратит ни refresh, ни CPU
        entries = await self._jwks.entries()
        candidates = (
            [entry for entry in entries if entry.kid == kid_str] if kid_str else list(entries)
        )
        # FIX(N9): kid не найден в кэше → один принудительный refresh → повторный
        # поиск (ротация ключа подхватывается сразу). Всё ещё нет — текущее
        # поведение (fallback на все ключи). force_refresh rate-limited от абьюза.
        if kid_str and not candidates and await self._jwks.force_refresh():
            entries = await self._jwks.entries()
            candidates = [entry for entry in entries if entry.kid == kid_str]
        if (not entries or (kid_str and not candidates)) and self._jwks.last_fetch_failed:
            # FIX(audit2-4/audit3-5): ключей (или нужного kid) нет из-за сбоя IdP — это не «невалидный токен».
            raise AuthUnavailableError("JWKS недоступен")
        if kid_str and not candidates:
            # FIX(audit2-6): kid указан, но после принудительного refresh ключа
            # нет — токен подписан неизвестным ключом; перебор всех ключей
            # лишь тратил бы CPU (амплификация).
            logger.debug("JWT с неизвестным kid=%s отклонён", kid_str)
            return None
        if not candidates:
            # Токен без kid: пробуем ограниченное число ключей.
            candidates = list(entries)
        candidates = candidates[:_MAX_KEY_ATTEMPTS]

        for entry in candidates:
            claims = self._try_decode(access_token, entry)
            if claims is None:
                continue
            return AccessToken(
                token=access_token,
                claims=claims,
                client_id=str(claims.get("client_id") or claims.get("sub") or "unknown"),
                scopes=_extract_scopes(claims),
            )
        # FIX(logging): единственный лог про неудачу — здесь (один раз на
        # запрос), а не per-key внутри цикла: при N ключах и атаке/ротации
        # per-key debug спамил бы I/O.
        logger.debug("JWT не подтверждён ни одним ключом JWKS (kid=%s)", kid)
        return None

    def _try_decode(self, token: str, entry: JwkEntry) -> dict[str, Any] | None:
        """Декодирует токен заранее сконвертированным JWK; None — не подошёл.

        FIX(perf): RSAAlgorithm.from_jwk убран из горячего пути — ключ уже
        сконвертирован в JwksCache при fetch/ротации (см. ``_parse_jwk``);
        на каждый запрос остаётся только pyjwt.decode с проверкой подписи.

        FIX(S1): фильтрация kty ≠ RSA выполнена в ``_parse_jwk`` ДО from_jwk
        (порт PR #4 в JwkEntry-архитектуру) — здесь non-RSA ключ приходит уже
        с ``public_key is None`` и пропускается без работы.

        FIX(logging): per-key logger.debug убраны — «не RSA»/«не публичный
        RSA» диагностируются один раз при парсинге, а ошибка декодирования не
        логируется вовсе (финальный результат фиксирует verify_token).

        FIX(3.2): явная проверка nbf после decode. В ``options={"require": ...}``
        nbf намеренно НЕ добавлен — не все IdP ставят этот claim, и require
        отклонил бы валидные токены без него (отсутствующий nbf — не ошибка).
        pyjwt валидирует nbf при decode с учётом leeway, но проверка
        продублирована явно: если decode когда-нибудь пойдёт с options,
        ослабляющими верификацию claim'ов, окно для «ещё не активированных»
        токенов (pre-dated replay) не откроется.
        """
        if entry.public_key is None:
            return None  # kty ≠ RSA / битый JWK — залогировано при парсинге
        try:
            claims: dict[str, Any] = pyjwt.decode(
                token,
                entry.public_key,
                algorithms=[self._algorithm],
                audience=self._audience or None,
                issuer=self._issuer_url or None,
                leeway=self._leeway,
                options={"require": ["exp"]},
            )
        except pyjwt.PyJWTError:
            # Ожидаемый путь (просроченный токен / чужая подпись / другой
            # ключ из fallback-перебора) — не ошибка infra, детализация по
            # каждому ключу только шумела бы в логах.
            return None
        if not isinstance(claims, dict):
            return None
        if self._require_sub and not claims.get("sub"):
            return None
        # FIX(3.2): nbf в будущем (дальше leeway) — токен ещё не активен.
        # FIX(bug-2.3): некоторые IdP отдают nbf строкой ("1690000000") —
        # безопасно приводим к float вместо строгой проверки типов;
        # нечисловой nbf игнорируется (отсутствующий nbf — не ошибка),
        # bool не считается валидным nbf.
        nbf = claims.get("nbf")
        nbf_val: float | None = None
        if nbf is not None and not isinstance(nbf, bool):
            try:
                nbf_val = float(nbf)
            except (ValueError, TypeError):
                nbf_val = None
        if nbf_val is not None and nbf_val > time.time() + self._leeway:
            return None
        return claims

    def get_middleware(self) -> list[Middleware]:
        """FIX(audit2-4/6): auth-middleware с on_error — 503 при недоступном IdP, 429 при брутфорсе.

        Базовый fastmcp.AuthProvider не вызывает handle_auth_error для
        исключений verify_token; без собственного on_error Starlette отдал бы 400.
        """
        base = super().get_middleware()
        return [
            Middleware(
                AuthenticationMiddleware,
                backend=BearerAuthBackend(self),
                on_error=self._on_auth_error,
            ),
            *base[1:],
        ]

    @staticmethod
    def _on_auth_error(conn: Any, exc: Exception) -> Response:
        if isinstance(exc, AuthUnavailableError):
            return JSONResponse(
                {
                    "error": "temporarily_unavailable",
                    "error_description": "Сервис аутентификации временно недоступен",
                },
                status_code=503,
                headers={"Retry-After": "10"},
            )
        if isinstance(exc, AuthRateLimitedError):
            return JSONResponse(
                {"error": "too_many_requests", "error_description": str(exc)},
                status_code=429,
                headers={"Retry-After": str(max(1, int(exc.retry_after)))},
            )
        return JSONResponse(
            {"error": "invalid_token", "error_description": "Неверный access token"},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )

    async def jwks_probe(self) -> None:
        """Readiness-проба (FIX(P1)): достаточно непустого кэша ключей.

        Без отдельного сетевого запроса: при недоступном IdP, но уже
        загруженных ключах под остаётся готовым (проверка токенов работает).
        Пустой кэш (холодный старт без IdP) → not ready.
        """
        await self._jwks.keys()
        if not self._jwks.has_keys:
            raise RuntimeError("JWKS не загружен (кэш ключей пуст)")

    async def aclose(self) -> None:
        """Закрыть общий HTTP-клиент JWKS-fetcher'а (cleanup-стек)."""
        closer = getattr(self._jwks_fetcher, "aclose", None)
        if callable(closer):
            await closer()

    async def handle_auth_error(self, context: Any, error: Exception) -> Response:
        """401/403 JSON для агента: понятный error_description без stacktrace."""
        message = str(error) or "Неверный или просроченный access token"
        status = 403 if "scope" in message.lower() else 401
        # FIX(B10): IdP/JWKS недоступен — это 503, а не «неверный токен» (клиент
        # не должен выбрасывать валидный токен и перелогиниваться).
        if isinstance(error, (httpx.HTTPError, ConnectionError, TimeoutError)):
            status = 503
            message = "Сервис аутентификации временно недоступен"
        return JSONResponse(
            {
                "error": "invalid_token",
                "error_description": message[:300],
            },
            status_code=status,
            headers={"WWW-Authenticate": "Bearer"},
        )


def build_auth_provider(settings: Settings) -> AuthProvider | None:
    """Фабрика провайдера из настроек.

    ``None`` (dev-mode без Bearer) — если auth выключен или не задан JWKS-URL;
    предупреждение уходит в лог, сервер стартует. Секрета нет: JWKS публичный.
    """
    if not settings.auth_enabled:
        logger.info("Auth выключен (MCP_AUTH_ENABLED=false) — dev-mode")
        return None
    if not settings.oidc_jwks_url:
        # FIX: без JWKS-URL auth_enabled=true теперь проходит валидатор Settings
        # только при явном MCP_DEV_MODE=true — деградация осознанная, не тихая.
        logger.warning(
            "MCP_OIDC_JWKS_URL не задан (dev_mode=True) — MCP-сервер стартует без Bearer-защиты"
        )
        return None
    return GatewayAuthProvider(
        jwks_url=settings.oidc_jwks_url,
        issuer_url=settings.oidc_issuer_url,
        audience=settings.resource_audience,
        algorithm=settings.jwt_algorithm,
        leeway=settings.jwt_leeway,
        jwks_cache_ttl=float(settings.jwks_cache_ttl),
        jwks_max_stale=float(settings.jwks_max_stale),
        required_typ=settings.jwt_required_typ,
        require_sub=settings.jwt_require_sub,
        fail_limit=settings.auth_fail_limit,
        fail_window=float(settings.auth_fail_window),
    )
