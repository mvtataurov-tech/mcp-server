"""Token exchange (RFC 8693) до IdP + кэш обменных токенов.

Вызовы вниз идут от имени пользователя/клиента: входящий Bearer используется
как ``subject_token``, а сервису выдаётся новый токен с ``audience=<сервис>``
и его scopes. Кэш выбирается backend'ом (backends.py, Redis опционален):
  * none   — NoopTokenCache: каждый вызов делает exchange (видимо в
    token_exchange_total); допустимо, но следите за IdP latency/throttling;
  * memory — MemoryTTLCache: bounded TTL/LRU внутри процесса (per-pod);
  * redis  — RedisTokenCache: общий кэш между репликами.
Trade-off без общего кэша: число exchange может вырасти до числа активных
реплик на одного пользователя/audience/scopes — docs/state-backends.md.

Кэшируемость subject-токена: ключ строится по идентичности (sub/client_id из
JWT payload). Если полезных claim'ов нет, токен НЕ кэшируется (cache bypass +
warning): хэш по всему токену менялся бы при каждой ротации JWT и инвалидил
бы запись на каждом обновлении (cache thrashing).

Аутентификация клиента перед IdP — стратегия: client_secret_basic (дефолт),
client_secret_post (dev); private_key_jwt/mTLS — интерфейс + заглушки под
тестовый стенд недели 3. Ошибки IdP маппятся в LLM-friendly текст без токенов;
5xx помечаются retryable (безопасный повтор идемпотентного grant).

Гигиена секретов:
  * client_id/client_secret — только из env (MCP_TOKEN_EXCHANGE_*), не в коде;
    в Basic-аутентификации процент-кодируются перед конкатенацией пары
    (RFC 6749 §2.3.1, FIX(3.1));
  * ключ кэша строится из sub/client_id JWT + audience + scopes + tenant —
    сам subject-токен нигде не светится (а без claim'ов токен и вовсе не
    кэшируется);
  * в логах — лишь префикс cache-key, audience и scopes.
"""

import asyncio
import base64
import hashlib
import json
import logging
import math
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import quote

import httpx
import jwt

from .backends import MemoryTTLCache, RedisTokenCache, TokenCache
from .metrics import MetricsRegistry
from .resp_client import RespError

logger = logging.getLogger(__name__)

# FIX(N6): кэш — оптимизация, не security boundary. Сбой кэша (Redis лёг) не
# должен валить gateway: логируем + метрика и идём прямым exchange.
_CACHE_ERRORS = (ConnectionError, RespError, TimeoutError, OSError)

GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
SUBJECT_TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"
REQUESTED_TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"
# Legacy-константа (пол обменных токенов в кэше): раньше использовалась как
# нижняя граница TTL; после FIX расчёта TTL не участвует — оставлена для
# совместимости внешних импортов/тестов.
_MIN_TTL_SECONDS = 30

# Подсказки для LLM по кодам ошибок IdP (RFC 8693 §2.5): без токенов и stacktrace.
_ERROR_HINTS: dict[str, str] = {
    "invalid_grant": (
        "subject_token отклонён IdP (истёк или не подходит для обмена) — "
        "обновите входящий Bearer-токен"
    ),
    "invalid_scope": (
        "запрошены scopes, не разрешённые этому клиенту/сервису — проверьте "
        "scopes политики сервиса и права клиента на IdP"
    ),
    "unauthorized_client": (
        "gateway-клиент не авторизован на token exchange — проверьте "
        "MCP_TOKEN_EXCHANGE_CLIENT_ID/SECRET и grant type на IdP"
    ),
    "invalid_target": ("целевая audience неизвестна IdP — проверьте audience в политике сервиса"),
    "unsupported_grant_type": (
        "IdP не поддерживает grant_type=token-exchange для этого клиента — "
        "включите его в настройках клиента"
    ),
}

# FIX(3.5): потолок длины error_description из тела ошибки IdP. Свободный текст
# IdP при сломанном/чужом endpoint'е может содержать фрагменты токенов или
# stack trace; в сообщение для LLM-агента попадает не больше этого числа
# печатных символов (см. ``_safe_error_detail``).
_DESCRIPTION_LIMIT = 50


class TokenExchangeError(RuntimeError):
    """IdP отклонил обмен или вернул мусор. Токена в сообщении нет."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class RetryableTokenExchangeError(TokenExchangeError):
    """5xx IdP: обмен можно безопасно повторить (grant идемпотентен).

    Выделен в подкласс, чтобы ``retry_async`` фильтровал по типу и не трогал
    прикладные 4xx (invalid_grant/invalid_scope — повтор бессмысленен).
    """


@dataclass(frozen=True)
class ServiceToken:
    """Обменный токен для конкретного downstream-сервиса."""

    access_token: str
    expires_at: float  # unix time


def _identity_from_subject(subject_token: str) -> str | None:
    """Идентичность для ключа кэша: sub/client_id из JWT payload, иначе None.

    FIX(cache-thrashing): раньше при отсутствии sub/client_id ключ строился
    из SHA-256 всего subject-токена — а хэш меняется при КАЖДОЙ ротации
    входящего JWT, поэтому запись кэша инвалидировалась на каждом обновлении
    токена (cache thrashing: exchange в IdP на каждый вызов + мусор под
    устаревшими ключами до конца TTL). Теперь отсутствие полезных claim'ов
    означает «не кэшировать»: ``_cache_key`` возвращает None и вызывающий
    обходит кэш целиком (чтение и запись), логируя warning.

    Верификация JWT здесь не нужна: ключ используется только для поиска
    записи в собственном кэше, а значение перепроверяется по expires_at на
    чтении. sub вместо хэша subject-токена даёт устойчивость кэша к ротации
    входящего токена (новый токен того же пользователя — тот же ключ).
    """
    parts = subject_token.split(".")
    if len(parts) == 3:
        try:
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            payload: Any = json.loads(base64.urlsafe_b64decode(padded))
            if isinstance(payload, dict):
                for claim in ("sub", "client_id"):
                    value = payload.get(claim)
                    if value:
                        return f"{claim}:{value}"
        except (ValueError, TypeError):
            pass
    # Не-JSON / не-dict payload / нет sub и client_id — идентичности нет.
    return None


def _jwt_claims(subject_token: str) -> dict[str, Any] | None:
    """Payload JWT без проверки подписи (токен уже верифицирован шлюзом)."""
    parts = subject_token.split(".")
    if len(parts) != 3:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        payload: Any = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def _client_identity_from_subject(subject_token: str) -> str | None:
    """FIX(edge-1.3): идентичность только по client_id/azp (без sub).

    Для ``MCP_TOKEN_CACHE_IGNORE_SUB=true``: ключ не зависит от ротации sub.
    Нет client_id/azp — идентичности нет (cache bypass, а не fallback на sub).
    """
    claims = _jwt_claims(subject_token)
    if claims is None:
        return None
    value = claims.get("azp") or claims.get("client_id")
    return f"client_id:{value}" if value else None


def _subject_context(subject_token: str) -> str:
    """FIX(audit5-5): azp/client_id и scope исходного токена для ключа кэша.

    Токены одного ``sub`` с разными клиентом или правами не должны делить
    обменный токен. Значение самого токена в ключ не входит.
    """
    parts = subject_token.split(".")
    if len(parts) != 3:
        return ""
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        payload: Any = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, TypeError):
        return ""
    if not isinstance(payload, dict):
        return ""
    client = payload.get("azp") or payload.get("client_id") or ""
    raw_scope = payload.get("scope") or payload.get("scp") or ""
    if isinstance(raw_scope, str):
        scope_items = raw_scope.split()
    elif isinstance(raw_scope, list):
        scope_items = [str(x) for x in raw_scope]
    else:
        scope_items = []
    return f"{client}|{' '.join(sorted(scope_items))}"


def _cache_key(
    subject_token: str,
    audience: str,
    scopes: Sequence[str],
    *,
    tenant: str | None = None,
    ignore_sub: bool = False,
) -> str | None:
    """Ключ = hash(identity(sub/client_id) | audience | sorted scopes | tenant).

    Разные пользователи/audience/scopes не попадают в один ключ; сам
    subject-токен в ключ не входит.

    FIX(cache-thrashing): ``None`` — токен без sub/client_id не кэшируем
    (см. ``_identity_from_subject``): хэш по «слепому» токену давал бы
    инвалидацию записи при каждой ротации JWT. Вызывающий при None обходит
    кэш и идёт в IdP прямым exchange.

    FIX(edge-1.3): ``ignore_sub=True`` (MCP_TOKEN_CACHE_IGNORE_SUB) — идентичность
    только по client_id/azp: ключ устойчив к ротации sub на сессию. Trade-off:
    обменные токены разделяются между subject'ами одного клиента — допустимо
    только при уникальном per-user client_id (предупреждение на старте).
    """
    identity = (
        _client_identity_from_subject(subject_token)
        if ignore_sub
        else _identity_from_subject(subject_token)
    )
    if identity is None:
        return None
    material = "|".join(
        (
            identity,
            _subject_context(subject_token),
            audience,
            " ".join(sorted(scopes)),
            tenant or "",
        )
    )
    return hashlib.sha256(material.encode()).hexdigest()


def _subject_exp(subject_token: str) -> float | None:
    """``exp`` subject-токена без проверки подписи (токен уже верифицирован шлюзом).

    FIX(S6): обменный токен не должен жить в кэше дольше исходного токена
    пользователя: после истечения/отзыва subject-токена кэш продолжал бы
    выдавать сервисные токены от его имени.
    """
    try:
        claims = jwt.decode(subject_token, options={"verify_signature": False})
    except Exception:  # noqa: BLE001 — не JWT / битый токен → без ограничения
        return None
    exp = claims.get("exp") if isinstance(claims, dict) else None
    return float(exp) if isinstance(exp, (int, float)) and not isinstance(exp, bool) else None


def _redact(body: str, limit: int = 200) -> str:
    """Строковое поле ошибки IdP — обрезаем до безопасной длины."""
    return (body or "").strip()[:limit]


def _safe_error_detail(code: str | None, raw_description: Any) -> str | None:
    """FIX(3.5): error_description IdP → только безопасный хвост диагностики.

    error_description — свободный текст IdP: при сломанном/чужом endpoint'е
    туда могут попасть фрагменты токенов, stack trace или внутренние
    идентификаторы, а сообщение уходит в ответ LLM-агенту. Политика:
      * код ошибки покрыт _ERROR_HINTS → описание не нужно вовсе (подсказка
        уже стандартизована) — возвращаем None;
      * иначе — обрезаем до 50 символов и выкидываем непечатные символы
        (защита от log injection: переводы строк и управляющие коды).
    """
    if not isinstance(raw_description, str):
        return None
    if code and code in _ERROR_HINTS:
        return None
    text = "".join(ch for ch in raw_description.strip()[:_DESCRIPTION_LIMIT] if ch.isprintable())
    return text or None


# --- Стратегии аутентификации gateway-клиента перед IdP -------------------------


class ClientAuthenticator(Protocol):
    """Способ аутентификации клиента на token endpoint IdP.

    Возвращает либо заголовки запроса, либо поля формы — в зависимости от
    способа (basic → Authorization header; post → client_id/secret в теле).
    """

    def auth_headers(self) -> dict[str, str]: ...
    def auth_form_fields(self) -> dict[str, str]: ...


class BasicClientAuth:
    """client_secret_basic (RFC 6749 §2.3.1) — дефолт для прода.

    FIX(3.1): client_id/client_secret процент-кодируются (quote, safe="")
    перед конкатенацией пары через «:» и base64 — по RFC 6749 §2.3.1 пара
    кодируется как application/x-www-form-urlencoded. Без кодирования секрет
    со «:», «@», «/» или пробелом ломал бы разбор пары на стороне IdP:
    client_id «a:b» + secret «c» неотличимы от client_id «a» + secret «b:c».
    Для алфавитно-цифровых кредов кодирование тождественно (обратная
    совместимость с IdP, которые уже принимают plain-пару).
    """

    def __init__(self, client_id: str, client_secret: str) -> None:
        self._client_id = client_id
        self._client_secret = client_secret

    def auth_headers(self) -> dict[str, str]:
        encoded_id = quote(self._client_id, safe="")
        encoded_secret = quote(self._client_secret, safe="")
        raw = f"{encoded_id}:{encoded_secret}".encode()
        return {"Authorization": "Basic " + base64.b64encode(raw).decode()}

    def auth_form_fields(self) -> dict[str, str]:
        return {}


class PostClientAuth:
    """client_secret_post — только для dev/тестовых стендов без TLS-терминации."""

    def __init__(self, client_id: str, client_secret: str) -> None:
        self._client_id = client_id
        self._client_secret = client_secret

    def auth_headers(self) -> dict[str, str]:
        return {}

    def auth_form_fields(self) -> dict[str, str]:
        return {"client_id": self._client_id, "client_secret": self._client_secret}


class PrivateKeyJwtClientAuth:
    """Задел под private_key_jwt (неделя 3+): интерфейс готов, реализация —
    когда появится тестовый стенд с JWKS клиента и ключом в Secret/KMS."""

    def __init__(self, client_id: str) -> None:
        self._client_id = client_id

    def auth_headers(self) -> dict[str, str]:
        raise NotImplementedError(
            "private_key_jwt ещё не реализован: нужен клиентский ключ из env/KMS "
            "и подписанный JWT-assertion в поле client_assertion"
        )

    def auth_form_fields(self) -> dict[str, str]:
        return {"client_id": self._client_id}


class MtlsClientAuth:
    """Задел под mTLS: клиентский сертификат подаётся на уровне httpx-transport'а
    (ssl_context/cert); стратегия лишь маркирует выбор и не добавляет данных."""

    def auth_headers(self) -> dict[str, str]:
        raise NotImplementedError(
            "mTLS: нужен AsyncClient с cert=/ssl_context на транспортном уровне"
        )

    def auth_form_fields(self) -> dict[str, str]:
        return {}


def make_client_authenticator(
    kind: str, *, client_id: str, client_secret: str | None = None
) -> ClientAuthenticator:
    """Фабрика стратегии из MCP_TOKEN_EXCHANGE_CLIENT_AUTH."""
    normalized = (kind or "basic").strip().lower()
    if normalized == "basic":
        return BasicClientAuth(client_id, client_secret or "")
    if normalized in ("post", "client_secret_post"):
        return PostClientAuth(client_id, client_secret or "")
    if normalized == "private_key_jwt":
        return PrivateKeyJwtClientAuth(client_id)
    if normalized == "mtls":
        return MtlsClientAuth()
    raise ValueError(
        f"Неизвестный MCP_TOKEN_EXCHANGE_CLIENT_AUTH={kind!r} "
        "(basic | post; private_key_jwt/mtls — заглушки)"
    )


def _exchange_error(response: httpx.Response) -> TokenExchangeError:
    """Ошибка IdP → понятный текст для LLM + retryable-класс по статусу.

    FIX (безопасность): сырое тело ответа больше не добавляется в сообщение —
    ``_redact(response.text)`` рисковал утечкой stack trace или случайных
    токенов при сломанном IdP. В текст попадают только поля error и
    error_description из JSON; если JSON не парсится — общее сообщение
    со статус-кодом.

    FIX(3.5): ужесточение — error_description больше не копируется в сообщение
    целиком (до 200 символов свободного текста IdP). Если код ошибки покрыт
    _ERROR_HINTS, используется только стандартизованная подсказка; иначе
    описание проходит через ``_safe_error_detail`` (обрезка до 50 печатных
    символов).
    """
    code: str | None = None
    detail: str | None = None
    try:
        payload: Any = response.json()
    except ValueError:
        payload = None
    if isinstance(payload, dict):
        raw_code = payload.get("error")
        if raw_code:
            code = _redact(str(raw_code))
        detail = _safe_error_detail(code, payload.get("error_description"))

    hint = _ERROR_HINTS.get(code or "")
    message = f"Token exchange отклонён (HTTP {response.status_code}, error={code or 'unknown'})"
    if hint is not None:
        message = f"{message}: {hint}"
    if detail:
        message = f"{message}. {detail}"
    elif code is None:
        # FIX: JSON не распарсился — не светим сырое тело ответа, только статус.
        message = f"IdP вернул некорректный ответ (HTTP {response.status_code})"

    # FIX(N15): 429 (throttling IdP) тоже retryable — обмен можно безопасно
    # повторить после паузы, как и 5xx (грант идемпотентен).
    if response.status_code >= 500 or response.status_code == 429:
        return RetryableTokenExchangeError(message, status_code=response.status_code)
    return TokenExchangeError(message, status_code=response.status_code)


# FIX(B8): запас при чтении из кэша — токен с остатком в миллисекунды не отдаём.
_READ_MARGIN_SECONDS = 2.0

# FIX(edge-1.3): watchdog ротации sub на client_id — предупреждение о возможном
# cache thrashing (более _SUB_WATCH_THRESHOLD разных sub за окно, не чаще cooldown).
_SUB_WATCH_WINDOW = 60.0
_SUB_WATCH_THRESHOLD = 5
_SUB_WATCH_MAX_KEYS = 1024
_SUB_WATCH_WARN_COOLDOWN = 300.0


class TokenExchangeClient:
    """Обмен subject-токена на токен конкретного сервиса (RFC 8693).

    Client-авторизация к IdP — стратегия ``ClientAuthenticator`` (по умолчанию
    HTTP Basic). Кэш учитывает safety margin и потолок TTL: токен кладётся с
    ``min(expires_in - margin, max_cache_ttl)``, чтобы не отдать почти
    истёкший токен и не пережить ротацию ключей надолго. Subject-токен без
    sub/client_id кэшируется в обход (cache bypass — см. ``_cache_key``).
    """

    def __init__(
        self,
        *,
        token_url: str,
        client_id: str,
        client_secret: str,
        http_client: httpx.AsyncClient | None = None,
        cache: TokenCache | None = None,
        leeway: int = 30,
        client_auth: ClientAuthenticator | None = None,
        max_cache_ttl: int | None = None,
        metrics: MetricsRegistry | None = None,
        limits: httpx.Limits | None = None,
        ignore_sub: bool = False,
    ) -> None:
        self._token_url = token_url
        self._client_id = client_id
        self._client_secret = client_secret
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(
            timeout=10.0, limits=limits if limits is not None else httpx.Limits()
        )
        self._cache = cache
        self._leeway = leeway
        self._client_auth = client_auth or BasicClientAuth(client_id, client_secret)
        self._max_cache_ttl = max_cache_ttl
        # FIX(N6): метрика сбоев кэша (деградация видна в /metrics).
        self._metrics = metrics
        # FIX(P2): single-flight — параллельные промахи кэша по одному ключу
        # делят один запрос к IdP (защита от cache stampede).
        self._inflight: dict[str, asyncio.Task[ServiceToken]] = {}
        # FIX(edge-1.3): ключ кэша без sub (opt-in) + watchdog ротации sub.
        self._ignore_sub = ignore_sub
        if ignore_sub:
            logger.warning(
                "MCP_TOKEN_CACHE_IGNORE_SUB=true: ключ кэша обменных токенов не включает "
                "sub — токены разделяются между subject'ами одного client_id. Допустимо "
                "только когда client_id уникален per-user; иначе возможна выдача токена, "
                "выпущенного по subject-токену другого пользователя"
            )
        # client_id → (начало окна, множество sub, последний warning)
        self._sub_watch: dict[str, tuple[float, set[str], float]] = {}

    @property
    def cache(self) -> TokenCache | None:
        """Backend кэша токенов — для cleanup-стека create_app() (aclose Redis)."""
        return self._cache

    def _watch_sub_rotation(self, subject_token: str) -> None:
        """FIX(edge-1.3): частая смена sub одного client_id — признак thrashing.

        Предупреждение (не чаще cooldown на клиента) подсказывает оператору
        MCP_TOKEN_CACHE_IGNORE_SUB. Память ограничена по числу клиентов;
        в логе только client_id и счётчик — без токенов и значений sub.
        """
        claims = _jwt_claims(subject_token)
        if claims is None:
            return
        sub = claims.get("sub")
        client = claims.get("azp") or claims.get("client_id")
        if not sub or not client:
            return
        client_key = str(client)
        now = time.monotonic()
        entry = self._sub_watch.get(client_key)
        if entry is None or now - entry[0] >= _SUB_WATCH_WINDOW:
            if len(self._sub_watch) >= _SUB_WATCH_MAX_KEYS:
                self._sub_watch.pop(next(iter(self._sub_watch)))
            # monotonic() считается от загрузки хоста: 0.0 глушил бы первое предупреждение.
            entry = (now, set(), -math.inf)
        window_start, subs, last_warn = entry
        subs.add(str(sub))
        if len(subs) > _SUB_WATCH_THRESHOLD and now - last_warn >= _SUB_WATCH_WARN_COOLDOWN:
            logger.warning(
                "client_id=%s: %d разных sub за %.0f с — возможен cache thrashing "
                "(каждый обмен идёт в IdP). При ротации sub на сессию рассмотрите "
                "MCP_TOKEN_CACHE_IGNORE_SUB=true (токены станут общими для subject'ов "
                "этого клиента — только при уникальном per-user client_id)",
                client_key,
                len(subs),
                _SUB_WATCH_WINDOW,
            )
            last_warn = now
        self._sub_watch[client_key] = (window_start, subs, last_warn)

    async def get_service_token(
        self,
        subject_token: str,
        audience: str,
        scopes: Sequence[str],
        *,
        tenant: str | None = None,
    ) -> ServiceToken:
        self._watch_sub_rotation(subject_token)
        key = _cache_key(
            subject_token, audience, tuple(scopes), tenant=tenant, ignore_sub=self._ignore_sub
        )
        if key is None:
            # FIX(cache-thrashing): в subject-токене нет sub/client_id — обходим
            # кэш целиком (чтение И запись). Хэш по всему токену менялся бы при
            # каждой ротации JWT и инвалидировал запись на каждом обновлении;
            # честный cache bypass дешевле thrashing'а. Warning — видимость
            # деградации: каждый вызов = exchange до IdP (token_exchange_total).
            logger.warning(
                "В subject-токене нет sub/client_id — обменный токен audience=%s "
                "не кэшируется (cache bypass): при хэшировании по токену запись "
                "инвалидировалась бы при каждой ротации JWT",
                audience,
            )

        if self._cache is not None and key is not None:
            # FIX(N6): сбой кэша (Redis недоступен) не валит обмен — warning +
            # метрика и продолжение через прямой exchange (кэш — оптимизация).
            try:
                cached = await self._cache.get(key)
            except _CACHE_ERRORS as exc:
                self._observe_cache_error("get", key, exc)
                cached = None
            if cached is not None:
                stale = False
                try:
                    data: dict[str, Any] = json.loads(cached)
                    expires_at = float(data["expires_at"])
                    subject_exp = data.get("subject_exp")
                    # FIX(S6/B8): запись валидна, пока жив и сам обменный токен
                    # (с запасом на сетевую задержку), и исходный subject-токен.
                    now = time.time()
                    subject_alive = subject_exp is None or float(subject_exp) > now
                    if expires_at > now + _READ_MARGIN_SECONDS and subject_alive:
                        return ServiceToken(
                            access_token=str(data["access_token"]),
                            expires_at=expires_at,
                        )
                    stale = True  # запись протухла (или subject-токен истёк)
                except (ValueError, KeyError, TypeError):
                    logger.debug("Битая запись кэша обменного токена: key=%s…", key[:12])
                if stale:
                    # FIX(stale-eviction): протухшая запись удаляется из кэша до
                    # похода в IdP. Иначе мёртвый токен висит в общем Redis до
                    # конца своего TTL, и каждая реплика продолжает читать его,
                    # парсить и отбрасывать на каждом вызове (лишний round-trip
                    # + мусор под ключом). Сбой delete не фатален — та же
                    # деградационная политика, что у get/set (кэш — оптимизация).
                    try:
                        await self._cache.delete(key)
                    except _CACHE_ERRORS as exc:
                        self._observe_cache_error("delete", key, exc)

        return await self._single_flight(key, subject_token, audience, scopes, tenant)

    async def _single_flight(
        self,
        key: str | None,
        subject_token: str,
        audience: str,
        scopes: Sequence[str],
        tenant: str | None,
    ) -> ServiceToken:
        """Один обмен на ключ кэша: параллельные вызовы ждут общий результат (FIX(P2)).

        Отмена ждущего вызывающего не отменяет общий обмен (shield) — остальные
        получают токен; исключение обмена доставляется всем ждущим, а при
        отсутствии ждущих «изымается» callback'ом (нет Task exception never
        retrieved).
        """
        if key is None:
            return await self._exchange_and_store(key, subject_token, audience, scopes)
        task = self._inflight.get(key)
        if task is None:
            task = asyncio.ensure_future(
                self._exchange_and_store(key, subject_token, audience, scopes)
            )
            self._inflight[key] = task

            def _done(finished: asyncio.Task[ServiceToken], _key: str = key) -> None:
                if self._inflight.get(_key) is finished:
                    del self._inflight[_key]
                if not finished.cancelled():
                    finished.exception()  # изъять: ждущих могло не остаться

            task.add_done_callback(_done)
        return await asyncio.shield(task)

    async def _exchange_and_store(
        self,
        key: str | None,
        subject_token: str,
        audience: str,
        scopes: Sequence[str],
    ) -> ServiceToken:
        """Реальный обмен у IdP + запись в кэш."""
        form = {
            "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
            "subject_token": subject_token,
            "subject_token_type": SUBJECT_TOKEN_TYPE_ACCESS,
            "requested_token_type": REQUESTED_TOKEN_TYPE_ACCESS,
            "audience": audience,
        }
        # Пустой scope не отправляем: строгие IdP отвечают invalid_scope на scope="".
        scope = " ".join(s for s in scopes if s)
        if scope:
            form["scope"] = scope
        form.update(self._client_auth.auth_form_fields())

        response = await self._client.post(
            self._token_url,
            data=form,
            headers=self._client_auth.auth_headers(),
        )

        if response.status_code >= 400:
            raise _exchange_error(response)

        # FIX(N16): не-dict payload / нечисловой expires_in / не-JSON — понятная
        # ошибка без сырого тела ответа (защита от утечки и от TypeError/int()).
        try:
            payload: Any = response.json()
        except ValueError:
            raise TokenExchangeError("IdP вернул некорректный ответ") from None
        if not isinstance(payload, dict):
            raise TokenExchangeError("IdP вернул некорректный ответ")
        access_token = str(payload.get("access_token") or "")
        if not access_token:
            raise TokenExchangeError("IdP вернул ответ без access_token")
        expires_raw = payload.get("expires_in")
        if expires_raw is None:
            expires_in = 300
        else:
            try:
                # FIX(B8): float-строки ("3600.0") допустимы, bool/NaN/inf — нет.
                if isinstance(expires_raw, bool):
                    raise TypeError
                expires_float = float(expires_raw)
                if not math.isfinite(expires_float):
                    raise ValueError
                expires_in = int(expires_float)
            except (TypeError, ValueError):
                raise TokenExchangeError("IdP вернул некорректный ответ") from None
            if expires_in <= 0:
                # FIX(B8): токен с нулевым/отрицательным сроком уже недействителен.
                raise TokenExchangeError("IdP вернул токен с некорректным сроком действия")

        token = ServiceToken(access_token=access_token, expires_at=time.time() + expires_in)
        if self._cache is not None and key is not None:
            # FIX(cache-thrashing): запись — только при непустом ключе (токен с
            # sub/client_id); «слепые» токены кэш обходят и на чтении, и на
            # записи. FIX: TTL-баг — если expires_in (напр. 10s) <= leeway
            # (30s), старый max(_MIN_TTL_SECONDS, ...) кэшировал уже истёкший
            # токен на 30s. Теперь TTL = expires_in - leeway с нижним порогом в
            # 1 секунду: почти истёкшие токены живут в кэше 1 секунду.
            ttl = max(1, int(expires_in - self._leeway))
            if self._max_cache_ttl is not None:
                ttl = min(ttl, self._max_cache_ttl)
            # FIX(S6): не дольше жизни subject-токена; уже истёкший — не кэшируем.
            subject_exp = _subject_exp(subject_token)
            if subject_exp is not None:
                subject_left = int(subject_exp - time.time())
                if subject_left <= 0:
                    ttl = 0
                else:
                    ttl = min(ttl, subject_left)
            # FIX(N6): сбой записи в кэш не валит обмен — токен уже получен.
            try:
                if ttl > 0:
                    entry: dict[str, Any] = {
                        "access_token": access_token,
                        "expires_at": token.expires_at,
                    }
                    if subject_exp is not None:
                        entry["subject_exp"] = subject_exp
                    await self._cache.set(key, json.dumps(entry), ttl_seconds=ttl)
            except _CACHE_ERRORS as exc:
                self._observe_cache_error("set", key, exc)
        logger.info(
            "token exchange ok: audience=%s scopes=%s key=%s…",
            audience,
            sorted(scopes),
            (key[:12] if key is not None else "-"),
        )
        return token

    def _observe_cache_error(self, op: str, key: str, exc: Exception) -> None:
        """FIX(N6): явная деградация кэша — warning + counter, без сырого токена."""
        logger.warning(
            "Token cache %s недоступен (%s); иду прямым exchange: key=%s…",
            op,
            exc,
            key[:12],
        )
        if self._metrics is not None:
            self._metrics.incr("token_cache_errors_total", op=op)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()


# --- Legacy-алиасы (неделя 2) ---------------------------------------------------------

MemoryTokenCache = MemoryTTLCache


def make_token_cache(redis_url: str | None) -> TokenCache:
    """Legacy-фабрика: Redis при настроенном URL, иначе in-process кэш.

    Канонический путь теперь — ``build_token_cache(settings)`` из backends.py
    (явный выбор backend'а); обёртка оставлена для скриптов и тестов.
    """
    if redis_url:
        return RedisTokenCache(redis_url)
    logger.warning(
        "REDIS_URL не задан — кэш обменных токенов in-memory "
        "(per-pod; общий кэш — TOKEN_CACHE_BACKEND=redis)"
    )
    return MemoryTTLCache()
