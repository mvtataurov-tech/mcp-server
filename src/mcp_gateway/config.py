"""Настройки приложения через pydantic-settings.

Читает переменные окружения с префиксом ``MCP_`` (например, ``MCP_PORT=9000``)
и/или файл ``.env``. Фабрика ``get_settings()`` с lru_cache гарантирует,
что парсинг окружения происходит один раз за процесс.

Секреты (client secret token exchange) приходят только из env / K8s Secret —
в коде и .env.example их нет, только пустые плейсхолдеры.

State backends (Redis — опциональный backend, не зависимость):
  * ``token_cache_backend``: none | memory | redis;
  * ``rate_limit_backend``: off | local | redis;
  * ``circuit_breaker_backend``: local (per-pod; Redis — кандидат недели 3+).
Backend=redis требует ``redis_url`` — валидатор роняет старт с понятной ошибкой
(fail fast). Silent fallback redis → memory/local НЕ делается намеренно:
меняется семантика лимита/кэша (глобальный vs per-pod) — см. docs/state-backends.md.

Поля backend'ов принимают оба имени env-переменной: с префиксом ``MCP_``
(конвенция репозитория) и без него (имена из ТЗ, как в .env.example):
``AliasChoices("TOKEN_CACHE_BACKEND", "MCP_TOKEN_CACHE_BACKEND")``.
"""

from functools import lru_cache
from typing import Annotated, Literal
from urllib.parse import urlparse

import httpx
from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# FIX: whitelist асимметричных алгоритмов JWT для валидатора jwt_algorithm —
# явный запрет "none" и симметричных HS* (защита от Algorithm Confusion).
_ALLOWED_JWT_ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"})


_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def check_secure_url(url: str, label: str) -> None:
    """FIX(audit2-8): ValueError, если URL не https (localhost допускается).

    Секреты клиента и токены нельзя отправлять по открытому HTTP. Исключение —
    loopback для локальной разработки; прочее — через MCP_ALLOW_INSECURE_URLS.
    """
    parsed = urlparse(url)
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and (parsed.hostname or "") in _LOCAL_HOSTS:
        return
    raise ValueError(
        f"{label}={url!r}: требуется https:// (для dev — MCP_ALLOW_INSECURE_URLS=true)"
    )


class Settings(BaseSettings):
    # SettingsConfigDict вместо class-based Config (deprecated в pydantic v2).
    model_config = SettingsConfigDict(
        env_prefix="MCP_",
        env_file=".env",
        extra="ignore",
    )

    host: str = "0.0.0.0"
    port: int = 8080

    # Источник OpenAPI-спеки (legacy single-spec путь): файл или URL.
    openapi_spec_url: str | None = None
    openapi_spec_path: str | None = None

    # Redis — опциональный backend. Задаётся ТОЛЬКО если какой-то backend=redis;
    # для Redis-free baseline (memory/local/off) не требуется и не проверяется.
    redis_url: str | None = Field(None, validation_alias=AliasChoices("MCP_REDIS_URL", "REDIS_URL"))
    log_level: str = "INFO"
    # Формат логов: text (DEV) или json (PROD, 12-Factor) — logging_config.py.
    log_format: str = Field("text", validation_alias="MCP_LOG_FORMAT", pattern="^(text|json)$")

    # Лимиты шейпера ответов (invoke_operation и meta-tools).
    max_response_chars: int = 16000  # ~4000 токенов (грубо 1 токен ≈ 4 символа)
    default_list_limit: int = 20
    request_timeout: float = 30.0

    # --- Пул соединений httpx (клиенты к downstream-сервисам и IdP) ---
    # Дефолты совпадают с httpx (100 / 20), но теперь настраиваются: шлюз с сотнями
    # параллельных вызовов LLM-агентов упирается в PoolTimeout при малом пуле.
    http_max_connections: int = Field(
        100,
        ge=1,
        validation_alias=AliasChoices("MCP_HTTP_MAX_CONNECTIONS", "HTTP_MAX_CONNECTIONS"),
    )
    http_max_keepalive_connections: int = Field(
        20,
        ge=0,
        validation_alias=AliasChoices(
            "MCP_HTTP_MAX_KEEPALIVE_CONNECTIONS", "HTTP_MAX_KEEPALIVE_CONNECTIONS"
        ),
    )
    http_keepalive_expiry: float = Field(
        5.0,
        gt=0,
        validation_alias=AliasChoices("MCP_HTTP_KEEPALIVE_EXPIRY", "HTTP_KEEPALIVE_EXPIRY"),
    )

    # --- Доверенные прокси (FIX 2.1: корректный IP клиента за балансировщиком) ---
    # За Nginx/ALB ``request.client.host`` — адрес самого прокси, и все клиенты
    # попадают в один бакет ``ip:<proxy_ip>`` rate-limiter'а. При
    # trust_proxy_headers=true middleware читает IP из X-Forwarded-For /
    # X-Real-IP (с валидацией адреса через ipaddress — защита от подделки).
    trust_proxy_headers: bool = False
    # Whitelist peer-IP прокси, чьим заголовкам верим. Пустой список = доверять
    # любому peer при trust_proxy_headers=true; непустой — заголовок читается
    # только если request.client.host входит в список.
    # FIX(2.1/env): Annotated[..., NoDecode] — pydantic-settings декодирует
    # complex-поля через json.loads НА УРОВНЕ ИСТОЧНИКА (до field_validator),
    # и строка "10.0.0.1, 10.0.0.2" роняла Settings с JSONDecodeError.
    # NoDecode отдаёт сырую строку before-валидатору _split_trusted_proxies
    # (comma-split), как и предусмотрено конвенцией env-строк репозитория.
    # FIX(S4): записи — одиночные IP или CIDR (10.0.0.0/8); при непустом списке
    # цепочка X-Forwarded-For разбирается справа налево (клиент = первый
    # недоверенный адрес), а не по самому левому (подделываемому) элементу.
    trusted_proxies: Annotated[list[str], NoDecode] = []

    # FIX(S7): если задан, /metrics требует ``Authorization: Bearer <token>``
    # (секрет — только env/Secret). None — открыт (закрывайте NetworkPolicy/ingress).
    metrics_token: str | None = None
    # FIX(B9): сколько секунд uvicorn ждёт завершения активных соединений (SSE)
    # при SIGTERM; должно быть меньше terminationGracePeriodSeconds пода.
    shutdown_timeout: int = 20

    # --- OAuth 2.1 resource server (входящий Bearer) ---
    auth_enabled: bool = True
    oidc_issuer_url: str | None = None  # iss, который проверяем
    oidc_jwks_url: str | None = None  # JWKS IdP (публичные ключи)
    resource_audience: str = "mcp-gateway"  # aud: наш resource identifier
    jwt_algorithm: str = "RS256"
    jwks_cache_ttl: int = 300  # секунд
    # FIX(audit3-4): предельный возраст устаревших ключей при недоступном IdP (0 — без предела).
    jwks_max_stale: int = 3600
    # FIX(3.4): дефолт 10, а не 30 секунд. Leeway расширяет окно replay для уже
    # истёкших токенов: протухший на N секунд токен принимается ещё N + leeway,
    # и 30s давали лишние 20 секунд окна при штатной NTP-синхронизации часов.
    # 10s покрывают типичный clock skew между IdP и gateway с запасом; больше
    # — только при документированном расхождении часов. Переопределение:
    # MCP_JWT_LEEWAY (см. также дефолт GatewayAuthProvider.leeway).
    jwt_leeway: int = 10
    # FIX(audit2-6): опциональная проверка заголовка typ (RFC 9068: "at+jwt") и
    # обязательность claim sub; лимит неуспешных попыток аутентификации на IP
    # (0 — выключено) защищает от CPU-амплификации поддельными токенами.
    jwt_required_typ: str | None = None
    jwt_require_sub: bool = False
    auth_fail_limit: int = 30
    auth_fail_window: int = 60
    # FIX(audit2-10): /docs, /redoc, /openapi.json по умолчанию выключены.
    enable_docs: bool = False
    # FIX(audit2-5): open-breaker этих сервисов выводит под из балансировки
    # (пусто — все сервисы, прежнее поведение); остальные дают degraded (200).
    ready_required_services: Annotated[list[str], NoDecode] = []
    # FIX(audit2-5): False — /ready не раскрывает тексты исключений (только код).
    ready_verbose_errors: bool = True  # в манифестах деплоя задано false (FIX(audit3-8))
    # FIX(audit2-8): разрешить http:// для URL IdP/сервисов (только dev).
    allow_insecure_urls: bool = False
    # FIX(audit3-2): считать отказом breaker'а и HTTP 500 (по умолчанию только 502/503/504).
    cb_count_500: bool = False
    # FIX(bug-2.2): считать отказом breaker'а и HTTP 429 (opt-in, по аналогии с
    # cb_count_500). Прочие 4xx (400/401/403/404…) не открывают breaker никогда.
    cb_count_429: bool = False
    # FIX(sliding-window): time-based скользящее окно circuit breaker'а.
    # MCP_CB_WINDOW_SECONDS — длина окна оценки процента ошибок;
    # MCP_CB_FAILURE_RATE_THRESHOLD — доля отказов в окне для открытия (0..1].
    # Обратная совместимость: per-policy cb_failure_threshold (бывший порог
    # «N ошибок подряд») теперь минимальный объём вызовов в окне до оценки
    # процента — см. CircuitBreaker в resilience.py.
    cb_window_seconds: int = Field(60, ge=1)
    cb_failure_rate_threshold: float = Field(0.5, gt=0.0, le=1.0)
    # FIX(audit2-8): явный base_url legacy-сервиса (приоритетнее servers[0] спеки)
    # и allowlist хостов (пусто — без ограничений).
    legacy_base_url: str | None = None
    allowed_hosts: Annotated[list[str], NoDecode] = []
    # FIX(audit4-4): дополнительные запрещённые header-параметры meta-tools.
    forbidden_headers: Annotated[list[str], NoDecode] = []
    # FIX(audit6-3): максимум байт тела входящего запроса (0 — без лимита).
    max_request_bytes: int = 1_048_576
    # POST /upload: opt-in (MCP_UPLOAD_ENABLED=true); дефолт false — роутер
    # не подключается к приложению вовсе.
    upload_enabled: bool = False
    # POST /upload: максимум байт файла (MCP_UPLOAD_MAX_BYTES); при превышении — 413.
    upload_max_bytes: int = Field(10_485_760, ge=1)
    # POST /upload: allowlist имён сервисов из services.yaml, которым разрешён
    # upload (MCP_UPLOAD_ALLOWED_SERVICES="a,b"); пусто = все сервисы политик.
    upload_allowed_services: Annotated[list[str], NoDecode] = []
    # FIX: явное подтверждение dev-mode. auth_enabled=true без JWKS-URL раньше
    # тихо отключало Bearer-защиту (только warning в лог); теперь требует
    # явного MCP_DEV_MODE=true — иначе fail fast на старте (_validate_auth_jwks).
    dev_mode: bool = False

    # Scopes, обязательные для вызова tools (MCP_REQUIRED_SCOPES="a,b").
    # Пустой список = не проверять (полагается только на транспортный auth).
    required_scopes: list[str] = []

    # --- FIX(N2): auth-пайплайн для legacy-спеки (invoke_operation) ---
    # Audience обменного токена для legacy-сервиса. Если token exchange настроен,
    # но audience не задана — invoke_operation fail closed (actionable error-dict),
    # а не тихий анонимный passthrough.
    legacy_audience: str | None = None
    legacy_scopes_read: list[str] = ["read"]
    legacy_scopes_write: list[str] = ["write"]

    # --- Token exchange до IdP (исходящие токены сервисам) ---
    token_exchange_url: str | None = None  # token endpoint IdP
    token_exchange_client_id: str | None = None
    token_exchange_client_secret: str | None = None  # только env/Secret, не код
    # Стратегия аутентификации клиента перед IdP:
    #   basic — client_secret_basic (дефолт); post — client_secret_post (dev);
    #   private_key_jwt / mtls — интерфейс готов, реализация на неделе 3+.
    token_exchange_client_auth: str = "basic"

    # --- Кэш обменных токенов (Redis опционален) ---
    # none   — не кэшировать; каждый вызов делает token exchange;
    # memory — bounded TTL/LRU кэш внутри процесса (per-pod, дефолт);
    # redis  — общий кэш между репликами; требует REDIS_URL.
    token_cache_backend: Literal["none", "memory", "redis"] = Field(
        "memory",
        validation_alias=AliasChoices("MCP_TOKEN_CACHE_BACKEND", "TOKEN_CACHE_BACKEND"),
    )
    token_cache_max_entries: int = Field(
        5000,
        validation_alias=AliasChoices("MCP_TOKEN_CACHE_MAX_ENTRIES", "TOKEN_CACHE_MAX_ENTRIES"),
    )
    # Запас до истечения токена: TTL кэша = min(expires_in - margin, max_ttl).
    token_cache_safety_margin_seconds: int = Field(
        30,
        validation_alias=AliasChoices(
            "MCP_TOKEN_CACHE_SAFETY_MARGIN_SECONDS", "TOKEN_CACHE_SAFETY_MARGIN_SECONDS"
        ),
    )
    token_cache_max_ttl_seconds: int = Field(
        300,
        validation_alias=AliasChoices(
            "MCP_TOKEN_CACHE_MAX_TTL_SECONDS", "TOKEN_CACHE_MAX_TTL_SECONDS"
        ),
    )
    # FIX(edge-1.3): ключ кэша без sub — только client_id/azp (+ audience, scopes,
    # tenant). Opt-in против thrashing, когда IdP ротирует sub на каждую сессию.
    # ВНИМАНИЕ: обменные токены разделяются между subject'ами одного client_id —
    # допустимо только когда client_id уникален per-user (иначе пользователь может
    # получить токен, выпущенный по subject-токену другого пользователя).
    token_cache_ignore_sub: bool = False

    # --- Rate limit (Redis опционален) ---
    # off   — gateway не лимитит; полагаемся на IdP/ingress/downstream;
    # local — per-pod limiter для защиты процесса; НЕ точный глобальный
    #         security boundary (effective global ≈ local_limit × replicas);
    # redis — точный distributed limit; требует REDIS_URL.
    rate_limit_backend: Literal["off", "local", "redis"] = Field(
        "local",
        validation_alias=AliasChoices("MCP_RATE_LIMIT_BACKEND", "RATE_LIMIT_BACKEND"),
    )
    rate_limit_rpm: int = 120  # запросов вниз в минуту на client_id
    rate_limit_window: int = 60  # размер окна, секунд
    # FIX(N6): политика при сбое backend'а лимитера (Redis лёг). Лимитер — граница
    # безопасности, поэтому деградация явная и конфигурируемая, не молчаливая:
    #   fail_closed (дефолт) — понятная ошибка вызывающему (вызов не пропускаем);
    #   fail_open — пропустить + warning + counter rate_limit_backend_errors_total.
    rate_limit_on_error: Literal["fail_closed", "fail_open"] = Field(
        "fail_closed",
        validation_alias=AliasChoices("MCP_RATE_LIMIT_ON_ERROR", "RATE_LIMIT_ON_ERROR"),
    )

    # --- Circuit breaker (всегда local per-pod) ---
    circuit_breaker_backend: Literal["local"] = Field(
        "local",
        validation_alias=AliasChoices("MCP_CIRCUIT_BREAKER_BACKEND", "CIRCUIT_BREAKER_BACKEND"),
    )

    # --- Per-service auth policies ---
    services_config_path: str | None = None  # YAML со списком сервисов

    @field_validator("required_scopes", mode="before")
    @classmethod
    def _split_required_scopes(cls, value: object) -> object:
        """``MCP_REQUIRED_SCOPES=\\"a,b\\"`` → ``["a", "b"]``.

        Env — всегда строка; pydantic-settings пытается распарсить complex-поле
        как JSON и при неудаче отдаёт сырую строку сюда.
        """
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("legacy_scopes_read", "legacy_scopes_write", mode="before")
    @classmethod
    def _split_legacy_scopes(cls, value: object) -> object:
        """FIX(N2): ``MCP_LEGACY_SCOPES_READ=\\"a,b\\"`` → ``["a", "b"]`` (как required_scopes)."""
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("ready_required_services", mode="before")
    @classmethod
    def _split_ready_required(cls, value: object) -> object:
        """``MCP_READY_REQUIRED_SERVICES="a,b"`` → ``["a", "b"]``."""
        if isinstance(value, str):
            return [h.strip() for h in value.split(",") if h.strip()]
        return value

    @field_validator("upload_allowed_services", mode="before")
    @classmethod
    def _split_upload_allowed(cls, value: object) -> object:
        """``MCP_UPLOAD_ALLOWED_SERVICES="a,b"`` → ``["a", "b"]``."""
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("forbidden_headers", mode="before")
    @classmethod
    def _split_forbidden_headers(cls, value: object) -> object:
        """``MCP_FORBIDDEN_HEADERS="a,b"`` → ``["a", "b"]``."""
        if isinstance(value, str):
            return [h.strip() for h in value.split(",") if h.strip()]
        return value

    @field_validator("allowed_hosts", mode="before")
    @classmethod
    def _split_allowed_hosts(cls, value: object) -> object:
        """FIX(audit2-8): ``MCP_ALLOWED_HOSTS="a,b"`` → ``["a", "b"]`` (нижний регистр)."""
        if isinstance(value, str):
            return [h.strip().lower() for h in value.split(",") if h.strip()]
        return value

    @model_validator(mode="after")
    def _validate_secure_urls(self) -> "Settings":
        """FIX(audit2-8): URL IdP/JWKS/token exchange — только https (кроме localhost)."""
        if self.allow_insecure_urls:
            return self
        for env_name, url in (
            ("MCP_TOKEN_EXCHANGE_URL", self.token_exchange_url),
            ("MCP_OIDC_JWKS_URL", self.oidc_jwks_url),
            ("MCP_OIDC_ISSUER_URL", self.oidc_issuer_url),
            ("MCP_LEGACY_BASE_URL", self.legacy_base_url),
        ):
            if url:
                check_secure_url(url, env_name)
        return self

    @model_validator(mode="after")
    def _validate_http_limits(self) -> "Settings":
        """keepalive-пул не может превышать общий лимит соединений."""
        if self.http_max_keepalive_connections > self.http_max_connections:
            raise ValueError(
                "MCP_HTTP_MAX_KEEPALIVE_CONNECTIONS не может превышать MCP_HTTP_MAX_CONNECTIONS"
            )
        return self

    @model_validator(mode="after")
    def _validate_trusted_proxies_required(self) -> "Settings":
        """FIX(sec-4.1): trust_proxy_headers без списка доверенных прокси — fail fast.

        Пустой список прежде означал «доверять любому peer»: X-Forwarded-For
        подделывался напрямую с клиента (обход лимитов auth и rate limit).
        Включение чтения заголовков требует явных IP/CIDR доверенных прокси.
        """
        if self.trust_proxy_headers and not self.trusted_proxies:
            raise ValueError(
                "MCP_TRUST_PROXY_HEADERS=true требует непустой MCP_TRUSTED_PROXIES "
                "(IP/CIDR доверенных прокси): пустой список доверяет заголовкам от "
                "любого peer и позволяет подменить IP клиента"
            )
        return self

    def http_limits(self) -> httpx.Limits:
        """``httpx.Limits`` из настроек пула соединений."""
        return httpx.Limits(
            max_connections=self.http_max_connections,
            max_keepalive_connections=self.http_max_keepalive_connections,
            keepalive_expiry=self.http_keepalive_expiry,
        )

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _split_trusted_proxies(cls, value: object) -> object:
        """FIX(2.1): ``MCP_TRUSTED_PROXIES=\\"a,b\\"`` → ``["a", "b"]`` (как required_scopes).

        Сырая строка до сюда благодаря аннотации ``NoDecode`` на поле — без неё
        pydantic-settings падает на json.loads ещё до валидаторов.
        """
        if isinstance(value, str):
            return [ip.strip() for ip in value.split(",") if ip.strip()]
        return value

    @field_validator("rate_limit_window")
    @classmethod
    def _validate_rate_limit_window(cls, value: int) -> int:
        """FIX(2.3): окно < 1 секунды фактически отключало лимитирование.

        При rate_limit_window=0.5 (или меньше) refill_per_sec становится
        огромным и токен-бакет пополняется мгновенно — граница безопасности
        деградирует до «проходить всё» молча. Fail fast на старте настроек,
        а не тихая деградация в рантайме.
        """
        if value < 1:
            raise ValueError(
                f"MCP_RATE_LIMIT_WINDOW={value} слишком мало: окно должно быть >= 1 "
                "секунды (иначе бакет пополняется мгновенно и лимит фактически "
                "отключён). Задайте MCP_RATE_LIMIT_WINDOW=60 или больше."
            )
        return value

    @field_validator("jwt_algorithm")
    @classmethod
    def _validate_jwt_algorithm(cls, value: str) -> str:
        """FIX: жёсткий whitelist асимметричных алгоритмов (RS*/ES*).

        Запрет ``none`` и симметричных HS* предотвращает Algorithm Confusion:
        злоумышленник не может подписать токен HMAC-секретом, совпадающим с
        публичным значением из JWKS. Нормализуем регистр/пробелы.
        """
        normalized = (value or "").strip().upper()
        if normalized not in _ALLOWED_JWT_ALGORITHMS:
            raise ValueError(
                f"MCP_JWT_ALGORITHM={value!r} недопустим: разрешены только "
                f"асимметричные алгоритмы {sorted(_ALLOWED_JWT_ALGORITHMS)} "
                "(запрет 'none' и HS* — защита от Algorithm Confusion)"
            )
        return normalized

    @model_validator(mode="after")
    def _validate_redis_dependency(self) -> "Settings":
        """Fail fast: backend=redis без REDIS_URL — ошибка конфигурации.

        Падает на старте процесса (а не тихо деградирует в memory/local):
        смена backend'а меняет семантику лимита/кэша, поэтому fallback
        redis → memory считается silent-поломкой и запрещён.
        """
        redis_dependent = [
            name
            for name, value in (
                ("TOKEN_CACHE_BACKEND", self.token_cache_backend),
                ("RATE_LIMIT_BACKEND", self.rate_limit_backend),
            )
            if value == "redis"
        ]
        if redis_dependent and not self.redis_url:
            raise ValueError(
                f"{', '.join(redis_dependent)}=redis требует REDIS_URL. "
                "Задайте REDIS_URL (или MCP_REDIS_URL) или переключите backend "
                "на memory/local — silent fallback не делается (меняется "
                "семантика лимита/кэша)."
            )
        return self

    @model_validator(mode="after")
    def _validate_auth_jwks(self) -> "Settings":
        """FIX: auth_enabled=true без JWKS-URL раньше тихо отключал Bearer.

        build_auth_provider() возвращал None с warning'ом в лог — сервер
        стартовал без защиты. Теперь это допустимо только при явном
        MCP_DEV_MODE=true; иначе fail fast на этапе инициализации настроек.
        """
        if self.auth_enabled and not self.oidc_jwks_url and not self.dev_mode:
            raise ValueError(
                "MCP_AUTH_ENABLED=true, но MCP_OIDC_JWKS_URL не задан — "
                "Bearer-защита отключится молча (dev-mode). Задайте JWKS-URL "
                "или явно подтвердите dev-mode через MCP_DEV_MODE=true."
            )
        return self

    @model_validator(mode="after")
    def _validate_issuer_when_jwks(self) -> "Settings":
        """FIX(N19): auth включён и JWKS задан, но issuer пуст — fail fast.

        Без MCP_OIDC_ISSUER_URL проверка ``iss`` входящих токенов не выполняется
        (pyjwt получает issuer=None), что молча ослабляет валидацию. Требуем
        явный issuer, когда Bearer-защита реально включена (задан JWKS-URL).
        """
        if self.auth_enabled and self.oidc_jwks_url and not self.oidc_issuer_url:
            raise ValueError(
                "MCP_AUTH_ENABLED=true и MCP_OIDC_JWKS_URL задан, но "
                "MCP_OIDC_ISSUER_URL пуст — проверка iss входящих токенов "
                "невозможна. Задайте MCP_OIDC_ISSUER_URL (iss вашего IdP)."
            )
        return self


@lru_cache
def get_settings() -> Settings:
    # FIX: pydantic-mypy плагин считает поля с validation_alias обязательными
    # аргументами __init__ (ложное срабатывание при AliasChoices) — runtime
    # использует дефолты; подавляем только call-arg на этой строке.
    return Settings()  # type: ignore[call-arg]
