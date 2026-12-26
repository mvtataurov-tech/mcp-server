# mcp-server

MCP-шлюз для интеграции внутренних микросервисов с LLM-агентами. Шлюз превращает OpenAPI-спецификации сервисов в MCP-инструменты и выполняет вызовы агентов от имени пользователя: каждому сервису передаётся обменный токен (RFC 8693) с нужной audience и минимальными scopes, а не общий статический токен.

## Возможности

- Инструменты создаются из OpenAPI-спек через `FastMCP.from_openapi`. Прямыми инструментами становятся эндпоинты с тегом `agent`; остальные доступны через `search_operations`, `describe_operation`, `invoke_operation`. Дополнительно есть `whoami`, `list_services`, курированные инструменты billing и внутренний `get_gateway_routing_map` — лёгкая таблица маршрутизации `{tool_name -> endpoint_path}` для mcp-gateway.
- Входящая защита: OAuth 2.1 resource server, проверка Bearer JWT по JWKS IdP (`iss`, `aud`, `exp`, `nbf`).
- Вызовы вниз: token exchange на каждый сервис, scopes по методу (GET/HEAD — чтение, остальные — запись), кэш обменных токенов.
- Защита и устойчивость: rate limit, circuit breaker, retry, лимиты размеров запросов, ответов и спек, исключение внутренних и destructive-эндпоинтов, маскирование секретов в логах.
- Stateless HTTP (`/mcp`, Streamable HTTP): несколько реплик без sticky sessions. Redis необязателен: кэш токенов и rate limit работают в памяти pod'а.

## Документация

| Документ | Содержание |
| --- | --- |
| [`docs/architecture.md`](docs/architecture.md) | Схема с номерами элементов, назначение элементов, последовательность обработки запроса |
| [`docs/requirements.md`](docs/requirements.md) | Функциональные требования, требования к защите, нефункциональные требования, ограничения |
| [Раздел 8 «Связь рисков и требований»](docs/requirements.md#8-связь-рисков-и-требований) | Какие риски закрывает каждое требование и что остаётся незакрытым |
| [`docs/admin-guide.md`](docs/admin-guide.md) | Деплой, подключение сервисов и импорт OpenAPI-спек, мониторинг, расшифровка кодов ошибок |
| [`docs/sizing.md`](docs/sizing.md) | Число подов, ресурсы, кэш токенов и лимиты под нагрузку |
| [`docs/auth.md`](docs/auth.md) | Авторизация, token exchange, требования к IdP |
| [`docs/state-backends.md`](docs/state-backends.md) | Хранилища состояния, работа без Redis, включение Redis |
| [`docs/runbook.md`](docs/runbook.md) | Проверка работы по уровням, эксплуатационные заметки, диагностика |
| [`docs/gateway-routing-map.md`](docs/gateway-routing-map.md) | Компактный `search_operations` и внутренний `get_gateway_routing_map` для таблицы маршрутизации mcp-gateway |

## Требования

- Python 3.11+, `uv`, Docker; для деплоя — `kubectl` или Helm и доступ к кластеру.
- `fastmcp` `>=3.2,<4`, `mcp` 1.x.
- IdP с JWKS и поддержкой token exchange (см. [`docs/auth.md`](docs/auth.md)).

## Быстрый старт

```bash
make install     # uv sync
make dev         # локальный запуск на :8080 без auth (dev-режим)
make smoke       # E2E: dev IdP, мок-сервисы и шлюз с auth
make check       # ruff, black, mypy --strict, pytest
```

Без `MCP_OIDC_JWKS_URL` шлюз стартует без Bearer-защиты только при явном `MCP_DEV_MODE=true`. Без `MCP_TOKEN_EXCHANGE_*` вызовы сервисов идут без Bearer. Для production оба режима недопустимы.

## Эндпоинты

| Путь | Назначение |
| --- | --- |
| `/mcp` | MCP по Streamable HTTP (stateless, Bearer) |
| `POST /upload` | Проксирование файлов в сервисы мимо MCP (opt-in: `MCP_UPLOAD_ENABLED`; Bearer + token exchange) |
| `GET /health` | Liveness: только процесс, 200 |
| `GET /ready` | Readiness: спека или сервисы, JWKS, breaker'ы, Redis (если используется); 503 при `not_ready` |
| `GET /metrics` | JSON-метрики: счётчики, задержки, состояние breaker'ов; закрывается `MCP_METRICS_TOKEN` |

## Политики сервисов

Файл `services.yaml` (`MCP_SERVICES_CONFIG_PATH`, образец — [`services.example.yaml`](services.example.yaml)):

```yaml
services:
  - name: billing
    base_url: https://billing.internal.example
    audience: api://billing                # aud обменного токена
    spec_path: specs/billing.openapi.yaml  # или spec_url (только https)
    scopes_read: [billing.read]            # GET/HEAD
    scopes_write: [billing.write]          # остальные методы
    api_version: "2024-11-01"
    timeout: 20.0
    max_retries: 2
    rate_limit_per_minute: 120
    cb_failure_threshold: 5
    cb_recovery_seconds: 60.0
    expose_destructive: false              # DELETE не публикуется как инструмент
```

Каждый сервис монтируется отдельным сервером с префиксом `<name>_` у имён инструментов. Неработающая спека пропускает только свой сервис, он перемонтируется в фоне. Импорт спецификаций — в [руководстве администратора](docs/admin-guide.md).

Правила публикации эндпоинтов (первое совпадение побеждает):

| # | Правило | Результат |
| --- | --- | --- |
| 1 | `/(internal\|admin\|health)/*` | Исключено |
| 2 | Методы `DELETE`, `TRACE`, `OPTIONS` | Исключено |
| 3 | Тег `agent` | Инструмент |
| 4 | Остальное | Только через `invoke_operation` |

## Meta-tools и таблица маршрутизации шлюза

### Компактный search_operations

`search_operations` работает по индексу эндпоинтов, построенному **в памяти при старте** (единый источник — загруженная спека; диск не читается), и возвращает компактные записи вместо кусков OpenAPI-спеки:

```json
[{"tool_name": "listUsers", "description": "Список пользователей", "required_params": []}]
```

* `tool_name` — имя MCP-инструмента (operationId с санитизацией, как в `fastmcp.from_openapi`);
* `description` — summary/description, обрезанный до 200 символов;
* `required_params` — обязательные path/query/header-параметры + required-поля тела запроса.

Если совпадений нет — не пустой массив и не ошибка, а подсказка для LLM:

```json
[{"message": "Операции не найдены. Доступные категории: [agent, orders, users]. Уточните запрос."}]
```

### Внутренний get_gateway_routing_map (тег gateway-internal)

Для построения таблицы маршрутизации `{tool_name -> endpoint_path}` mcp-gateway вызывает внутренний инструмент `get_gateway_routing_map` — минималистичный словарь без описаний и схем, по тому же индексу в памяти:

```json
{"listUsers": "/users", "getUser": "/users/{userId}", "searchOrders": "/orders/search"}
```

Инструмент помечен тегом **`gateway-internal`** (`meta_tools.GATEWAY_INTERNAL_TAG`): шлюз фильтрует его из списка для LLM-агента при `tools/list` либо вызывает напрямую по имени. Служебные пути и исключённые методы в таблицу не попадают (единый фильтр с route maps). Подробнее — [`docs/gateway-routing-map.md`](docs/gateway-routing-map.md).

## Upload endpoint

`POST /upload` проксирует файлы в downstream-сервисы, минуя MCP-протокол: multipart/form-data на входе → multipart/form-data вниз. По умолчанию выключен (`MCP_UPLOAD_ENABLED=false`).

Защита та же, что на `/mcp`: Bearer JWT по JWKS IdP, `MCP_REQUIRED_SCOPES`, token exchange (RFC 8693) с audience сервиса и его `scopes_write`. Устойчивость отдельная от MCP-вызовов: бакет rate limit `{service}:upload`, breaker `{service}:upload` (участвует в `/ready`), retry только для PUT и только транспортных ошибок. Ответ пробрасывает статус и тело downstream (обрезка до `MCP_MAX_RESPONSE_CHARS` с пометкой).

Поля запроса (multipart/form-data):

| Поле | Обязательное | Описание |
| --- | --- | --- |
| `file` | да | Файл до `MCP_UPLOAD_MAX_BYTES` (дефолт 10485760 = 10 МиБ); больше — 413 |
| `service` | да | Имя сервиса из `services.yaml`; allowlist — `MCP_UPLOAD_ALLOWED_SERVICES` (пусто = все) |
| `path` | да | Путь на downstream: начинается с `/`, без `..`, схем URL и управляющих символов |
| `method` | нет | `POST` (дефолт), `PUT` или `PATCH` |

Переменные окружения: `MCP_UPLOAD_ENABLED`, `MCP_UPLOAD_MAX_BYTES`, `MCP_UPLOAD_ALLOWED_SERVICES` (описания — в таблице настроек ниже). Лимит тела `/upload` не зависит от `MCP_MAX_REQUEST_BYTES`; chunked-тело спулится на диск, а не в память.

Пример запроса:

```bash
curl -X POST http://localhost:8080/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@report.pdf" \
  -F "service=docs" \
  -F "path=/api/documents/upload" \
  -F "method=POST"
```

Настройка и мониторинг — в [руководстве администратора](docs/admin-guide.md#настройка-upload-endpointа), диагностика — в [runbook](docs/runbook.md#диагностика-проблем-с-upload).

## Настройки

Переменные окружения с префиксом `MCP_`; образец — [`.env.example`](.env.example). Параметры хранилищ принимают также имена без префикса (`TOKEN_CACHE_BACKEND`, `RATE_LIMIT_BACKEND`, `REDIS_URL`).

| Переменная | По умолчанию | Описание |
| --- | --- | --- |
| **Сервис** | | |
| `MCP_HOST`, `MCP_PORT` | `0.0.0.0`, `8080` | Адрес и порт |
| `MCP_LOG_LEVEL` | `INFO` | Уровень логирования |
| `MCP_LOG_FORMAT` | `text` | Формат логов: `text` (DEV) или `json` (PROD, 12-Factor) — JSON-строки с `timestamp/level/message/request_id/service`; секреты (Bearer/JWT, password/secret) маскируются до вывода |
| `MCP_METRICS_TOKEN` | — | Если задан, `/metrics` требует `Authorization: Bearer` |
| `MCP_SHUTDOWN_TIMEOUT` | `20` | Время на корректную остановку, с (меньше `terminationGracePeriodSeconds`) |
| `MCP_SERVICES_CONFIG_PATH` | — | YAML с политиками сервисов |
| `MCP_OPENAPI_SPEC_PATH`, `MCP_OPENAPI_SPEC_URL` | — | Единая спека (legacy-режим); URL только https |
| `MCP_LEGACY_BASE_URL` | — | Заменяет `servers[0]` спеки |
| `MCP_LEGACY_AUDIENCE` | — | Audience обменного токена legacy-сервиса; без неё при настроенном обмене `invoke_operation` отклоняется |
| `MCP_LEGACY_SCOPES_READ`, `MCP_LEGACY_SCOPES_WRITE` | `read`, `write` | Scopes legacy-сервиса |
| `MCP_MAX_RESPONSE_CHARS` | `16000` | Предел размера ответа инструмента |
| `MCP_DEFAULT_LIST_LIMIT` | `20` | Предел элементов списка |
| `MCP_REQUEST_TIMEOUT` | `30.0` | Таймаут запросов к бэкендам, с |
| `MCP_HTTP_MAX_CONNECTIONS` | `100` | Предел одновременных соединений httpx-клиента (на сервис и на IdP); при нехватке — `PoolTimeout` |
| `MCP_HTTP_MAX_KEEPALIVE_CONNECTIONS` | `20` | Сколько простаивающих соединений держать открытыми; не больше `MCP_HTTP_MAX_CONNECTIONS` |
| `MCP_HTTP_KEEPALIVE_EXPIRY` | `5.0` | Через сколько секунд закрывается простаивающее соединение |
| `MCP_MAX_REQUEST_BYTES` | `1048576` | Предел тела входящего запроса, при превышении 413 (0 — без предела) |
| `MCP_UPLOAD_ENABLED` | `false` | Включает `POST /upload` — проксирование файлов в сервисы мимо MCP (Bearer JWT + token exchange, как на `/mcp`) |
| `MCP_UPLOAD_MAX_BYTES` | `10485760` | Максимум байт файла для `/upload`, при превышении 413; лимит тела `/upload` не зависит от `MCP_MAX_REQUEST_BYTES` |
| `MCP_UPLOAD_ALLOWED_SERVICES` | — | Сервисы, разрешённые для `/upload` (через запятую; пусто = все из `services.yaml`) |
| `MCP_FORBIDDEN_HEADERS` | — | Дополнительные запрещённые header-параметры (через запятую); встроенный список включает `X-Forwarded-*`, `X-Real-IP`, `Proxy-*`, `Connection`, `X-User-*`, `X-Auth-*` |
| `MCP_ALLOWED_HOSTS` | — | Разрешённые хосты `base_url`, спек, IdP и JWKS (через запятую) |
| `MCP_ALLOW_INSECURE_URLS` | `false` | Разрешить http (кроме localhost) |
| `MCP_ENABLE_DOCS` | `false` | Включить `/docs`, `/redoc`, `/openapi.json` |
| `MCP_DEV_MODE` | `false` | Явное разрешение работы без JWKS |
| `MCP_READY_REQUIRED_SERVICES` | — | Сервисы, критичные для `/ready`; остальные дают `degraded` |
| `MCP_READY_VERBOSE_ERRORS` | `true` | Подробные причины в `/ready` (в манифестах `false`) |
| **Входящий Bearer** | | |
| `MCP_AUTH_ENABLED` | `true` | Защита `/mcp` |
| `MCP_OIDC_ISSUER_URL` | — | Ожидаемый `iss` (обязателен при заданном JWKS) |
| `MCP_OIDC_JWKS_URL` | — | JWKS IdP |
| `MCP_RESOURCE_AUDIENCE` | `mcp-server` | Ожидаемый `aud` |
| `MCP_JWT_ALGORITHM` | `RS256` | Алгоритм подписи; разрешены RS*/ES*, `none` и HS* запрещены |
| `MCP_JWT_LEEWAY` | `10` | Допуск расхождения часов, с |
| `MCP_JWT_REQUIRED_TYP` | — | Требуемое значение `typ`, например `at+jwt` |
| `MCP_JWT_REQUIRE_SUB` | `false` | Требовать `sub` |
| `MCP_JWKS_CACHE_TTL` | `300` | TTL кэша JWKS, с |
| `MCP_JWKS_MAX_STALE` | `3600` | Сколько использовать устаревшие ключи при недоступном IdP, с (0 — без предела); затем 503 |
| `MCP_REQUIRED_SCOPES` | — | Scopes, из которых нужен хотя бы один (через запятую; пусто — не проверять) |
| `MCP_AUTH_FAIL_LIMIT`, `MCP_AUTH_FAIL_WINDOW` | `30`, `60` | Неудачных проверок с IP за окно до 429 |
| `MCP_TRUST_PROXY_HEADERS` | `false` | Читать IP клиента из `X-Forwarded-For` |
| `MCP_TRUSTED_PROXIES` | — | IP и CIDR доверенных прокси; обязателен при `MCP_TRUST_PROXY_HEADERS=true` (пустой список останавливает старт) |
| **Token exchange** | | |
| `MCP_TOKEN_EXCHANGE_URL` | — | Token endpoint IdP |
| `MCP_TOKEN_EXCHANGE_CLIENT_ID` | — | Client id шлюза |
| `MCP_TOKEN_EXCHANGE_CLIENT_SECRET` | — | Секрет, только окружение или Secret |
| `MCP_TOKEN_EXCHANGE_CLIENT_AUTH` | `basic` | `basic` или `post` |
| **Кэш токенов** | | |
| `MCP_TOKEN_CACHE_BACKEND` | `memory` | `none`, `memory`, `redis` |
| `MCP_TOKEN_CACHE_MAX_ENTRIES` | `5000` | Размер кэша в памяти |
| `MCP_TOKEN_CACHE_SAFETY_MARGIN_SECONDS` | `30` | TTL = `expires_in` минус запас |
| `MCP_TOKEN_CACHE_MAX_TTL_SECONDS` | `300` | Потолок TTL |
| **Rate limit** | | |
| `MCP_RATE_LIMIT_BACKEND` | `local` | `off`, `local` (на pod), `redis` (общий) |
| `MCP_RATE_LIMIT_RPM` | `120` | Вызовов в окне на вызывающего |
| `MCP_RATE_LIMIT_WINDOW` | `60` | Окно, целое число секунд не меньше 1 |
| `MCP_RATE_LIMIT_ON_ERROR` | `fail_closed` | Сбой backend'а: `fail_closed` или `fail_open` |
| **Устойчивость и Redis** | | |
| `MCP_CIRCUIT_BREAKER_BACKEND` | `local` | Только `local` |
| `MCP_CB_COUNT_500` | `false` | Считать отказом также HTTP 500 (по умолчанию только 502, 503, 504) |
| `MCP_CB_WINDOW_SECONDS` | `60` | Скользящее окно circuit breaker'а: период оценки процента ошибок, с |
| `MCP_CB_FAILURE_RATE_THRESHOLD` | `0.5` | Доля отказов в окне для открытия breaker'а (0..1]; минимальный объём вызовов — `cb_failure_threshold` политики |
| `MCP_REDIS_URL` | — | Нужен только при `redis`-backend'ах; `rediss://` включает TLS |

Если спека не загрузилась, сервер стартует только с meta-tools, а `/ready` возвращает 503.

## Команды

```bash
make install       # uv sync
make dev           # локальный запуск
make test          # pytest
make lint          # ruff, black, mypy
make check         # lint + test, как в CI
make docker-build  # образ (TAG, REGISTRY, IMAGE_REPO — окружение)
make docker-run    # контейнер на :8080
make deploy        # scripts/deploy.sh (kubectl)
make dev-idp       # тестовый IdP на :8090
make dev-service   # мок-сервис (NAME=orders PORT=8081)
make smoke         # E2E всего стека
make check-auth    # проверка цепочки авторизации в одном процессе
```

CI (`.github/workflows/ci.yml`): ruff, black, mypy strict, тесты, сборка образа, pip-audit, gitleaks. Релиз (`release.yml`): тег `v*` собирает образ, публикует в ghcr и при `K8S_DEPLOY_ENABLED=true` выкладывает в кластер.

## Структура проекта

```text
├── src/mcp_gateway/
│   ├── server.py          # приложение: auth, инструменты, монтирование сервисов, /mcp
│   ├── config.py          # настройки и проверка при старте
│   ├── auth.py            # проверка входящего JWT, кэш JWKS
│   ├── token_exchange.py  # RFC 8693 и кэш обменных токенов
│   ├── downstream.py      # исходящий клиент, ключ вызывающего
│   ├── executor.py        # выполнение вызовов billing и meta-tools
│   ├── upload.py          # POST /upload: проксирование файлов мимо MCP
│   ├── services_server.py # сервер сервиса из OpenAPI-спеки
│   ├── service_policy.py  # политики сервисов
│   ├── route_maps.py      # правила публикации эндпоинтов
│   ├── spec_loader.py     # загрузка и проверка спек
│   ├── preprocess.py, index.py, meta_tools.py, curated_tools.py, billing_tools.py
│   ├── backends.py, resp_client.py, ratelimit.py, resilience.py
│   ├── shaping.py, errors.py, health.py, metrics.py
├── scripts/               # test, build, deploy, dev IdP, мок-сервисы, smoke, check_auth_flow
├── deploy/k8s/            # манифесты Kubernetes
├── deploy/helm/mcp-server/  # Helm-чарт
├── examples/              # политики для локального smoke
├── tests/                 # тесты
├── docs/                  # документация
├── .github/workflows/     # ci.yml, release.yml
├── services.example.yaml, .env.example, Dockerfile, pyproject.toml, Makefile
```