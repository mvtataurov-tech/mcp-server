# Руководство администратора mcp-gateway

Руководство описывает установку, настройку и сопровождение шлюза. Назначение и устройство — в [`architecture.md`](architecture.md), требования — в [`requirements.md`](requirements.md), проверки и диагностика — в [`runbook.md`](runbook.md).

## Содержание

1. [Подготовка](#подготовка)
2. [Деплой в Kubernetes](#деплой-в-kubernetes)
3. [Параметры запуска](#параметры-запуска)
4. [Импорт спецификации API](#импорт-спецификации-api)
5. [Настройка upload endpoint'а](#настройка-upload-endpointа)
6. [Мониторинг](#мониторинг)
7. [Расшифровка кодов ошибок](#расшифровка-кодов-ошибок)
8. [Обновление и откат](#обновление-и-откат)

## Подготовка

### Что нужно до деплоя

| Что | Требование |
| --- | --- |
| Кластер | Kubernetes с `kubectl` и доступом к namespace шлюза. Для Helm — Helm 3 |
| Образ | Собранный образ в реестре (`bash scripts/build.sh --push`) или готовый из `ghcr.io/mvtataurov-tech/mcp-server` |
| IdP | JWKS-адрес, issuer, token endpoint с grant `token-exchange` (RFC 8693) |
| Клиент IdP для шлюза | Confidential-клиент с правом token exchange, `client_id` и `client_secret` |
| Ресурсы IdP | Для каждого сервиса зарегистрирована audience (например, `api://billing`), клиенту шлюза разрешён обмен на неё |
| Сервисы | Каждый сервис проверяет токен своей audience и доступен из namespace шлюза |
| Спеки | OpenAPI 3.x по одному файлу на сервис |

### Настройка IdP

1. Опубликуйте JWKS и укажите issuer, который попадает в `iss` токенов.
2. Токены агентов выпускайте с `aud=mcp-server` (значение `MCP_RESOURCE_AUDIENCE`) и хотя бы одним scope из `MCP_REQUIRED_SCOPES`, например `mcp.invoke`.
3. Создайте клиента шлюза, включите для него grant `token-exchange` и аутентификацию `client_secret_basic` (или `client_secret_post`).
4. Для каждого сервиса разрешите клиенту шлюза обмен на audience сервиса и выдачу scopes из `scopes_read` и `scopes_write`.
5. Обменный токен должен сохранять `sub` или `client_id` пользователя: по ним сервис видит, чей это вызов.

Схема токенов и проверок — в [`auth.md`](auth.md).

### Секреты

Секреты хранятся только в Kubernetes Secret или в переменных окружения CI. В ConfigMap, образе и git их быть не должно.

```bash
kubectl -n mcp-server create secret generic mcp-server-secrets \
  --from-literal=MCP_TOKEN_EXCHANGE_URL='https://idp.internal/realms/main/protocol/openid-connect/token' \
  --from-literal=MCP_TOKEN_EXCHANGE_CLIENT_ID='mcp-gateway' \
  --from-literal=MCP_TOKEN_EXCHANGE_CLIENT_SECRET='<секрет клиента>'
```

Все три значения нужны для работы token exchange. Если задана лишь часть, вызовы сервисов отклоняются при включённом auth. Для backend'а Redis с паролем добавьте `MCP_REDIS_URL` с учётными данными в процентной записи (`p%40ss` для `p@ss`).

## Деплой в Kubernetes

Доступны два способа: манифесты `deploy/k8s/` со скриптом `scripts/deploy.sh` и Helm-чарт `deploy/helm/mcp-server`. Оба дают одинаковую конфигурацию: 2 реплики, непривилегированный пользователь, `readOnlyRootFilesystem`, probes `/health` и `/ready`, rolling update без недоступности.

### Шаг 1. Настройте конфигурацию

Основные параметры задаются в `deploy/k8s/01-configmap.yaml` (или в `values.yaml` для Helm):

| Параметр | Что указать |
| --- | --- |
| `MCP_OIDC_ISSUER_URL` | issuer IdP, без завершающего `/`, если IdP его не добавляет в `iss` |
| `MCP_OIDC_JWKS_URL` | адрес JWKS |
| `MCP_RESOURCE_AUDIENCE` | audience входящих токенов (по умолчанию `mcp-server`) |
| `MCP_REQUIRED_SCOPES` | scopes, один из которых обязателен для вызова tools |
| `MCP_SERVICES_CONFIG_PATH` | путь к `services.yaml` внутри pod'а (`/etc/mcp-server/services.yaml`) |
| `MCP_TRUST_PROXY_HEADERS`, `MCP_TRUSTED_PROXIES` | при работе за ingress: доверенные адреса прокси (IP или CIDR) |
| `MCP_READY_REQUIRED_SERVICES` | критичные сервисы для `/ready`; при нескольких сервисах задайте явно |
| `MCP_METRICS_TOKEN` | токен для `/metrics` (лучше в Secret) |

Полный список настроек с назначением каждой — в разделе [«Параметры запуска»](#параметры-запуска). Образец значений — [`.env.example`](../.env.example).

Политики сервисов описываются в `services.yaml` (ConfigMap `mcp-server-services`). Формат и добавление сервиса — в разделе [«Импорт спецификации API»](#импорт-спецификации-api).

### Шаг 2а. Деплой манифестами

```bash
# образ собирается и публикуется отдельно
bash scripts/build.sh --push

# применить манифесты, создать Secret из env, обновить образ, дождаться rollout
MCP_TOKEN_EXCHANGE_CLIENT_SECRET='<секрет>' \
MCP_TOKEN_EXCHANGE_CLIENT_ID='mcp-gateway' \
IMAGE=ghcr.io/mvtataurov-tech/mcp-server:<тег> \
  bash scripts/deploy.sh
```

Скрипт выполняет шаги: создаёт namespace при отсутствии, применяет `deploy/k8s/0*.yaml`, создаёт Secret из переменных окружения, подставляет образ, ждёт `rollout status` (180 с) и проверяет `/health` и `/ready` внутри pod'а. Скрипт создаёт в Secret только `MCP_TOKEN_EXCHANGE_CLIENT_ID` и `MCP_TOKEN_EXCHANGE_CLIENT_SECRET`; `MCP_TOKEN_EXCHANGE_URL` добавьте в ConfigMap `01-configmap.yaml` или в Secret.

Переменные скрипта: `K8S_NAMESPACE` (по умолчанию `mcp-server`), `DEPLOYMENT`, `CONTAINER`, `ROLLOUT_TIMEOUT`, `SMOKE_URL` (проверка по внешнему адресу).

| Манифест | Роль |
| --- | --- |
| `01-configmap.yaml` | Настройки шлюза без секретов |
| `02-services-configmap.yaml` | `services.yaml` с политиками сервисов |
| `03-deployment.yaml` | Deployment: 2 реплики, probes, ограничения безопасности |
| `04-service.yaml` | ClusterIP, порт 80 → 8080 |
| `05-networkpolicy.yaml` | Ограничение входящего и исходящего трафика; подправьте namespace'ы и CIDR |
| `secret.example.yaml` | Образец Secret; сам скрипт его не применяет |

### Шаг 2б. Деплой Helm

```bash
kubectl create namespace mcp-server
# Secret с token exchange создаётся заранее (см. «Секреты»)

helm upgrade --install mcp-server deploy/helm/mcp-server \
  --namespace mcp-gateway \
  --set image.tag=<тег> \
  --set oidc.issuerUrl=https://idp.internal/realms/main \
  --set oidc.jwksUrl=https://idp.internal/realms/main/protocol/openid-connect/certs \
  --set-file servicesConfig=services.yaml
```

По умолчанию чарт разворачивает baseline без Redis: `backends.tokenCache=memory`, `backends.rateLimit=local`, включены HPA (2–8 реплик, 70% CPU) и PodDisruptionBudget. Service слушает порт 80 и направляет трафик на 8080. Если `image.tag` пуст, берётся версия приложения из чарта; в production задавайте тег или digest явно.

### Шаг 3. Подключите спеки сервисов

Спека должна быть доступна шлюзу по пути из `spec_path` или по адресу из `spec_url`. Варианты:

- `spec_url`: шлюз скачивает спеку при старте (https и хост из `MCP_ALLOWED_HOSTS`). Самый простой путь для Helm.
- `spec_path` и ConfigMap: каждая спека — файл в ConfigMap `mcp-server-specs`, смонтированном в `/etc/mcp-server/specs/`. Размер ConfigMap не больше 1 МиБ.
- `spec_path` и свой образ: спеки копируются в образ на этапе сборки.

Пример для манифестов (добавьте в `03-deployment.yaml`):

```bash
kubectl -n mcp-server create configmap mcp-server-specs \
  --from-file=orders.yaml=specs/orders.openapi.yaml \
  --from-file=customers.yaml=specs/customers.openapi.yaml
```

```yaml
# volumeMounts контейнера
- name: specs
  mountPath: /etc/mcp-server/specs
  readOnly: true
# volumes pod'а
- name: specs
  configMap:
    name: mcp-gateway-specs
```

В чарте Helm такого тома нет: используйте `spec_url` или добавьте том в шаблон `deployment.yaml`. Не монтируйте том поверх `/etc/mcp-server`: там лежит `services.yaml`.

### Шаг 4. Проверьте деплой

```bash
kubectl -n mcp-server get pods,deploy,svc
kubectl -n mcp-server port-forward svc/mcp-server 8080:80 &

curl -s localhost:8080/health          # {"status":"ok"}
curl -s localhost:8080/ready           # {"status":"ready"}

# без токена шлюз должен ответить 401
curl -s -o /dev/null -w '%{http_code}\n' localhost:8080/mcp \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# с токеном IdP (aud=mcp-server): должны вернуться whoami, list_services и инструменты сервисов
curl -s localhost:8080/mcp -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
```

Если `/ready` отвечает 503, смотрите [расшифровку](#ответы-ready) и логи (`kubectl -n mcp-server logs deploy/mcp-server`).

### Включение Redis (по необязательному выбору)

Redis нужен, когда требуется общий кэш токенов или точный распределённый лимит.

1. Поднимите Redis с TLS (`rediss://`), ACL-пользователем, у которого доступны команды `GET`, `SET`, `DEL`, `INCR`, `EXPIRE`, `TTL`, `PING`, `EVAL` на ключи `mcp-gw:*`, и сетевой изоляцией только для pod'ов шлюза.
2. Задайте `MCP_REDIS_URL` в Secret.
3. Переключите нужные backend'ы: `MCP_TOKEN_CACHE_BACKEND=redis`, `MCP_RATE_LIMIT_BACKEND=redis`. Для Helm: `--set redis.enabled=true --set redis.url=… --set backends.tokenCache=redis --set backends.rateLimit=redis`.
4. Выполните rolling restart. `/ready` начнёт проверять Redis.

Подмены `redis → memory` при сбое нет: при недоступном Redis `/ready` отвечает 503, а лимитер действует по `MCP_RATE_LIMIT_ON_ERROR`. Подробности — в [`state-backends.md`](state-backends.md).

## Параметры запуска

Какие значения выбрать под вашу нагрузку и число пользователей — в [руководстве по расчёту](sizing.md).

Шлюз настраивается переменными окружения с префиксом `MCP_` и/или файлом `.env` (образец — [`.env.example`](../.env.example)). Параметры хранилищ принимают также имена без префикса: `TOKEN_CACHE_BACKEND`, `RATE_LIMIT_BACKEND`, `REDIS_URL`. В Kubernetes несекретные значения лежат в ConfigMap (`deploy/k8s/01-configmap.yaml` или `values.yaml` Helm-чарта), секреты — в Secret. Неверная конфигурация останавливает запуск с понятным сообщением (см. [«Ошибки старта»](#ошибки-старта)).

В колонке «Что управляет» указано, на какую часть работы шлюза влияет параметр.

| Переменная | По умолчанию | Описание | Что управляет |
| --- | --- | --- | --- |
| **Сервис** | | | |
| `MCP_HOST`, `MCP_PORT` | `0.0.0.0`, `8080` | Адрес и порт | Сетевой интерфейс и порт, на которых слушает HTTP-сервер (`/mcp`, `/health`, `/ready`, `/metrics`) |
| `MCP_LOG_LEVEL` | `INFO` | Уровень логирования | Подробность логов шлюза; `DEBUG` полезен при диагностике, но увеличивает объём логов. Построчные записи MCP SDK о каждом запросе (`mcp.server.lowlevel.server`, `mcp.server.streamable_http`) выводятся только на `DEBUG` |
| `MCP_LOG_FORMAT` | `text` | Формат логов: `text` или `json` | В PROD ставьте `json` (12-Factor): одна JSON-строка на событие с полями `timestamp`, `level`, `message`, `request_id`, `service`; вывод в stdout |
| `MCP_METRICS_TOKEN` | — | Если задан, `/metrics` требует `Authorization: Bearer` | Защита эндпоинта метрик Prometheus; без токена метрики открыты всем, кто достанет до порта |
| `MCP_SHUTDOWN_TIMEOUT` | `20` | Время на корректную остановку, с (меньше `terminationGracePeriodSeconds`) | Сколько шлюз дожидается завершения текущих запросов и закрытия соединений при остановке pod'а |
| `MCP_SERVICES_CONFIG_PATH` | — | YAML с политиками сервисов | Список подключённых сервисов: адреса, audience, scopes, таймауты, лимиты (формат — в разделе «Импорт спецификации API») |
| `MCP_OPENAPI_SPEC_PATH`, `MCP_OPENAPI_SPEC_URL` | — | Единая спека (legacy-режим); URL только https | Источник OpenAPI-спеки одного сервиса без `services.yaml`; из неё строятся инструменты |
| `MCP_LEGACY_BASE_URL` | — | Заменяет `servers[0]` спеки | Адрес, на который шлюз отправляет вызовы legacy-сервиса, независимо от `servers` в спеке |
| `MCP_LEGACY_AUDIENCE` | — | Audience обменного токена legacy-сервиса; без неё при настроенном обмене `invoke_operation` отклоняется | Для какого сервиса IdP выпускает токен при обмене в legacy-режиме |
| `MCP_LEGACY_SCOPES_READ`, `MCP_LEGACY_SCOPES_WRITE` | `read`, `write` | Scopes legacy-сервиса | Права токена сервиса: для GET/HEAD и для остальных методов соответственно |
| `MCP_MAX_RESPONSE_CHARS` | `16000` | Предел размера ответа инструмента | Размер ответа, который попадёт в контекст LLM (около 4000 токенов); длиннее — обрезается с пометкой `truncated` |
| `MCP_DEFAULT_LIST_LIMIT` | `20` | Предел элементов списка | Сколько элементов списка возвращается агенту по умолчанию; остальные отсекаются, шлюз добавляет `hint` |
| `MCP_REQUEST_TIMEOUT` | `30.0` | Таймаут запросов к бэкендам, с | Таймаут загрузки спеки и вызовов legacy-сервиса без политики; для сервисов из `services.yaml` действует поле `timeout` их политики |
| `MCP_HTTP_MAX_CONNECTIONS` | `100` | Предел одновременных соединений httpx-клиента (на сервис и на IdP) | Пропускная способность при параллельных вызовах; при нехватке запросы ждут и падают с `PoolTimeout`. При сотнях параллельных вызовов агентов увеличьте |
| `MCP_HTTP_MAX_KEEPALIVE_CONNECTIONS` | `20` | Сколько простаивающих соединений держать открытыми; не больше `MCP_HTTP_MAX_CONNECTIONS` | Повторное использование соединений (экономия TLS-рукопожатий) |
| `MCP_HTTP_KEEPALIVE_EXPIRY` | `5.0` | Через сколько секунд закрывается простаивающее соединение | Время жизни простаивающего соединения в пуле |
| `MCP_MAX_REQUEST_BYTES` | `1048576` | Предел тела входящего запроса, при превышении 413 (0 — без предела) | Защита от слишком больших запросов к `/mcp`; на `/upload` не действует (у него отдельный лимит) |
| `MCP_UPLOAD_ENABLED` | `false` | Включает `POST /upload` — проксирование файлов в сервисы мимо MCP | По умолчанию эндпоинт выключен: роут, его breaker'ы и лимиты не создаются. Аутентификация та же, что на `/mcp` (Bearer JWT + token exchange) |
| `MCP_UPLOAD_MAX_BYTES` | `10485760` | Максимум байт файла для `/upload`, при превышении 413 | Лимит тела `/upload` в middleware = это значение + запас на multipart-обвязку; chunked-тело спулится на диск, а не в память |
| `MCP_UPLOAD_ALLOWED_SERVICES` | — | Сервисы, разрешённые для `/upload` (через запятую; пусто = все) | Ограничивает, в какие сервисы из `services.yaml` можно слать файлы; опечатка в имени логируется на старте |
| `MCP_FORBIDDEN_HEADERS` | — | Дополнительные запрещённые header-параметры (через запятую); встроенный список включает `X-Forwarded-*`, `X-Real-IP`, `Proxy-*`, `Connection`, `X-User-*`, `X-Auth-*` | Какие заголовки вызывающий не может подставить через параметры спеки (защита от подмены служебных заголовков) |
| `MCP_ALLOWED_HOSTS` | — | Разрешённые хосты `base_url`, спек, IdP и JWKS (через запятую) | Список хостов, к которым шлюзу разрешено ходить; защита от SSRF через подставленные URL |
| `MCP_ALLOW_INSECURE_URLS` | `false` | Разрешить http (кроме localhost) | Проверку https для адресов IdP, JWKS, спек и сервисов; включайте только в тестовой среде |
| `MCP_ENABLE_DOCS` | `false` | Включить `/docs`, `/redoc`, `/openapi.json` | Публикацию интерактивной документации самого шлюза |
| `MCP_DEV_MODE` | `false` | Явное разрешение работы без JWKS | Разрешает запуск с `MCP_AUTH_ENABLED=true` без `MCP_OIDC_JWKS_URL`: Bearer-защита при этом не работает. Без этого флага такой запуск останавливается ошибкой; только для разработки |
| `MCP_READY_REQUIRED_SERVICES` | — | Сервисы, критичные для `/ready`; остальные дают `degraded` | Какие сервисы выводят pod из балансировки (503), если их breaker открыт |
| `MCP_READY_VERBOSE_ERRORS` | `true` | Подробные причины в `/ready` (в манифестах `false`) | Раскрывать ли в ответе `/ready` тексты ошибок; в продуктиве отключайте |
| **Входящий Bearer** | | | |
| `MCP_AUTH_ENABLED` | `true` | Защита `/mcp` | Проверку токена вызывающего; при `false` эндпоинт открыт без аутентификации |
| `MCP_OIDC_ISSUER_URL` | — | Ожидаемый `iss` (обязателен при заданном JWKS) | Какой издатель токенов считается доверенным |
| `MCP_OIDC_JWKS_URL` | — | JWKS IdP | Откуда шлюз берёт публичные ключи для проверки подписи токенов |
| `MCP_RESOURCE_AUDIENCE` | `mcp-server` | Ожидаемый `aud` | Для какого ресурса должен быть выпущен входящий токен; токены для других адресатов отклоняются |
| `MCP_JWT_ALGORITHM` | `RS256` | Алгоритм подписи; разрешены RS*/ES*, `none` и HS* запрещены | Алгоритм проверки подписи токена (защита от подмены алгоритма) |
| `MCP_JWT_LEEWAY` | `10` | Допуск расхождения часов, с | Допустимая разница часов шлюза и IdP при проверке `exp` и `nbf` |
| `MCP_JWT_REQUIRED_TYP` | — | Требуемое значение `typ`, например `at+jwt` | Тип токена в заголовке JWT; отсекает токены другого назначения (например, ID-токены) |
| `MCP_JWT_REQUIRE_SUB` | `false` | Требовать `sub` | Отклонять ли токены без `sub` |
| `MCP_JWKS_CACHE_TTL` | `300` | TTL кэша JWKS, с | Как часто шлюз перечитывает ключи IdP |
| `MCP_JWKS_MAX_STALE` | `3600` | Сколько использовать устаревшие ключи при недоступном IdP, с (0 — без предела); затем 503 | Устойчивость к недоступности JWKS: как долго шлюз продолжает работать на старых ключах |
| `MCP_REQUIRED_SCOPES` | — | Scopes, из которых нужен хотя бы один (через запятую; пусто — не проверять) | Минимальные права вызывающего для работы с инструментами шлюза |
| `MCP_AUTH_FAIL_LIMIT`, `MCP_AUTH_FAIL_WINDOW` | `30`, `60` | Неудачных проверок с IP за окно до 429 | Защиту от перебора токенов: после превышения IP получает 429 на время окна |
| `MCP_TRUST_PROXY_HEADERS` | `false` | Читать IP клиента из `X-Forwarded-For` | Определение IP клиента за балансировщиком или ingress (ключ лимитов и защиты от перебора) |
| `MCP_TRUSTED_PROXIES` | — | IP и CIDR доверенных прокси; без списка при включённых заголовках пишется предупреждение | От каких прокси принимаются заголовки `X-Forwarded-For`; без списка клиент мог бы подделать свой IP |
| **Token exchange** | | | |
| `MCP_TOKEN_EXCHANGE_URL` | — | Token endpoint IdP | Куда шлюз отправляет запрос обмена токена (RFC 8693); без него вызовы сервисам идут без Bearer (dev-режим) |
| `MCP_TOKEN_EXCHANGE_CLIENT_ID` | — | Client id шлюза | Под каким клиентом шлюз аутентифицируется на IdP |
| `MCP_TOKEN_EXCHANGE_CLIENT_SECRET` | — | Секрет, только окружение или Secret | Секрет клиента шлюза; храните только в Secret |
| `MCP_TOKEN_EXCHANGE_CLIENT_AUTH` | `basic` | `basic` или `post` | Способ передачи учётных данных клиента на token endpoint: заголовок Basic или поля формы |
| **Кэш токенов** | | | |
| `MCP_TOKEN_CACHE_BACKEND` | `memory` | `none`, `memory`, `redis` | Где хранятся обменные токены: нигде, в памяти pod'а или в общем Redis |
| `MCP_TOKEN_CACHE_MAX_ENTRIES` | `5000` | Размер кэша в памяти | Сколько токенов держит кэш `memory`; при переполнении вытесняются самые старые |
| `MCP_TOKEN_CACHE_SAFETY_MARGIN_SECONDS` | `30` | TTL = `expires_in` минус запас | Насколько раньше истечения токен считается устаревшим, чтобы не отдать почти истёкший |
| `MCP_TOKEN_CACHE_MAX_TTL_SECONDS` | `300` | Потолок TTL | Максимальное время жизни записи в кэше, независимо от срока токена |
| **Rate limit** | | | |
| `MCP_RATE_LIMIT_BACKEND` | `local` | `off`, `local` (на pod), `redis` (общий) | Где считается лимит вызовов: отключён, отдельно на каждом pod'е или общий на все реплики |
| `MCP_RATE_LIMIT_RPM` | `120` | Вызовов в окне на вызывающего | Сколько вызовов в окне разрешено одному вызывающему (по `client_id`, `sub` или IP) |
| `MCP_RATE_LIMIT_WINDOW` | `60` | Окно, целое число секунд не меньше 1 | Длина окна подсчёта для `MCP_RATE_LIMIT_RPM` |
| `MCP_RATE_LIMIT_ON_ERROR` | `fail_closed` | Сбой backend'а: `fail_closed` или `fail_open` | Что делать при недоступном Redis лимитера: отклонять вызовы или пропускать без лимита |
| **Устойчивость и Redis** | | | |
| `MCP_CIRCUIT_BREAKER_BACKEND` | `local` | Только `local` | Где хранится состояние circuit breaker'ов (на каждом pod'е отдельно) |
| `MCP_CB_COUNT_500` | `false` | Считать отказом также HTTP 500 (по умолчанию только 502, 503, 504) | Какие ответы сервиса приближают открытие breaker'а |
| `MCP_CB_WINDOW_SECONDS` | `60` | Скользящее окно circuit breaker'а: период оценки процента ошибок, с | Breaker открывается по доле отказов в окне, а не по ошибкам подряд: пачка глюков при живом сервисе не открывает его |
| `MCP_CB_FAILURE_RATE_THRESHOLD` | `0.5` | Доля отказов в окне для открытия breaker'а (0..1] | Минимальный объём вызовов в окне до оценки — `cb_failure_threshold` политики сервиса |
| `MCP_REDIS_URL` | — | Нужен только при `redis`-backend'ах; `rediss://` включает TLS | Адрес Redis для общего кэша токенов и общего лимита; в Redis лежат обменные токены, поэтому используйте `rediss://` и ACL |

## Импорт спецификации API

### Что должна содержать спека

- Формат: OpenAPI 3.x, YAML или JSON (расширение `.json` читается как JSON, остальное как YAML).
- Размер до 10 МБ, до 1 000 000 узлов после раскрытия YAML-алиасов, глубина до 64. Циклические алиасы отклоняются.
- У каждой операции должен быть уникальный `operationId`: по нему работают `describe_operation` и `invoke_operation`. Повторы пишутся в лог.
- Операции, которые нужно открыть агентам напрямую, помечаются тегом `agent`. Описание и `summary` пишите так, чтобы агент понял назначение операции.
- Расширения `x-*` из спеки удаляются, описания и перечисления сокращаются.
- Header-параметры с запрещёнными именами (`Authorization`, `X-Forwarded-*`, `X-User-*`, `X-Tenant-ID` и др.) удаляются из спеки сервиса; в meta-tools запрос с таким параметром отклоняется ошибкой `invalid_header_param`. Свои имена добавляются в `MCP_FORBIDDEN_HEADERS` (через запятую).
- Адрес вызова берётся из `base_url` политики. Для legacy-спеки адрес задаёт `MCP_LEGACY_BASE_URL`, иначе используется `servers[0]` спеки.

### Какие операции станут инструментами

Правила применяются сверху вниз, первое совпадение побеждает:

| № | Условие | Результат |
| --- | --- | --- |
| 1 | Путь содержит сегмент `internal`, `admin` или `health` на любой глубине (без учёта регистра) | Исключается, даже с тегом `agent` |
| 2 | Метод `TRACE` или `OPTIONS`; `DELETE` при `expose_destructive: false` | Исключается |
| 3 | Тег `agent` | Прямой MCP-инструмент |
| 4 | Всё остальное | Не инструмент; доступно через `invoke_operation` (только legacy-спека) |

Имена инструментов сервиса имеют вид `<имя сервиса>_<operationId>`.

### Добавить сервис

1. Подготовьте спеку и положите её в место из шага 3 деплоя либо опубликуйте по https.
2. Добавьте запись в `services.yaml`:

   ```yaml
   services:
     - name: crm                           # уникальное имя, становится префиксом инструментов
       base_url: https://crm.internal.example
       audience: api://crm                 # audience обменного токена
       spec_path: /etc/mcp-server/specs/crm.yaml   # или spec_url: https://…
       scopes_read: [crm.read]             # для GET/HEAD
       scopes_write: [crm.write]           # для остальных методов
       api_version: "2024-11-01"           # необязательно: заголовок X-API-Version
       timeout: 15.0                       # секунд
       max_retries: 2
       rate_limit_per_minute: 200          # необязательно: иначе MCP_RATE_LIMIT_RPM
       cb_failure_threshold: 5             # мин. объём вызовов в окне breaker'а до оценки % ошибок
       cb_recovery_seconds: 60.0
       expose_destructive: false           # true открывает DELETE с тегом agent
   ```

   Если заданы и `spec_path`, и `spec_url`, используется `spec_path`. Полный образец — [`services.example.yaml`](../services.example.yaml).
3. В IdP зарегистрируйте audience `api://crm`, разрешите клиенту шлюза обмен на неё и заведите scopes `crm.read` и `crm.write`.
4. Если `MCP_ALLOWED_HOSTS` не пуст, добавьте хосты `base_url` и `spec_url`.
5. Если в кластере больше одного сервиса, добавьте имя в `MCP_READY_REQUIRED_SERVICES`, когда его отказ должен выводить pod из балансировки.
6. Обновите ConfigMap и перезапустите шлюз:

   ```bash
   kubectl -n mcp-server apply -f deploy/k8s/02-services-configmap.yaml
   kubectl -n mcp-server rollout restart deployment/mcp-server
   ```

   Для Helm повторите `helm upgrade` с обновлённым `--set-file servicesConfig=services.yaml`.

### Обновить спеку

Спека читается при старте. После замены файла или появления новой версии по `spec_url` перезапустите шлюз (`rollout restart`). Если сервис не смонтировался (спека недоступна, битая или слишком большая), шлюз стартует без него, пишет предупреждение «Спека сервиса … не загружена» и повторяет попытку через 15 с, увеличивая паузу до 300 с. Когда не смонтирован ни один сервис и нет legacy-спеки, `/ready` отвечает 503.

### Legacy-спека (один сервис без `services.yaml`)

Задайте `MCP_OPENAPI_SPEC_PATH` или `MCP_OPENAPI_SPEC_URL`, а при включённом token exchange добавьте `MCP_LEGACY_AUDIENCE`, а при необходимости `MCP_LEGACY_SCOPES_READ` и `MCP_LEGACY_SCOPES_WRITE`. Без audience `invoke_operation` отвечает `legacy_audience_missing`, а запросов вниз без токена не будет. Legacy-спека нужна и для `search_operations`: индекс строится по ней.

### Проверить импорт

1. В логе при старте: «Спека сервиса … загружена из …» и отсутствие предупреждений о пропуске.
2. `tools/list` с токеном: присутствуют инструменты `<сервис>_…`.
3. `list_services` возвращает имя, audience и scopes сервиса.
4. Пробный вызов инструмента: в логе downstream-сервиса виден токен с нужной audience и scope.
5. `make check-auth` (локально) воспроизводит весь поток с мок-IdP и мок-сервисом.

### Типичные ошибки спеки

| Сообщение в логе | Причина и действие |
| --- | --- |
| `Спека … слишком большая` | Файл или ответ больше 10 МБ. Уменьшите спеку или отдайте только нужные операции |
| `глубина вложенности больше 64`, `развёрнутый размер больше 1000000 узлов`, `циклическая ссылка` | Раздутые или зацикленные YAML-алиасы. Раскройте алиасы или упростите спеку |
| `вложена слишком глубоко`, `разобрана не в mapping` | Документ не является OpenAPI-объектом. Проверьте формат |
| `спека недоступна`, `Спека сервиса … не загружена` | Путь, сеть, DNS или TLS. Проверьте `spec_path`, том ConfigMap, `spec_url` и NetworkPolicy |
| `требуется https://` | `spec_url` по http. Используйте https или `MCP_ALLOW_INSECURE_URLS=true` для dev |
| `не входит в MCP_ALLOWED_HOSTS` | Хост `spec_url`, `base_url`, IdP или JWKS не в списке разрешённых |
| Ни одного инструмента у сервиса | В спеке нет тега `agent`, либо пути попали под исключения (`internal`/`admin`/`health`, `DELETE`) |

## Настройка upload endpoint'а

`POST /upload` проксирует файлы в сервисы мимо MCP-протокола (multipart/form-data, поля `file`, `service`, `path`, опционально `method` — POST/PUT/PATCH). По умолчанию выключен. Защита та же, что на `/mcp`: Bearer JWT по JWKS, `MCP_REQUIRED_SCOPES`, token exchange с audience сервиса и `scopes_write`. Ответ пробрасывает статус и тело downstream.

### Включение

1. Задайте `MCP_UPLOAD_ENABLED=true` (ConfigMap или Helm values).
2. Убедитесь, что настроены auth (`MCP_OIDC_JWKS_URL`, `MCP_OIDC_ISSUER_URL`) и token exchange (все три `MCP_TOKEN_EXCHANGE_*`). При включённом auth без настроенного обмена загрузка отклоняется с 500.
3. При необходимости ограничьте список сервисов: `MCP_UPLOAD_ALLOWED_SERVICES=docs,crm` (пусто = все сервисы из `services.yaml`). Опечатка в имени логируется предупреждением на старте.
4. Подберите лимит размера файла: `MCP_UPLOAD_MAX_BYTES` (дефолт 10485760 = 10 МиБ). Лимит тела `/upload` в middleware = это значение + запас на multipart-обвязку; `MCP_MAX_REQUEST_BYTES` на `/upload` не действует. Chunked-тело спулится на диск, а не в память.
5. Перезапустите шлюз и проверьте загрузку:

   ```bash
   curl -X POST https://gateway.example/upload \
     -H "Authorization: Bearer $TOKEN" \
     -F "file=@report.pdf" \
     -F "service=docs" \
     -F "path=/api/documents/upload"
   ```

### Как добавить upload для нового сервиса

Отдельной настройки upload не требуется — используются те же политики, что для MCP-инструментов:

1. Добавьте сервис в `services.yaml` (см. «Добавить сервис»): обязательны `name`, `base_url`, `audience`; для upload важны `scopes_write` — обмен всегда идёт с write-scopes политики.
2. Зарегистрируйте audience и scopes в IdP, разрешите клиенту шлюза обмен.
3. Если `MCP_UPLOAD_ALLOWED_SERVICES` не пуст, добавьте туда имя сервиса.
4. Downstream должен принимать multipart/form-data с полем `file` по пути, который передаёт вызывающий. Шлюз пересобирает multipart (свой boundary, имя файла санитизируется) и добавляет заголовки: `Authorization` (обменный токен), `X-Request-ID`, `X-Tenant-ID` (из claim `tenant_id` токена), `X-API-Version` (из политики).
5. Обновите ConfigMap и перезапустите шлюз.

Лимиты и breaker настраиваются теми же полями политики (`rate_limit_per_minute`, `cb_failure_threshold`, `cb_recovery_seconds`, `timeout`), но применяются отдельно от MCP-вызовов: бакет `{service}:upload`, breaker `{service}:upload`. Retry — только PUT и только транспортные ошибки (POST/PATCH и ответы 5xx не повторяются: файл уже мог быть обработан).

### Мониторинг upload

Метрики (`GET /metrics`):

| Метрика | Смысл |
| --- | --- |
| `upload_requests_total{service,status}` | Загрузки по итоговому HTTP-статусу |
| `upload_errors_total{service,error_type}` | Ошибки по типу: `validation`, `unauthenticated`, `forbidden`, `too_large`, `rate_limited`, `exchange_not_configured`, `upstream_error`, `unavailable`, `timeout`, `downstream_4xx`, `downstream_5xx` |
| `upload_latency_seconds{service}` | Задержка загрузки: count/sum/max |
| `upload_bytes_total{service}` | Суммарный размер проксированных файлов |
| `upload_circuit_breaker` | Состояние upload-breaker'ов: `closed`, `half_open`, `open` |

Открытый breaker `{service}:upload` влияет на `/ready` так же, как MCP-breaker'ы (с учётом `MCP_READY_REQUIRED_SERVICES`).

Логи (logger `mcp_gateway.upload`, уровень INFO): одна строка на загрузку — `upload: service=… method=… path=… bytes=… caller=… ip=… downstream_status=… latency=…`. Сбои — WARNING: отказ обмена, недоступность IdP, таймаут/недоступность downstream. Содержимое файлов и токены не логируются.

Оповещения стоит настроить на всплеск `upload_errors_total`, открытые upload-breaker'ы и рост долей `rate_limited` и `too_large`.

## Мониторинг

| Эндпоинт | Назначение |
| --- | --- |
| `GET /health` | Liveness, всегда 200 при живом процессе |
| `GET /ready` | Readiness: 200 `ready` или 503 `not_ready` |
| `GET /metrics` | JSON-метрики; при заданном `MCP_METRICS_TOKEN` нужен `Authorization: Bearer <токен>` |

Метрики:

| Метрика | Смысл |
| --- | --- |
| `requests_total`, `errors_total`, `latency_seconds` | Вызовы вниз, ошибки и задержки по сервисам |
| `token_exchange_total`, `token_exchange_errors_total` | Число обменов и ошибок обмена; рост без кэша — признак нагрузки на IdP |
| `token_cache_errors_total` | Сбои кэша токенов (обмен продолжается напрямую) |
| `rate_limit_backend_errors_total` | Сбои backend'а лимитера |
| `circuit_breaker` | Состояние breaker'ов: `closed`, `half_open`, `open` |
| `mcp_circuit_breaker_state` | Числовой gauge состояний: 0=closed, 1=half_open, 2=open |
| `mcp_circuit_breaker_calls_total{service,result}` | Вызовы под breaker'ом: `success`, `failure`, `rejected` |
| `mcp_circuit_breaker_state_changes_total{service,target_state}` | Переходы состояний breaker'ов |
| `upload_*`, `upload_circuit_breaker` | Проксирование файлов через `/upload` — см. «Настройка upload endpoint'а» |

На что настроить оповещения: не готовые реплики (`/ready` 503), открытые breaker'ы (`mcp_circuit_breaker_state` = 2), частые переходы в `open` (`mcp_circuit_breaker_state_changes_total`) и рост `rejected` (`mcp_circuit_breaker_calls_total`), всплеск `errors_total`, ненулевые `token_cache_errors_total` и `rate_limit_backend_errors_total`, рост 401 и 429 на `/mcp`.

### Логи

Каждая запись несёт сквозной `request_id`: middleware берёт валидный входящий `X-Request-ID` (символы `[A-Za-z0-9._-]`, до 64; иначе генерируется uuid4 — защита от log injection) и эхом возвращает его в ответе. В `MCP_LOG_FORMAT=json` каждое сообщение — одна JSON-строка (`timestamp`, `level`, `message`, `request_id`, `service=mcp-gateway`), удобно для Loki/ELK. Секреты маскируются фильтром ДО форматирования: `Bearer <JWT>` → `Bearer ***`, отдельные JWT и присваивания `password/secret/client_secret/api_key` → `***`, включая traceback исключений. Сбой маскирования не роняет вывод логов (fallback на исходную строку + однократный warning).

## Расшифровка кодов ошибок

Ошибки приходят на четырёх уровнях: HTTP-ответ на `/mcp`, ответ `/ready`, код в результате инструмента, ошибка IdP внутри `token_exchange_failed`.

### HTTP-ответы на `/mcp`

| Код | Поле `error` | Причина | Что делать |
| --- | --- | --- | --- |
| 401 | `invalid_token` | Нет токена, токен просрочен, неверная подпись, `iss`, `aud` или алгоритм | Проверьте `aud` и `iss` токена, срок жизни, синхронизацию часов, `MCP_OIDC_ISSUER_URL`. В логе: «JWT не подтверждён ни одним ключом» |
| 403 | `invalid_token` (в описании есть `scope`) | Недостаточно scopes | Выдайте токену scope из `MCP_REQUIRED_SCOPES` |
| 413 | `request_too_large` | Тело запроса больше `MCP_MAX_REQUEST_BYTES` | Уменьшите запрос или увеличьте лимит |
| 429 | `too_many_requests` | Слишком много неудачных проверок токена с одного IP; `Retry-After` в секундах | Исправьте токен клиента; подождите. Проверьте `MCP_TRUSTED_PROXIES`, иначе IP общий для всех |
| 503 | `temporarily_unavailable` | IdP или JWKS недоступны, годных ключей нет; `Retry-After: 10` | Токен менять не нужно; проверьте IdP и сеть до JWKS |

Для `/metrics`: 401 `unauthorized` при неверном `MCP_METRICS_TOKEN`.

### Ответы `/ready`

| Код | Тело | Причина |
| --- | --- | --- |
| 200 | `{"status":"ready"}` | Всё в порядке |
| 200 | `{"status":"ready","degraded":[…]}` или `"degraded": <число>` | Открыт breaker некритичного сервиса (при `MCP_READY_REQUIRED_SERVICES`). Имена показываются при `MCP_READY_VERBOSE_ERRORS=true`, иначе число |
| 503 | `"error":"OpenAPI-спека не загружена"` | Нет ни legacy-спеки, ни смонтированных сервисов |
| 503 | `"error":"circuit_breaker_open"` | Открыт breaker критичного сервиса (подробный текст с именами — при verbose). Состояние в `/metrics`, `circuit_breaker` |
| 503 | `"error":"redis_unavailable"` | Redis не отвечает при `backend=redis` |
| 503 | `"error":"jwks_unavailable"` | Кэш JWKS пуст: IdP недоступен при холодном старте |

### Коды ошибок инструментов

Meta-tools и billing-tools возвращают словарь `{"error": "<код>", "message": "…", "hint": "…"}`. Инструменты, сгенерированные из спеки, возвращают ошибку MCP с текстом из той же таблицы.

#### Доступ и лимиты

| Код | Причина | Что делать |
| --- | --- | --- |
| `unauthenticated` | Auth включён, а токена вызывающего нет | Передайте Bearer-токен |
| `unidentified_caller` | Нет `client_id`, `sub` и IP: нечем идентифицировать вызывающего | Проверьте claims токена и `MCP_TRUSTED_PROXIES` |
| `invalid_tenant` | Claim `tenant_id` — не строка и не целое число (список, объект, bool), содержит управляющие символы или длиннее 128 символов | Исправьте claim на стороне IdP; вызов без tenant не выполняется, чтобы токены разных tenant не делили кэш |
| `insufficient_scopes` | У вызывающего нет ни одного scope из `MCP_REQUIRED_SCOPES` | Выдайте нужный scope в IdP |
| `rate_limited` | Превышен лимит запросов; поле `retry_after_seconds` | Повторите после паузы или увеличьте `MCP_RATE_LIMIT_RPM` / `rate_limit_per_minute` |
| `rate_limit_backend_unavailable` | Redis лимитера недоступен при `fail_closed` | Восстановите Redis; `fail_open` — осознанное послабление |
| `circuit_open` | Breaker сервиса открыт; поле `retry_after_seconds` | Подождите; проверьте сервис или IdP |
| `no_auth_context` | `whoami` вызван без auth-контекста (dev-режим) | Включите auth или проверяйте с токеном |

#### Token exchange

| Код | Причина | Что делать |
| --- | --- | --- |
| `token_exchange_not_configured` | Не заданы `MCP_TOKEN_EXCHANGE_URL`, `_CLIENT_ID`, `_CLIENT_SECRET` | Задайте все три значения |
| `token_exchange_failed` | IdP отклонил обмен; в `message` код IdP | См. ниже |
| `legacy_audience_missing` | Обмен настроен, а для legacy-сервиса нет `MCP_LEGACY_AUDIENCE` | Задайте audience |

Коды IdP внутри `token_exchange_failed`:

| Код IdP | Значение | Что делать |
| --- | --- | --- |
| `invalid_grant` | Входящий токен истёк или не подходит для обмена | Обновить токен пользователя |
| `invalid_scope` | Запрошены scopes, не разрешённые клиенту или сервису | Сверьте `scopes_read`/`scopes_write` и права клиента шлюза в IdP |
| `unauthorized_client` | Клиент шлюза не вправе делать token exchange | Проверьте `MCP_TOKEN_EXCHANGE_CLIENT_ID` и секрет, включите grant на IdP |
| `invalid_target` | IdP не знает audience | Сверьте `audience` политики с ресурсом в IdP |
| `unsupported_grant_type` | Grant `token-exchange` выключен | Включите для клиента шлюза |

Ответы IdP 5xx и 429 повторяются автоматически; прикладные 4xx не повторяются и breaker не открывают.

#### Вызов через `invoke_operation`

| Код | Причина |
| --- | --- |
| `invalid_argument` | Некорректный аргумент инструмента (например, слишком длинный `query` или неверное значение у billing-tool) |
| `not_found` | Неизвестный `operation_id`; найдите его через `search_operations` |
| `ambiguous_parameter` | Имя параметра встречается в нескольких местах (path/query/header); используйте полное имя `in.name` |
| `missing_path_params` | Не переданы обязательные path-параметры |
| `invalid_path_param` | Значение path-параметра пустое, `.`, `..` или содержит управляющие символы |
| `unresolved_path_params` | В пути остались незаменённые `{…}` |
| `missing_required_params` | Не переданы обязательные query- или header-параметры, либо тело |
| `unknown_arguments` | Переданы аргументы, которых нет в спеке |
| `invalid_header_param` | Недопустимое имя или значение header-параметра, либо запрещённый заголовок |
| `unsupported_parameter_location` | Расположение параметра (например, cookie) не поддерживается |
| `request_failed` | Сетевой сбой при вызове сервиса |

#### Ответ сервиса

Ошибки HTTP сервиса приводятся к единому виду с полями `status_code`, `message`, `server_detail` (обрезан).

| Код | HTTP | Значение |
| --- | --- | --- |
| `validation_failed` | 422 | Сервис отклонил параметры; в `server_detail` описание полей |
| `unauthorized` | 401 | Сервис не принял токен: проверьте audience и `scopes` политики |
| `forbidden` | 403 | У токена нет прав на операцию в сервисе |
| `not_found` | 404 | Ресурс не найден |
| `upstream_error` | 5xx | Ошибка сервиса; поле `retry_after_seconds` из `Retry-After` |
| `http_error` | прочие 4xx | Прочая ошибка HTTP; для 429 есть `retry_after_seconds` |
| `response_too_large` | 413 | Ответ сервиса больше 1 МБ; уточните запрос |

### Ошибки старта

Сообщение в логе и причина остановки:

| Сообщение | Что сделать |
| --- | --- |
| `MCP_AUTH_ENABLED=true, но MCP_OIDC_JWKS_URL не задан` | Задайте JWKS или подтвердите dev-режим `MCP_DEV_MODE=true` (не для production) |
| `MCP_OIDC_JWKS_URL задан, но MCP_OIDC_ISSUER_URL пуст` | Задайте issuer |
| `MCP_JWT_ALGORITHM … недопустим` | Используйте RS256/RS384/RS512 или ES-алгоритм |
| `…=redis требует REDIS_URL` | Задайте `MCP_REDIS_URL` или переключите backend на `memory`/`local` |
| `MCP_RATE_LIMIT_WINDOW … слишком мало` | Окно не меньше 1 секунды |
| `Политика сервиса …` | Исправьте поле в `services.yaml` (тип, диапазон, дубликат имени) |
| `требуется https://` | Используйте https или `MCP_ALLOW_INSECURE_URLS=true` для dev |
| `не входит в MCP_ALLOWED_HOSTS` | Добавьте хост или исправьте URL |
| `MCP_TRUST_PROXY_HEADERS=true требует непустой MCP_TRUSTED_PROXIES` | Задайте IP/CIDR доверенных прокси или выключите чтение заголовков |

Предупреждения при старте, на которые стоит реагировать: `/metrics` без токена, Redis без TLS, `base_url` по http, неизвестное имя в `MCP_READY_REQUIRED_SERVICES`, `MCP_READY_REQUIRED_SERVICES` не задан при нескольких сервисах.

## Обновление и откат

```bash
# обновление образа
kubectl -n mcp-server set image deployment/mcp-server mcp-server=ghcr.io/mvtataurov-tech/mcp-server:<новый тег>
kubectl -n mcp-server rollout status deployment/mcp-server --timeout=180s

# откат
kubectl -n mcp-server rollout undo deployment/mcp-server
```

Для Helm: `helm upgrade` с новым `image.tag` и `helm rollback mcp-server`. Rolling update идёт с `maxUnavailable: 0`: новые pod'ы принимают трафик после успешного `/ready`. Релизный процесс: тег `v*` запускает workflow `release.yml` (тесты, публикация образа в ghcr, деплой при `K8S_DEPLOY_ENABLED=true` и наличии secrets `KUBE_CONFIG` и `MCP_TOKEN_EXCHANGE_CLIENT_SECRET`).
