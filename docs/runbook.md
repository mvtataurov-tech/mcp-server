# Runbook: как запустить и проверить mcp-gateway

Четыре уровня проверки — от «поднялось» до полного E2E с авторизацией. Установка и настройка — в [`admin-guide.md`](admin-guide.md), коды ошибок — в [разделе расшифровки](admin-guide.md#расшифровка-кодов-ошибок).
Везде вызовы скриптов через `bash` (файлы без exec-бита).

---

## Уровень 0. Зависимости и тесты (30 секунд)

```bash
make install          # uv sync: проект + dev-группа
make check            # ruff check + format --check + mypy strict + pytest
# или точечно:
make test             # только pytest (junit → reports/junit.xml)
bash scripts/test.sh -k auth        # один модуль/кейс
```

Ожидаемо: все тесты зелёные, `reports/junit.xml` создан.

---

## Уровень 1. Локальный запуск (dev-mode без auth)

```bash
make dev              # uvicorn на :8080; legacy-спеки нет → meta-tools + curated
```

В другом терминале:

```bash
curl -s localhost:8080/health   # {"status":"ok"}
curl -s localhost:8080/ready    # {"status":"not_ready", ...} — ок без спеки/сервисов

# MCP initialize вручную (streamable http, stateless):
curl -si localhost:8080/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize",
       "params":{"protocolVersion":"2025-03-26","capabilities":{},
                 "clientInfo":{"name":"curl","version":"0"}}}'
```

Ожидаемо: `initialize` → 200 с JSON-RPC ответом (plain json или SSE `data:`).
В логах gateway — предупреждения dev-mode:
«JWKS не задан — стартует без Bearer-защиты», «Token exchange не настроен».

---

## Уровень 2. Полный E2E локально (auth + token exchange + сервисы)

Одной командой поднимается весь стек: **dev IdP** (JWKS + stub RFC 8693),
**два мок-сервиса** (orders :8081, customers :8082) и **gateway** с auth:

```bash
make smoke            # = bash scripts/smoke.sh
```

Что проверяет `scripts/smoke.py` :

| # | Проверка | Что подтверждает |
| --- | --- | --- |
| 1 | `/health`, `/ready → ready` | readiness учитывает смонтированные сервисы |
| 2 | `POST /mcp` **без** токена → **401** | OAuth 2.1 resource server |
| 3 | `tools/list` с Bearer: видны `whoami`, `list_services`, orders-инструмент | композиция mount |
| 4 | `whoami` → `client_id=agent-x` из входящего токена | on-behalf-of контекст |
| 5 | вызов orders-инструмента → мок получил Bearer с `aud=orders-api`, `scope=orders.read` | правильная audience/scopes обмена |

Ожидаемо в конце: `ИТОГ: все N проверок пройдены`, exit code 0.
Логи каждого процесса — `reports/smoke-{idp,orders,customers,gateway}.log`;
в логе gateway видны строки `token exchange ok: audience=orders-api …`.

### Ручной вариант уровня 2 (4 терминала)

```bash
# Терминал 1 — IdP:
make dev-idp                                   # :8090, JWKS + /token + /dev/token

# Терминал 2-3 — моки:
make dev-service NAME=orders    PORT=8081
make dev-service NAME=customers PORT=8082

# Терминал 4 — gateway с auth на dev IdP:
MCP_AUTH_ENABLED=true \
MCP_OIDC_ISSUER_URL=http://localhost:8090 \
MCP_OIDC_JWKS_URL=http://localhost:8090/jwks.json \
MCP_RESOURCE_AUDIENCE=mcp-gateway \
MCP_TOKEN_EXCHANGE_URL=http://localhost:8090/token \
MCP_TOKEN_EXCHANGE_CLIENT_ID=dev-gateway \
MCP_TOKEN_EXCHANGE_CLIENT_SECRET=dev-only-secret \
MCP_SERVICES_CONFIG_PATH=examples/services.local.yaml \
uv run python -m mcp_gateway.server
```

Ручная проверка через curl:

```bash
# 1. Минт входящего токена пользователя:
TOKEN=$(curl -s 'localhost:8090/dev/token?sub=user-42&client_id=agent-x&scopes=mcp.invoke' \
        | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')

# 2. Без токена — ждём 401:
curl -s -o /dev/null -w '%{http_code}\n' localhost:8080/mcp \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# 3. С токеном — tools/list и вызов:
curl -s localhost:8080/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call",
       "params":{"name":"whoami","arguments":{}}}'
# → client_id=agent-x, scopes=[mcp.invoke]

# 4. Вызов сервисного инструмента (имя — из tools/list, префиксует fastmcp):
#    в ответе downstream_auth: {"aud": "orders-api", "scope": "orders.read", ...}
```

---

## Уровень 3. Docker-образ

```bash
make docker-build                       # тег = version+git sha (0.3.0-<sha>)
docker images | grep mcp-gateway

# Быстрая проверка образа без auth:
docker run --rm -p 8080:8080 mcp-gateway:<tag> &
curl -s localhost:8080/health           # {"status":"ok"}
```

Полный E2E на образе: моки и IdP остаются локальными, gateway — в контейнере
с `--add-host=host.docker.internal:host-gateway` (Linux: `--network host`),
URL'ы в env — через `host.docker.internal`.

---

## Уровень 4. Kubernetes

```bash
# Предусловия: kubectl + контекст; опционально repo/CI secrets.

# Сборка и push (локально нужен docker login в реестр):
bash scripts/build.sh --push --latest

# Деплой (secret из env — в git не попадает):
MCP_TOKEN_EXCHANGE_CLIENT_SECRET='<из Vault/K8s>' \
  bash scripts/deploy.sh
```

Что делает deploy.sh: namespace → apply `deploy/k8s/0*.yaml` → Secret из env
→ `set image` → `rollout status --timeout=180s` → smoke `/health` + `/ready`
внутри пода.

Ручная проверка после деплоя:

```bash
kubectl -n mcp-gateway get pods,deploy,svc
curl -s https://<ingress>/health                      # или port-forward:
kubectl -n mcp-gateway port-forward svc/mcp-gateway 8080:80 &
curl -s localhost:8080/ready                          # {"status":"ready"}

# 401 без токена (auth включён в ConfigMap):
curl -s -o /dev/null -w '%{http_code}\n' localhost:8080/mcp \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# С реальным токеном IdP (aud=mcp-gateway) — tools/call whoami.
```

Перед деплоем подкрутить `deploy/k8s/01-configmap.yaml` (issuer/JWKS/Redis)
и `02-services-configmap.yaml` (реальные base_url/scopes сервисов).

---

## CI-проверка

- **PR/push в main** → `ci.yml`: lint, тесты (junit-артефакт), docker build.
- **Тег `v*`** → `release.yml`: тесты → push в ghcr (`TAG=${GITHUB_REF_NAME#v}`)
  → деплой при repo variable `K8S_DEPLOY_ENABLED=true`
  (secrets: `KUBE_CONFIG`, `MCP_TOKEN_EXCHANGE_CLIENT_SECRET`).

---

## Эксплуатационные заметки

- Остановка пода: preStop 3 с и `MCP_SHUTDOWN_TIMEOUT` (20 с) укладываются в `terminationGracePeriodSeconds: 40`; при увеличении таймаута поднимайте оба значения.
- `/metrics`: задайте `MCP_METRICS_TOKEN` или закройте порт NetworkPolicy (`deploy/k8s/05-networkpolicy.yaml`; поправьте namespace'ы и egress, при нестандартных портах правьте разрешения).
- За балансировщиком задайте `MCP_TRUSTED_PROXIES` (IP/CIDR). При `MCP_TRUST_PROXY_HEADERS=true` без списка шлюз не стартует (валидатор Settings): иначе ключ rate limit подделывался бы заголовком от любого peer.
- В production `MCP_READY_VERBOSE_ERRORS=false` (в манифестах так): `/ready` не раскрывает имена сервисов.
- `MCP_ALLOWED_HOSTS` проверяет также `MCP_TOKEN_EXCHANGE_URL` и `MCP_OIDC_JWKS_URL`.
- Пароль и пользователь в `MCP_REDIS_URL` задаются в процентной записи (`p%40ss` для `p@ss`).
- Проверки перед релизом: `ruff check`, `black --check`, `mypy --strict`, `pytest`; в CI дополнительно pip-audit и gitleaks.

## /ready: degraded и breaker'ы

- `/ready` отдаёт 503 при пустом кэше JWKS и при открытом breaker сервиса из `MCP_READY_REQUIRED_SERVICES`. Для прочих сервисов ответ 200 с `"degraded": [...]`. Если список пуст, любой открытый breaker даёт 503: при нескольких сервисах задайте список, иначе один сервис выводит из балансировки все поды.
- На сервис два breaker'а: `<service>` (обмен токена) и `<service>:http` (HTTP-вызов); при включённом upload добавляется `<service>:upload`. В `MCP_READY_REQUIRED_SERVICES` указывается имя сервиса.
- HTTP 500 breaker не открывает (только 502/503/504); `MCP_CB_COUNT_500=true` включает счёт 500, `MCP_CB_COUNT_429=true` — счёт 429. Прочие 4xx не открывают breaker никогда.
- Breaker открывается по доле отказов в скользящем окне: `MCP_CB_WINDOW_SECONDS` (60 с) и `MCP_CB_FAILURE_RATE_THRESHOLD` (0.5); минимальный объём вызовов в окне до оценки — `cb_failure_threshold` политики. Пачка сетевых глюков при живом сервисе breaker не открывает; чередующиеся ошибки — открывают, если доля отказов достигла порога.
- Телеметрия breaker'ов в `/metrics`: `mcp_circuit_breaker_state` (0=closed, 1=half_open, 2=open), `mcp_circuit_breaker_calls_total{service,result=success|failure|rejected}`, `mcp_circuit_breaker_state_changes_total{service,target_state}`. Рост `rejected` — сервис под breaker'ом; частые переходы в `open` — нестабильный downstream.
- Сервисы с недоступной спекой перемонтируются в фоне (повтор через 15 с, интервал удваивается до 300 с); смотрите логи `retry_mount`.
- 503 с `Retry-After` на `/mcp` означает недоступный JWKS; 429 — сработал лимит неудачных попыток auth.

## Диагностика проблем с upload

Быстрые проверки: `MCP_UPLOAD_ENABLED=true` в окружении pod'а; сервис есть в `services.yaml` и входит в `MCP_UPLOAD_ALLOWED_SERVICES` (если список не пуст); настроены все три `MCP_TOKEN_EXCHANGE_*`. Метрики и логи — в руководстве администратора, раздел «Настройка upload endpoint'а»: `upload_errors_total{error_type}` показывает класс сбоя, строка `upload: …` в логе — размер, IP, статус downstream и задержку.

| Симптом | Причина / что смотреть |
| --- | --- |
| `/upload` → 404/405/406 | Эндпоинт выключен (`MCP_UPLOAD_ENABLED=false`, дефолт): запрос уходит в MCP-приложение. Включите флаг и перезапустите шлюз |
| 401 с валидным токеном | Те же причины, что на `/mcp`: `aud`/`iss`, рассинхрон часов, ротация ключей (см. Troubleshooting ниже) |
| 403 | У токена нет ни одного из `MCP_REQUIRED_SCOPES` |
| 400 «Неизвестный сервис» | Опечатка в `service`, сервиса нет в `services.yaml` или он не входит в `MCP_UPLOAD_ALLOWED_SERVICES`; ответ перечисляет доступные сервисы |
| 400 на `path` | Путь не начинается с `/`, содержит `..`, `//`, схему URL, `\` или управляющие символы |
| 413 до вызова сервиса | Файл больше `MCP_UPLOAD_MAX_BYTES` либо тело больше лимита + запаса на multipart-обвязку и поля формы. Проверьте размер файла и лимит |
| 429 с `Retry-After` | Исчерпан бакет `{service}:upload` (лимит политики или `MCP_RATE_LIMIT_RPM`) либо лимит неудачных проверок токена по IP |
| 500 «token exchange не настроен» | Auth включён, но заданы не все `MCP_TOKEN_EXCHANGE_URL/CLIENT_ID/CLIENT_SECRET` |
| 502 после обмена | IdP отклонил обмен (`invalid_grant` — истёк subject-токен, `invalid_target` — audience не зарегистрирована) либо downstream недоступен (DNS, NetworkPolicy, TLS) |
| 503 с `Retry-After` | Открыт breaker `{service}:upload` (downstream не восстанавливается), недоступен JWKS или backend лимитера при `fail_closed` |
| 504 | Downstream не ответил за `timeout` политики; для больших файлов увеличьте таймаут политики |
| `/ready` → 503 с именем `{service}:upload` | Открыт upload-breaker: проверьте доступность downstream; восстановление — half_open probe через `cb_recovery_seconds` |
| Файл дошёл пустым или повреждённым | Downstream должен принимать multipart с полем `file`; шлюз пересобирает multipart (свой boundary), имя файла санитизируется. Проверьте контракт приёма на стороне сервиса |

## Troubleshooting

| Симптом | Причина / что смотреть |
| --- | --- |
| `/mcp` → 401 с валидным токеном | Не совпал `aud` (`MCP_RESOURCE_AUDIENCE`) или `iss` (`MCP_OIDC_ISSUER_URL`, без завершающего слэша); в логе «JWT не подтверждён ни одним ключом» |
| `/mcp` → 401 при свежем токене | Рассинхрон часов (больше `MCP_JWT_LEEWAY`) или IdP отдаёт новый `kid`; кэш ключей обновляется по `MCP_JWKS_CACHE_TTL` или при неизвестном `kid` |
| Сервисный вызов без `Authorization` | «Token exchange не настроен»: заданы не все три `MCP_TOKEN_EXCHANGE_*`, либо dev-режим |
| `/ready` → 503 `not_ready` | Нет ни спеки, ни смонтированных сервисов (все спеки битые); JWKS или Redis недоступны |
| Предупреждение «Redis … без TLS» | `backend=redis` и URL не `rediss://`: токены в Redis хранятся без шифрования; включите TLS, ACL и сетевую изоляцию ([state-backends](state-backends.md)) |
| `legacy_audience_missing` | Token exchange настроен, но `MCP_LEGACY_AUDIENCE` не задан: вызов отклоняется. Задайте audience legacy-сервиса |
| `rate_limit_backend_unavailable` | Redis лимитера недоступен при `MCP_RATE_LIMIT_ON_ERROR=fail_closed`. Проверьте Redis; `fail_open` — осознанное послабление |
| `invalid_header_param` | Спека объявляет запрещённый header-параметр (`X-Forwarded-For`, `X-User-Id` и т. п.); список — `MCP_FORBIDDEN_HEADERS` |
| 413 на `/mcp` | Тело больше `MCP_MAX_REQUEST_BYTES` (1 МиБ); chunked-тело буферизуется до лимита. Увеличьте значение или задайте 0 и ограничьте размер на ingress |
| Сервис пропущен при старте | «Сервис … пропущен: спека недоступна»: проверьте `spec_path`/`spec_url`. Спека с YAML-бомбой (больше 1 000 000 узлов, цикл, глубина больше 64) отклоняется |
| `spec_url` не загружается | Только https (кроме `MCP_ALLOW_INSECURE_URLS=true`), хост должен входить в `MCP_ALLOWED_HOSTS` |
| Smoke падает на проверке 5 | Мок получил не тот `aud` или scope: политики в `examples/services.local.yaml`, поле `downstream_auth` в ответе и лог dev-idp |
| Порт занят | `GATEWAY_PORT`, `ORDERS_PORT`, `CUSTOMERS_PORT`, `IDP_PORT` для `smoke.sh` |
