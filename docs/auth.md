# Авторизация и token exchange

Документ описывает входящую защиту (OAuth 2.1 resource server), обмен токенов для вызовов вниз (RFC 8693) и требования к IdP. Общая схема — в [`architecture.md`](architecture.md), список требований — в [`requirements.md`](requirements.md), настройка — в [`admin-guide.md`](admin-guide.md).

## 1. Схема

```text
Агент / LLM-клиент
   │  Bearer: aud=mcp-server, scopes=[mcp.invoke, …]
   ▼
POST /mcp (Streamable HTTP, stateless)
   │
   ▼
┌─ Auth-провайдер (GatewayAuthProvider) ───────────────────────────┐
│   • ключи JWKS из TTL-кэша, выбор по kid                         │
│   • алгоритм закреплён (RS256 по умолчанию)                      │
│   • iss / aud / exp / nbf, допуск MCP_JWT_LEEWAY                 │
│   • scopes из claims (список `scopes` или строка `scope`)        │
│   • ошибка → 401, 403, 429 или 503 без деталей токена            │
│   • успех → claims в contextvar на время запроса                 │
└──────────────────────────────────────────────────────────────────┘
   │ вызов инструмента
   ▼
Исходящий клиент (на каждый запрос, не глобально):
   1. MCP_REQUIRED_SCOPES: хотя бы один scope у вызывающего
   2. Rate limit по ключу вызывающего и сервису
   3. scopes = scopes_read (GET/HEAD) или scopes_write (остальные методы)
   4. Token exchange:
        subject_token = входящий Bearer
        audience      = audience из политики сервиса
        scope         = scopes из политики
      ├─ кэш: ключ = identity | azp | scope исходного токена | audience | scopes | tenant
      └─ circuit breaker + retry (транспортные ошибки, 5xx и 429 IdP)
   5. Authorization: Bearer <токен сервиса>
   ▼
Downstream-сервис проверяет токен своей audience
```

## 2. Токены

| Токен | Выдаёт | `aud` | Кто проверяет | Хранение |
| --- | --- | --- | --- | --- |
| Входящий Bearer | IdP | `MCP_RESOURCE_AUDIENCE` (`mcp-server`) | Шлюз: подпись по JWKS, `iss`, `aud`, `exp`, `nbf` | Не кэшируется; живёт в contextvar на время вызова |
| Токен сервиса | Token endpoint IdP, grant `token-exchange` | `audience` политики (`api://billing`) | Downstream-сервис | Кэш `memory` или `redis`, TTL не больше остатка жизни входящего токена |
| Учётные данные клиента шлюза | IdP | — | IdP на token endpoint | Только окружение или Kubernetes Secret |

Свойства токена сервиса:

- `sub` или `client_id` пользователя сохраняются: сервис видит, чей это вызов;
- scopes только те, что политика разрешает для метода, а не весь набор пользователя;
- ключ кэша включает идентичность, `azp`, scope исходного токена, audience, scopes и tenant; токены разных пользователей или клиентов не смешиваются;
- `tenant_id` берётся из claims только как строка (после обрезки пробелов, до 128 символов, без управляющих символов) или целое число. Список, объект и bool отклоняются ошибкой `invalid_tenant`: молчаливое приведение через `str()` дало бы ключ вроде `"['admin']"`, а отказ от tenant смешал бы кэши разных tenant;
- если политика не задаёт scopes для метода, параметр `scope` в запрос обмена не добавляется (строгие IdP отвечают `invalid_scope` на пустую строку).

## 3. Почему нет token passthrough

Входящий токен выпущен для `aud=mcp-server`. Если передать его сервису как есть:

1. Сервис, проверяющий audience (RFC 8707), отклонит его.
2. Scopes не сужаются: сервис получит всё, что есть у пользователя, а не нужное для операции.
3. Статический токен на общем HTTP-клиенте становится общим секретом всех вызовов. Поэтому `Authorization` ставится на каждый запрос, а не в заголовки клиента по умолчанию.

Единственное исключение — явный dev-режим без `MCP_TOKEN_EXCHANGE_*`: вызовы идут без Bearer, чужой токен не передаётся. При включённом auth отсутствие токена вызывающего — ошибка `unauthenticated`.

## 4. Проверка входящего JWT

| Элемент | Поведение |
| --- | --- |
| JWKS | `MCP_OIDC_JWKS_URL`, кэш `MCP_JWKS_CACHE_TTL` (300 с). Обновление одним запросом; при сбое IdP прежние ключи используются до `MCP_JWKS_MAX_STALE` (3600 с), затем 503 |
| Выбор ключа | По `kid`. Неизвестный `kid` вызывает одно принудительное обновление (не чаще раза в 2 с, условный запрос с ETag) и затем отказ. Без `kid` пробуется не более 5 ключей |
| Алгоритм | Разрешены RS*/ES*; `none` и HS* запрещены настройкой. Из JWKS берутся только RSA-ключи без приватных компонентов; алгоритм закреплён при декодировании |
| Claims | `iss` = `MCP_OIDC_ISSUER_URL`, `aud` = `MCP_RESOURCE_AUDIENCE`, `exp` обязателен, `nbf` в будущем сверх допуска — отказ. Допуск `MCP_JWT_LEEWAY` (10 с) |
| Дополнительно | `MCP_JWT_REQUIRED_TYP` (например, `at+jwt`), `MCP_JWT_REQUIRE_SUB` |
| Пустой JWKS | Ответ IdP без ключей не заменяет непустой кэш |
| Ошибки | 401 неверный токен, 403 нехватка scope, 429 слишком много неудачных попыток с IP, 503 IdP или JWKS недоступны |

Лимит неудачных попыток (`MCP_AUTH_FAIL_LIMIT` за `MCP_AUTH_FAIL_WINDOW`) не блокирует валидные токены. Без известного IP лимит не применяется: за ingress без `MCP_TRUSTED_PROXIES` адрес общий для всех клиентов.

## 5. Требования к IdP

1. Публикует JWKS (`MCP_OIDC_JWKS_URL`) и использует стабильный `iss`.
2. Token endpoint принимает grant `urn:ietf:params:oauth:grant-type:token-exchange` с `subject_token`, `audience`, `scope` и возвращает токен с запрошенной audience, сохраняя `sub`.
3. Клиент шлюза: confidential, token exchange включён, аутентификация `client_secret_basic` (по умолчанию) или `client_secret_post` (`MCP_TOKEN_EXCHANGE_CLIENT_AUTH`).
4. Для каждого сервиса зарегистрирована audience, клиенту шлюза разрешён обмен на неё.
5. Токен агента содержит хотя бы один scope из `MCP_REQUIRED_SCOPES`; scopes сервисов выдаются при обмене по политике.
6. Все URL — https (исключение: localhost или `MCP_ALLOW_INSECURE_URLS=true` для dev).

Проверка без реального IdP: `make check-auth` запускает мок-IdP, мок-сервис billing и шлюз в одном процессе.

## 6. Кэш обменных токенов

- Ключ строится из хэша и не содержит сам токен; в логах виден только префикс ключа.
- TTL = `min(expires_in − MCP_TOKEN_CACHE_SAFETY_MARGIN_SECONDS, MCP_TOKEN_CACHE_MAX_TTL_SECONDS, остаток жизни входящего токена)`; при чтении запись должна жить ещё не менее 2 секунд.
- Параллельные обмены одной пары subject/audience/scopes выполняются одним запросом; отмена одного ожидающего остальных не прерывает.
- Протухшая запись удаляется до обращения к IdP.
- Токен без `sub` и `client_id` не кэшируется (каждый вызов — обмен).
- Сбой кэша не прерывает вызов: пишется предупреждение и счётчик `token_cache_errors_total`.
- В Redis запись хранится как `{"k": <ключ>, "v": <значение>}`; запись с чужим ключом считается промахом.

## 7. Секреты и логи

- `MCP_TOKEN_EXCHANGE_CLIENT_SECRET` и пароль Redis — только окружение или Kubernetes Secret.
- В логи не попадают `Authorization`, access и refresh токены, секрет клиента, значения кэша.
- Допустимо логировать: `sub`, `client_id`, scopes, audience, имя сервиса, `operation_id`, префикс ключа кэша.
- Ошибки IdP превращаются в короткий текст по коду (`invalid_grant`, `invalid_scope`, `unauthorized_client`, `invalid_target`, `unsupported_grant_type`); из тела ответа берутся только `error` и усечённый `error_description`. Расшифровка — в [`admin-guide.md`](admin-guide.md#расшифровка-кодов-ошибок).

## 8. Ограничения

1. Circuit breaker локальный на pod и открывается по доле отказов в скользящем окне (`MCP_CB_WINDOW_SECONDS` / `MCP_CB_FAILURE_RATE_THRESHOLD`); downstream может получить до `минимальный объём окна × число реплик` ошибок до открытия всех breaker'ов.
2. Fixed-window лимит в Redis допускает всплеск до 2× лимита на границе окон.
3. `private_key_jwt` и mTLS для аутентификации клиента шлюза не реализованы.
4. `MCP_REQUIRED_SCOPES` проверяется на вызовах сервисов и в курированных tools; `search_operations` и `describe_operation` его не проверяют, они только читают метаданные.
5. Токены сервисов в Redis хранятся без шифрования. Нужны TLS, ACL и сетевая изоляция.
6. Курированные tools реализованы только для billing; остальные сервисы работают через инструменты из спеки и meta-tools.

## 9. Работа за mcp-gateway

- **Audience.** `MCP_RESOURCE_AUDIENCE` (по умолчанию `mcp-server`) должен совпадать с `audience` этого сервера в настройках mcp-gateway и отличаться от audience самого шлюза, иначе токен агента принимается в обход шлюза.
- **Квоты.** Если в токене есть `client_id` и отличный от него `sub`, лимит считается на пару: пользователи за общим клиентом не делят один бакет.
- **Чтение.** GET/HEAD-инструменты и справочные meta-tools помечены `readOnlyHint`; шлюз с `trust_read_only_hints` требует для них только `scopes_read`.
- **Сеть.** `deploy/k8s/05-networkpolicy.yaml` пускает поды mcp-gateway из namespace `mcp-system`; при другом namespace поправьте селектор.
- **Таймауты.** Таймаут `tools/call` на шлюзе должен быть больше `MCP_REQUEST_TIMEOUT`.

### Переход с прежних значений

- Audience по умолчанию был `mcp-gateway`. Обновите выдачу токенов в IdP или задайте `MCP_RESOURCE_AUDIENCE` явно.
- Образ, чарт и Kubernetes-ресурсы называются `mcp-server`, namespace — `mcp-server`. Установка под старым именем не обновится на месте: поставьте новый релиз, перенесите Secret и ConfigMap, затем удалите старый.
- Ключ квоты для токенов с `client_id` и `sub` изменился: счётчики начинаются заново.
