# Руководство по подготовке и загрузке OpenAPI-спецификации в MCP Gateway

Это руководство описывает полный цикл интеграции нового микросервиса в `mcp-gateway`: от подготовки OpenAPI-спецификации до проверки доступности инструментов для LLM-агентов. Документ ориентирован на разработчиков, администраторов и DevOps-инженеров, работающих с кластером Kubernetes.

---

## 1. Чек-лист требований к OpenAPI-спецификации

Прежде чем загружать спецификацию в шлюз, убедитесь, что она удовлетворяет всем пунктам ниже.

### 1.1. Формат и технические лимиты

| Параметр | Требование |
| :--- | :--- |
| Версия OpenAPI | **3.0.x** или **3.1.x** |
| Формат файла | YAML (рекомендуется) или JSON (по расширению `.json`) |
| Максимальный размер | **10 МБ** |
| Максимальная глубина вложенности | **64 уровня** |
| Максимальное число узлов (после раскрытия YAML-алиасов) | **1 000 000** |
| Циклические YAML-алиасы | **Запрещены** (вызовут отказ парсинга) |
| Расширения `x-*` | Удаляются шлюзом автоматически |

### 1.2. Обязательные поля

- ✅ **`operationId`** — уникальный в рамках всей спеки идентификатор операции. По нему формируется имя MCP-инструмента: `<имя_сервиса>_<operationId>`.
- ✅ **Тег `agent`** — добавляется в `tags` только у тех операций, которые должны стать прямыми инструментами для LLM.
- ✅ **`summary` и `description`** — пишутся на естественном языке. LLM использует их для выбора инструмента и формирования аргументов.
- ✅ **`required`** — явно указывайте обязательные поля в `requestBody` и параметрах.

### 1.3. Автоматические исключения шлюза

Шлюз **проигнорирует** операцию (даже при наличии тега `agent`), если:

- Путь содержит сегмент `internal`, `admin` или `health` (без учёта регистра).
- Метод — `TRACE` или `OPTIONS`.
- Метод — `DELETE`, а в политике сервиса `expose_destructive: false` (значение по умолчанию).

### 1.4. Запрещённые заголовки

Параметры типа `header` со следующими именами **удаляются** из спеки шлюзом автоматически. Передавать их через `invoke_operation` нельзя — будет ошибка `invalid_header_param`:

```
Authorization, X-Forwarded-*, X-User-*, X-Tenant-ID, X-Request-ID
```

Свой список запрещённых заголовков задаётся переменной `MCP_FORBIDDEN_HEADERS` (через запятую).

### 1.5. Поддерживаемые локации параметров

| Локация | Поддержка |
| :--- | :--- |
| `path` | ✅ |
| `query` | ✅ |
| `header` | ✅ (кроме запрещённых) |
| `body` (`requestBody`) | ✅ |
| `cookie` | ❌ (ошибка `unsupported_parameter_location`) |

---

## 2. Эталонный пример спецификации

Файл `orders.openapi.yaml` для сервиса «Заказы». Комментарии в YAML объясняют требования шлюза.

```yaml
openapi: 3.0.3
info:
  title: Orders Service API
  version: 2.1.0
  description: >
    Сервис управления заказами. LLM-агенты используют его для создания,
    поиска и отмены заказов клиентов.
servers:
  # URL будет перезаписан значением base_url из services.yaml.
  # Здесь он нужен только для валидности спеки.
  - url: https://orders.internal.example/v2

paths:
  /orders:
    get:
      operationId: listOrders            # ✅ Уникальный operationId
      summary: Список заказов клиента
      description: >
        Возвращает заказы пользователя с фильтрацией по статусу и пагинацией.
        Используйте, когда клиент спрашивает «где мои заказы?» или «что я заказывал?».
      tags:
        - agent                          # ✅ Тег делает операцию прямым инструментом
      parameters:
        - name: customer_id
          in: query
          required: true
          description: UUID клиента
          schema:
            type: string
            format: uuid
        - name: status
          in: query
          required: false
          description: Фильтр по статусу
          schema:
            type: string
            enum: [new, processing, shipped, delivered, cancelled]
        - name: limit
          in: query
          required: false
          description: Количество записей на странице (по умолчанию 20, максимум 100)
          schema:
            type: integer
            default: 20
            maximum: 100
        - name: cursor
          in: query
          required: false
          description: Курсор пагинации из предыдущего ответа
          schema:
            type: string
      responses:
        '200':
          description: Успешный список заказов
          content:
            application/json:
              schema:
                type: object
                properties:
                  items:
                    type: array
                    items:
                      $ref: '#/components/schemas/Order'
                  next_cursor:
                    type: string
                    nullable: true

    post:
      operationId: createOrder
      summary: Создать новый заказ
      description: >
        Создаёт заказ для указанного клиента. Возвращает идентификатор заказа
        и предварительную сумму. Используйте, когда клиент подтверждает корзину.
      tags:
        - agent
      requestBody:
        required: true                    # ✅ Обязательно для валидации missing_required_params
        content:
          application/json:
            schema:
              type: object
              required: [customer_id, items]
              properties:
                customer_id:
                  type: string
                  format: uuid
                items:
                  type: array
                  minItems: 1
                  items:
                    type: object
                    required: [sku, quantity]
                    properties:
                      sku:
                        type: string
                      quantity:
                        type: integer
                        minimum: 1
                delivery_address:
                  type: string
                  description: Адрес доставки (опционально)
      responses:
        '201':
          description: Заказ создан
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Order'

  /orders/{id}:
    delete:
      operationId: cancelOrder
      summary: Отменить заказ
      description: >
        Полностью отменяет заказ. Применяется только к заказам в статусе new/processing.
        ⚠️ Деструктивная операция — требует явного подтверждения пользователя.
      tags:
        - agent
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
            format: uuid
      responses:
        '204':
          description: Заказ отменён
        '409':
          description: Заказ нельзя отменить (уже в пути)
      # ⚠️ DELETE будет скрыт шлюзом, если в services.yaml
      # не указано expose_destructive: true

  /internal/health:
    get:
      operationId: internalHealth
      summary: Внутренняя проверка здоровья
      tags:
        - agent                          # Тег есть, но...
      responses:
        '200':
          description: OK
      # ❌ Шлюз автоматически исключит эту операцию,
      # потому что путь содержит сегмент "internal"

components:
  schemas:
    Order:
      type: object
      properties:
        id:
          type: string
          format: uuid
        customer_id:
          type: string
          format: uuid
        status:
          type: string
          enum: [new, processing, shipped, delivered, cancelled]
        total_amount:
          type: number
          format: float
        created_at:
          type: string
          format: date-time
```

### Что получится после импорта

При имени сервиса `orders` в `services.yaml` шлюз создаст следующие инструменты:

| Инструмент | Источник |
| :--- | :--- |
| `orders_listOrders` | GET `/orders` (тег `agent`) |
| `orders_createOrder` | POST `/orders` (тег `agent`) |
| `orders_cancelOrder` | DELETE `/orders/{id}` — **только если** `expose_destructive: true` |
| ❌ (исключён) | GET `/internal/health` — путь содержит `internal` |

---

## 3. Пошаговая загрузка спецификации в Kubernetes

### Вариант А: Через ConfigMap (рекомендуется для production)

**Шаг 1.** Создайте ConfigMap из локального файла спецификации:

```bash
kubectl -n mcp-gateway create configmap mcp-gateway-specs \
  --from-file=orders.yaml=./specs/orders.openapi.yaml \
  --from-file=billing.yaml=./specs/billing.openapi.yaml \
  --dry-run=client -o yaml | kubectl apply -f -
```

> ⚠️ Ограничение ConfigMap — 1 МиБ. Если суммарный размер спецификаций больше — используйте Вариант Б или разбейте на несколько ConfigMap.

**Шаг 2.** Добавьте том и `volumeMounts` в `deploy/k8s/03-deployment.yaml`:

```yaml
# В секции spec.template.spec контейнера mcp-gateway:
spec:
  containers:
    - name: mcp-gateway
      # ...
      volumeMounts:
        - name: specs
          mountPath: /etc/mcp-gateway/specs   # ⚠️ НЕ /etc/mcp-gateway — там services.yaml
          readOnly: true
  volumes:
    - name: specs
      configMap:
        name: mcp-gateway-specs
```

**Шаг 3.** В `services.yaml` укажите путь:

```yaml
spec_path: /etc/mcp-gateway/specs/orders.yaml
```

### Вариант Б: Через HTTPS URL (удобно для Helm и быстрой итерации)

**Шаг 1.** Опубликуйте спецификацию по HTTPS внутри кластера или во внутренней сети.

**Шаг 2.** В `services.yaml` укажите URL:

```yaml
spec_url: https://specs.internal.example/orders.openapi.yaml
```

**Шаг 3.** Добавьте хост в список разрешённых. В `01-configmap.yaml`:

```yaml
MCP_ALLOWED_HOSTS: "specs.internal.example,orders.internal.example,idp.internal"
```

> 🔒 По умолчанию шлюз требует **HTTPS**. Для dev-среды можно разрешить HTTP флагом `MCP_ALLOW_INSECURE_URLS=true` (не для production).

---

## 4. Настройка политик сервиса (`services.yaml`)

Добавьте новый сервис в ConfigMap `mcp-gateway-services` (файл `deploy/k8s/02-services-configmap.yaml`):

```yaml
services:
  - name: orders                          # Уникальное имя → префикс инструментов: orders_*
    base_url: https://orders.internal.example
    audience: api://orders                # audience обменного токена (RFC 8693)
    spec_path: /etc/mcp-gateway/specs/orders.yaml
    # spec_url: https://specs.internal/orders.yaml  # альтернатива spec_path

    scopes_read:  [orders.read]           # Scopes для GET/HEAD
    scopes_write: [orders.write]          # Scopes для POST/PUT/PATCH/DELETE

    api_version: "2024-11-01"             # Опционально: заголовок X-API-Version
    timeout: 15.0                         # Таймаут запроса к сервису, сек
    max_retries: 2                        # Повторы при транспортных ошибках и 5xx

    rate_limit_per_minute: 200            # Переопределение глобального MCP_RATE_LIMIT_RPM
    cb_failure_threshold: 5               # Мин. объём вызовов в окне breaker'а до оценки % ошибок
    cb_recovery_seconds: 60.0             # Время до half_open probe

    expose_destructive: false             # true → DELETE с тегом agent станет инструментом
```

### Пояснение ключевых полей

| Поле | Назначение |
| :--- | :--- |
| `name` | Префикс инструментов. Должен быть уникальным среди всех сервисов. |
| `base_url` | Базовый URL микросервиса. Перезаписывает `servers[0]` из спеки. |
| `audience` | audience обменного токена. Должен быть зарегистрирован в IdP. |
| `scopes_read` / `scopes_write` | Scopes, которые шлюз запросит у IdP при token exchange. |
| `expose_destructive` | Разрешает публикацию `DELETE`-операций как прямых инструментов. |
| `cb_failure_threshold` | Минимальный объём вызовов в скользящем окне breaker'а до оценки процента ошибок (окно и порог доли — `MCP_CB_WINDOW_SECONDS` / `MCP_CB_FAILURE_RATE_THRESHOLD`). Открытый breaker критичного сервиса даёт 503 на `/ready`. |

---

## 5. Применение изменений и перезапуск

Спецификации читаются **только при старте** шлюза. После обновления ConfigMap необходимо выполнить rolling restart.

### Для Kubernetes-манифестов

```bash
# 1. Обновить ConfigMap с политиками сервисов
kubectl -n mcp-gateway apply -f deploy/k8s/02-services-configmap.yaml

# 2. Обновить ConfigMap со спецификациями (если меняли)
kubectl -n mcp-gateway apply -f deploy/k8s/specs-configmap.yaml

# 3. Безопасный rolling restart (без простоев благодаря maxUnavailable: 0)
kubectl -n mcp-gateway rollout restart deployment/mcp-gateway

# 4. Дождаться завершения rollout
kubectl -n mcp-gateway rollout status deployment/mcp-gateway --timeout=180s
```

### Для Helm

```bash
helm upgrade --install mcp-gateway deploy/helm/mcp-gateway \
  --namespace mcp-gateway \
  --set image.tag=v0.3.0 \
  --set-file servicesConfig=services.yaml
```

> 💡 При `rollout restart` новые поды примут трафик только после успешного прохождения `/ready`. Если спека битая, под останется в состоянии `0/1 Ready`, и старый под продолжит обслуживать запросы.

---

## 6. Валидация и проверка успеха

### 6.1. Проверка логов

```bash
kubectl -n mcp-gateway logs deploy/mcp-gateway --tail=100 | grep -i "orders"
```

**Ожидаемые записи:**
```
INFO  spec_loader: Спека сервиса orders загружена из /etc/mcp-gateway/specs/orders.yaml
INFO  services_server: Сервис orders смонтирован, инструментов: 2
```

**Признаки проблем:**
```
WARN  spec_loader: Спека сервиса orders не загружена: ...
WARN  route_maps: Пропущено 1 операций без тега agent
```

### 6.2. Проверка эндпоинта готовности

```bash
kubectl -n mcp-gateway port-forward svc/mcp-gateway 8080:80 &

curl -s localhost:8080/ready | jq .
```

**Ожидаемый ответ:**
```json
{"status":"ready"}
```

Если видите `503` или `{"status":"not_ready", "error": "..."}` — смотрите логи и раздел «Типовые ошибки» ниже.

### 6.3. Проверка списка инструментов

Получите валидный Bearer-токен от IdP (с `aud=mcp-gateway` и scope из `MCP_REQUIRED_SCOPES`):

```bash
TOKEN="<ваш_токен_от_idp>"

curl -s localhost:8080/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/list",
    "params": {}
  }' | jq '.result.tools[] | .name'
```

**Ожидаемый вывод:**
```
"whoami"
"list_services"
"orders_listOrders"
"orders_createOrder"
```

### 6.4. Проверка мета-инструмента `list_services`

```bash
curl -s localhost:8080/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {"name": "list_services", "arguments": {}}
  }' | jq .
```

В ответе должен быть объект с `name: orders`, `audience: api://orders` и массивом `scopes`.

### 6.5. Локальная проверка auth flow

Без Kubernetes и внешних сервисов — в одном процессе с мок-IdP:

```bash
make check-auth
```

Скрипт `scripts/check_auth_flow.py` поднимает мок-IdP, мок-сервис и шлюз, минтит токен, вызывает инструменты и печатает отчёт: audience обменного токена, scopes, проверка отсутствия token passthrough.

---

## 7. Таблица типовых ошибок при импорте

| Сообщение в логе | Причина | Действие для исправления |
| :--- | :--- | :--- |
| `Спека … слишком большая` | Файл или ответ `spec_url` больше 10 МБ | Уменьшите спецификацию, удалите неиспользуемые операции/схемы. Либо разбейте на несколько сервисов. |
| `глубина вложенности больше 64`, `развёрнутый размер больше 1000000 узлов`, `циклическая ссылка` | Раздутые или зацикленные YAML-алиасы | Раскройте алиасы вручную (`$ref` вместо YAML-якорей `&anchor`/`*alias`), упростите схемы. |
| `Ни одного инструмента у сервиса` | В спеке нет операций с тегом `agent`, либо все пути попали под исключения (`internal`/`admin`/`health`, `DELETE`) | Добавьте тег `agent` к нужным операциям. Проверьте, что пути не содержат запрещённых сегментов. Для DELETE установите `expose_destructive: true`. |
| `спека недоступна` / `Спека сервиса … не загружена` | Ошибка пути, сети, DNS или TLS | Проверьте `spec_path` и наличие тома ConfigMap. Для `spec_url` — доступность URL, NetworkPolicy, DNS. |
| `требуется https://` | `spec_url` использует HTTP | Перейдите на HTTPS. Для dev — установите `MCP_ALLOW_INSECURE_URLS=true`. |
| `не входит в MCP_ALLOWED_HOSTS` | Хост из `spec_url`, `base_url`, IdP или JWKS отсутствует в белом списке | Добавьте хост в переменную `MCP_ALLOWED_HOSTS` (через запятую). |
| `вложена слишком глубоко`, `разобрана не в mapping` | Файл не является валидным OpenAPI-документом (например, это JSON-массив или пустой файл) | Провалидируйте файл через `swagger-cli validate` или [Swagger Editor](https://editor.swagger.io/). |
| `дубликат operationId: ...` | В спеке несколько операций с одинаковым `operationId` | Уникализируйте `operationId` (например, добавьте префикс метода: `getOrders`, `createOrder`). |

---

## Краткая шпаргалка: путь новой операции в MCP-инструмент

```
1. Разработчик пишет OpenAPI-спеку
         ↓
2. Добавляет тег "agent" к нужным операциям
         ↓
3. Кладёт файл в ConfigMap или публикует по HTTPS
         ↓
4. Администратор добавляет сервис в services.yaml
         ↓
5. kubectl apply + rollout restart
         ↓
6. Шлюз: парсит спеку → фильтрует по route_maps →
         создаёт FastMCP.from_openapi → монтирует в корень
         ↓
7. LLM-агент вызывает tools/list → видит orders_listOrders
         ↓
8. Агент вызывает инструмент → шлюз делает token exchange →
         идёт в сервис с JWT от имени пользователя
```

---

## Дополнительные материалы

- Полная схема авторизации: `docs/auth.md`
- State backends и Redis-free baseline: `docs/state-backends.md`
- Эксплуатация и диагностика: `docs/runbook.md`
- Образец конфигурации сервисов: `services.example.yaml`
- Репозиторий проекта: https://github.com/mvtataurov-tech/mcp-gateway
