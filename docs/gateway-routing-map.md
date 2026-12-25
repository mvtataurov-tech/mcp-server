# Таблица маршрутизации шлюза: get_gateway_routing_map и компактный поиск

Документ описывает два изменения мета-инструментов mcp-server, оптимизированные
под нужды **mcp-gateway** и контекстное окно LLM-агента:

1. `search_operations` — компактный формат выдачи (только индекс в памяти);
2. `get_gateway_routing_map` — внутренний инструмент с минималистичной таблицей
   `{tool_name -> endpoint_path}` для детерминированного построения маршрутов.

## 1. Компактный search_operations

### Где живут данные

Индекс эндпоинтов (`index.build_index`) строится **один раз при старте** из
загруженной спеки (`spec_loader` → кэш/диск/URL) и передаётся в
`register_meta_tools(operations=...)`. `search_operations` исполняет поиск
исключительно по этому списку `OperationInfo` в памяти — дискового I/O нет
(проверяется тестом `test_search_operations_never_touches_disk`).

### Формат ответа

Вместо громоздких кусков OpenAPI-спеки (method/path/summary/tags) инструмент
возвращает компактный список:

```json
[
  {
    "tool_name": "listUsers",
    "description": "Список пользователей",
    "required_params": []
  },
  {
    "tool_name": "getUser",
    "description": "Пользователь по идентификатору",
    "required_params": ["userId"]
  }
]
```

* `tool_name` — имя MCP-инструмента (operationId с санитизацией, как в
  `fastmcp.from_openapi`), по нему затем вызываются `describe_operation` /
  `invoke_operation` и строится маршрутизация шлюза;
* `description` — summary (или description, обрезанный до 200 символов);
* `required_params` — обязательные path/query/header-параметры + required-поля
  JSON-тела запроса.

Эффект: меньше токенов в контекстном окне LLM и меньше сетевого трафика на
каждый поиск (до 10 кандидатов × 3 поля вместо сырых объектов операции).

### Пустой результат — подсказка, а не ошибка

Если совпадений нет, возвращается не пустой массив и не исключение, а
дружелюбный для LLM ответ с перечнем категорий:

```json
[
  {
    "message": "Операции не найдены. Доступные категории: [agent, orders, users]. Уточните запрос."
  }
]
```

Категории — теги проиндексированных операций; если тегов нет вовсе,
используется первый сегмент пути как псевдокатегория сервиса.

## 2. Внутренний инструмент get_gateway_routing_map

### Назначение

Шлюзу для таблицы маршрутизации `{tool_name -> endpoint_path}` не нужны описания,
схемы и LLM-ориентированные структуры — только детерминированный маппинг.
Для этого зарегистрирован отдельный инструмент:

```json
{
  "listUsers": "/users",
  "createUser": "/users",
  "getUser": "/users/{userId}",
  "searchOrders": "/orders/search"
}
```

Свойства:

* строится по тому же индексу в памяти (`build_gateway_routing_map`), без
  дискового I/O и без парсинга описаний;
* при дублях `operationId` побеждает первая операция — та же семантика, что у
  `describe_operation`/`invoke_operation`;
* служебные пути (`internal/admin/health`) и исключённые методы (DELETE/TRACE/OPTIONS)
  в таблицу не попадают — единый фильтр с route maps (`index.build_index`).

### Тег gateway-internal

Инструмент зарегистрирован с тегом **`gateway-internal`** (константа
`meta_tools.GATEWAY_INTERNAL_TAG`). Это сигнал для mcp-gateway:

* при `tools/list` шлюз может отфильтровать инструмент из списка, который
  уходит LLM-агенту (агенту он не нужен);
* либо вызывать его напрямую по имени `get_gateway_routing_map`.

### Как shлюз строит таблицу маршрутизации

```python
# Псевдокод на стороне mcp-gateway:
routing = await mcp_client.call_tool("get_gateway_routing_map", {})
# routing: dict[str, str] — {tool_name: endpoint_path}
# Далее — детерминированная таблица маршрутизации вызовов.
```

Одна лёгкая выдача (словарь строк) заменяет обход полного `tools/list` с
схемами аргументов: ни тяжёлых описаний, ни LLM-структур.

## Связанные тесты

| Тест | Что проверяет |
| --- | --- |
| `test_meta_tools.py::test_search_returns_compact_format` | Ровно `{tool_name, description, required_params}`, без сырого OpenAPI |
| `test_meta_tools.py::test_search_required_params` | Обязательные path/body-параметры в компактной выдаче |
| `test_meta_tools.py::test_search_no_match_returns_hint_with_categories` | Негативный сценарий: сообщение с категориями |
| `test_gateway_routing_map.py::test_routing_map_maps_tool_names_to_paths` | Корректность маппинга tool_name → endpoint_path |
| `test_gateway_routing_map.py::test_routing_map_excludes_service_paths` | Служебные пути/DELETE не попадают в таблицу |
| `test_gateway_routing_map.py::test_routing_map_duplicate_operation_id_first_wins` | Дубли operationId: первая побеждает |
| `test_gateway_routing_map.py::test_routing_map_tool_registered_with_gateway_tag` | Тег `gateway-internal` на инструменте |
| `test_gateway_routing_map.py::test_search_operations_never_touches_disk` | Поиск только по индексу в памяти |
| `test_gateway_routing_map.py::test_search_unknown_keyword_returns_message_not_error` | Пустой поиск → сообщение, без исключения |
