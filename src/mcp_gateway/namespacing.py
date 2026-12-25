"""Строгий неймспейсинг инструментов и обогащение описаний для LLM.

Три ответственности (всё на уровне спеки, ДО FastMCP.from_openapi):

1. apply_service_namespace — переписывает operationId каждой операции в вид
   ``<service>_<operationId>`` (идемпотентно; операциям без operationId
   генерирует имя). fastmcp выводит имена инструментов из operationId →
   зарегистрированные инструменты несут СТРОГИЙ префикс имени сервиса из
   services.yaml: billing + create_invoice → ``billing_create_invoice``.
   Коллизии имён между сервисами исключены на уровне конфигурации (имена
   сервисов уникальны — валидатор load_service_policies).

2. validate_tool_names — валидация при старте: agent-операции (кандидаты в
   инструменты по route maps), чьи имена не начинаются с префикса сервиса.
   prepare_service_spec логирует warning и автоисправляет имена.

3. enrich_operation_descriptions — в описание каждой операции добавляется
   список обязательных параметров (имя + location) и маркер обязательного
   тела запроса. Это то, что LLM видит в tool.description — критично для
   точного вызова инструмента агентом.

Mutation-safety: функции работают на копии спеки, возвращённой preprocess_spec
(её строит prepare_service_spec) — исходный dict вызывающего не мутируется;
build_index/meta-tools продолжают видеть оригинальные operationId.
"""

import logging
import re
from typing import Any

from .index import HTTP_METHODS
from .preprocess import preprocess_spec

logger = logging.getLogger(__name__)

_NON_NAME_RE = re.compile(r"[^0-9A-Za-z_]+")
_MAX_REF_DEPTH = 8


def sanitize_tool_name(name: str) -> str:
    """Имя, безопасное для имени инструмента/префикса (буквы/цифры/_)."""
    cleaned = _NON_NAME_RE.sub("_", name).strip("_")
    return cleaned or "tool"


def prefixed_tool_name(service: str, operation_id: str) -> str:
    """``<service>_<operationId>``; идемпотентно, если префикс уже есть."""
    prefix = f"{sanitize_tool_name(service)}_"
    op = sanitize_tool_name(operation_id)
    return op if op.startswith(prefix) else f"{prefix}{op}"


def _iter_operations(
    spec: dict[str, Any],
) -> Any:
    """Генератор (path, method, path_item, operation) по HTTP-операциям спеки."""
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            yield str(path), method.upper(), item, operation


def _resolve_local_ref(spec: dict[str, Any], node: Any) -> Any:
    """Разворачивает локальный ``$ref`` вида ``#/a/b/c`` (глубина ограничена)."""
    current = node
    for _ in range(_MAX_REF_DEPTH):
        if not (isinstance(current, dict) and isinstance(current.get("$ref"), str)):
            return current
        ref = current["$ref"]
        if not ref.startswith("#/"):
            return current
        target: Any = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                return current
            target = target[part]
        current = target
    return current


def _merged_parameters(
    spec: dict[str, Any], path_item: dict[str, Any], operation: dict[str, Any]
) -> list[dict[str, Any]]:
    """Параметры path item + операции (операция переопределяет по (name, in))."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for source in (path_item.get("parameters"), operation.get("parameters")):
        if not isinstance(source, list):
            continue
        for raw in source:
            param = _resolve_local_ref(spec, raw)
            if not isinstance(param, dict) or "name" not in param:
                continue
            merged[(str(param["name"]), str(param.get("in", "")))] = param
    return list(merged.values())


def enrich_operation_descriptions(spec: dict[str, Any]) -> int:
    """Дописывает в description каждой операции блок обязательных параметров.

    Формат блока::

        Required parameters: invoice_id (path), currency (query).
        Request body is required.        # если requestBody.required=true

    Если обязательных параметров нет — ``Required parameters: none.``
    Возвращает число обновлённых описаний.
    """
    updated = 0
    for _path, _method, path_item, operation in _iter_operations(spec):
        params = _merged_parameters(spec, path_item, operation)
        required = [
            f"{param['name']} ({param.get('in', 'parameter')})"
            for param in params
            # required=true ИЛИ location=path (по спецификации OpenAPI
            # path-параметры всегда обязательны).
            if param.get("required") is True or param.get("in") == "path"
        ]
        body = _resolve_local_ref(spec, operation.get("requestBody"))
        body_required = isinstance(body, dict) and body.get("required") is True

        base = str(operation.get("description") or operation.get("summary") or "").strip()
        req_line = (
            "Required parameters: " + ", ".join(required) + "."
            if required
            else "Required parameters: none."
        )
        lines = [base, req_line] if base else [req_line]
        if body_required:
            lines.append("Request body is required.")
        new_description = "\n\n".join(lines)
        if operation.get("description") != new_description:
            operation["description"] = new_description
            updated += 1
    return updated


def _generated_operation_id(service: str, method: str, path: str) -> str:
    """Имя для операции без operationId: <service>_<method>_<path-slug>."""
    slug = _NON_NAME_RE.sub("_", path).strip("_")
    return f"{sanitize_tool_name(service)}_{method.lower()}_{slug}"


def apply_service_namespace(spec: dict[str, Any], service: str) -> list[tuple[str, str]]:
    """Переписывает operationId всех операций в ``<service>_<operationId>``.

    Идемпотентно (повторный вызов не добавляет префикс дважды). Операциям без
    operationId генерирует имя с тем же префиксом. Возвращает список пар
    (старое_имя, новое_имя) для логов/валидации.
    """
    renames: list[tuple[str, str]] = []
    for path, method, _item, operation in _iter_operations(spec):
        raw = operation.get("operationId")
        old = raw.strip() if isinstance(raw, str) and raw.strip() else ""
        new = (
            prefixed_tool_name(service, old)
            if old
            else _generated_operation_id(service, method, path)
        )
        operation["operationId"] = new
        if new != old:
            renames.append((old, new))
    return renames


def validate_tool_names(spec: dict[str, Any], service: str) -> list[str]:
    """Имена agent-операций (будущие инструменты) без префикса сервиса.

    Пустой список — все инструменты неймспейснуты. Вызывается ДО
    apply_service_namespace (prepare_service_spec) и на произвольной спеке —
    для startup-валидации/тестов.
    """
    prefix = f"{sanitize_tool_name(service)}_"
    bad: list[str] = []
    for _path, _method, _item, operation in _iter_operations(spec):
        tags = operation.get("tags")
        if not isinstance(tags, list) or "agent" not in [str(tag) for tag in tags]:
            continue
        raw = operation.get("operationId")
        name = raw.strip() if isinstance(raw, str) and raw.strip() else ""
        if not name.startswith(prefix):
            bad.append(name or "<без operationId>")
    return bad


def prepare_service_spec(
    spec: dict[str, Any],
    service: str,
    *,
    forbidden_headers: tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    """Полный конвейер подготовки спеки сервиса к from_openapi.

    preprocess (обрезка description/enum, x-*, запрещённые header-параметры)
    → валидация неймспейсинга (warning + автофикс) → обогащение описаний
    обязательными параметрами. Возвращает НОВЫЙ dict — исходная спека не
    мутируется (preprocess_spec строит копию).
    """
    cleaned = preprocess_spec(spec, forbidden_headers=forbidden_headers)
    if not isinstance(cleaned, dict):
        return spec

    # Валидация при старте: имена без префикса сервиса → warning + автофикс.
    unprefixed = validate_tool_names(cleaned, service)
    if unprefixed:
        logger.warning(
            "Сервис %r: имена инструментов без префикса '%s_': %s — автоисправление",
            service,
            sanitize_tool_name(service),
            ", ".join(unprefixed[:10]),
        )
    renames = apply_service_namespace(cleaned, service)
    if renames:
        logger.debug("Сервис %r: переименовано operationId: %d", service, len(renames))

    enrich_operation_descriptions(cleaned)
    return cleaned
