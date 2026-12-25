"""Загрузка OpenAPI-спеки из локального файла или по URL (yaml/json).

Это единственное место, где мы трожаем источник спеки: дальше в конвейер
dict уходит как есть — парсинг/резолв $ref делает fastmcp.

FIX(async-spec): load_spec — корутина на httpx.AsyncClient. Синхронный
httpx.get(...) блокировал ВЕСЬ event loop gateway'а на время загрузки спеки
по URL: медленный или подвисший spec-сервер замораживал бы все параллельные
запросы, /health и /ready включительно (DoS-уязвимость на старте/пересборке).

FIX(spec-cache): in-memory кэш разобранных спецификаций.
  * SpecCache — asyncio-safe dict с single-flight на ключ (per-key lock +
    double-checked read): спека (spec_path или spec_url) грузится и парсится
    СТРОГО ОДИН раз на источник, повторные вызовы получают тот же объект из
    кэша (ни диска, ни сети, ни yaml-парсинга на каждый запрос);
  * hot reload — не на каждый запрос, а по событию:
      - SIGHUP → install_sighup_handler(cache) инвалидирует кэш целиком
        (``kill -HUP <pid>`` / ``kubectl rollout restart``);
      - watcher check_spec_files/watch_spec_files инвалидирует записи, у которых
        файл-источник изменил отпечаток (mtime, size);
  * неуспешная загрузка НЕ кэшируется: пропавший или битый файл спеки
    переживает восстановление (файл появился → следующий вызов грузает его)
    без рестарта процесса.
"""

import asyncio
import json
import logging
import os
import signal
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from .config import Settings

logger = logging.getLogger(__name__)

# FIX(N20): лимит размера спеки (файл и URL) до парсинга — защита от OOM/зависания
# yaml-парсера на гигантском или вредоносном документе.
MAX_SPEC_BYTES = 10 * 1024 * 1024  # 10 МБ


# FIX(audit4-1): YAML-алиасы позволяют уместить в сотни байт документ, который при
# обходе «разворачивается» в миллиарды узлов (billion laughs). Лимит считается по
# РАЗВЁРНУТОМУ размеру (с мемоизацией по id — обход линейный) и по глубине.
MAX_SPEC_NODES = 1_000_000
MAX_SPEC_DEPTH = 64


def check_spec_complexity(data: Any, source: str = "<spec>") -> None:
    """Отклонить спеку с циклами, чрезмерной глубиной или раздутым развёрнутым размером."""
    sizes: dict[int, int] = {}
    in_progress: set[int] = set()

    def walk(node: Any, depth: int) -> int:
        if not isinstance(node, (dict, list)):
            return 1
        ident = id(node)
        if ident in in_progress:
            raise ValueError(f"Спека {source}: циклическая ссылка (YAML-алиас)")
        if ident in sizes:
            return sizes[ident]
        if depth > MAX_SPEC_DEPTH:
            raise ValueError(f"Спека {source}: глубина вложенности больше {MAX_SPEC_DEPTH}")
        in_progress.add(ident)
        children = node.values() if isinstance(node, dict) else node
        total = 1
        for child in children:
            total += walk(child, depth + 1)
            if total > MAX_SPEC_NODES:
                raise ValueError(
                    f"Спека {source}: развёрнутый размер больше {MAX_SPEC_NODES} узлов "
                    "(возможна YAML-бомба)"
                )
        in_progress.discard(ident)
        sizes[ident] = total
        return total

    walk(data, 0)


async def fetch_spec_text(url: str, timeout: float, *, retries: int = 0) -> str:
    """Скачать спеку по URL стримом с остановкой при превышении MAX_SPEC_BYTES (FIX(audit4-2)).

    Размер проверяется по мере чтения, а не после загрузки всего тела в память.
    ``retries`` — число повторов при транспортных ошибках (простой backoff).
    """
    attempt = 0
    while True:
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                if not hasattr(client, "stream"):
                    # Упрощённые клиенты (подмена в тестах) без стрима: обычный GET.
                    response = await client.get(url)
                    response.raise_for_status()
                    _reject_oversized(len(response.content), url)
                    return response.text
                async with client.stream("GET", url) as streamed:
                    streamed.raise_for_status()
                    declared = streamed.headers.get("content-length")
                    if declared and declared.isdigit():
                        _reject_oversized(int(declared), url)
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in streamed.aiter_bytes():
                        total += len(chunk)
                        _reject_oversized(total, url)
                        chunks.append(chunk)
                    encoding = streamed.encoding or "utf-8"
            return b"".join(chunks).decode(encoding, errors="replace")
        except httpx.TransportError:
            if attempt >= retries:
                raise
            await asyncio.sleep(0.5 * (2**attempt))
            attempt += 1


def _reject_oversized(size: int, source: str) -> None:
    if size > MAX_SPEC_BYTES:
        raise ValueError(
            f"Спека {source} слишком большая: {size} байт > лимита {MAX_SPEC_BYTES} "
            f"({MAX_SPEC_BYTES // (1024 * 1024)} МБ)."
        )


async def load_spec(settings: Settings, *, cache: "SpecCache | None" = None) -> dict[str, Any]:
    """Загружает спеку: файл (MCP_OPENAPI_SPEC_PATH) или URL (MCP_OPENAPI_SPEC_URL).

    FIX(async-spec): ``async def`` + httpx.AsyncClient вместо синхронного
    httpx.get — сетевое ожидание уступает управление event loop'у вместо
    блокировки всего gateway'а. Вызывающая сторона обязана await'нуть.

    FIX(spec-cache): результат парсинга кэшируется в SpecCache по источнику
    (путь или URL) — спецификация грузится и парсится строго один раз на
    источник; повторные вызовы получают объект из кэша. ``cache`` — явный
    экземпляр кэша (тесты); по умолчанию process-wide singleton.
    Инвалидация — hot reload: SIGHUP (install_sighup_handler) или watcher
    check_spec_files/watch_spec_files, НЕ проверка на каждый вызов.
    """
    if settings.openapi_spec_path:
        source = settings.openapi_spec_path
    elif settings.openapi_spec_url:
        source = settings.openapi_spec_url
    else:
        raise ValueError("Не задан ни MCP_OPENAPI_SPEC_PATH, ни MCP_OPENAPI_SPEC_URL")

    target = get_spec_cache() if cache is None else cache
    install_sighup_handler(target)

    async def _load() -> dict[str, Any]:
        if settings.openapi_spec_path:
            path = Path(source)
            # FIX(N20): размер файла проверяем до чтения/парсинга.
            _reject_oversized(path.stat().st_size, source)
            raw = path.read_text(encoding="utf-8")
        else:
            # FIX(async-spec): async-загрузка по URL (AsyncClient вместо httpx.get).
            # FIX(audit4-2): стрим с лимитом размера.
            raw = await fetch_spec_text(source, settings.request_timeout)
        logger.info("Загружена OpenAPI-спека из %s", source)
        return parse_spec(raw, name=source)

    return await target.get_or_load(source, _load)


def parse_spec(raw: str, *, name: str = "") -> dict[str, Any]:
    """Разбирает yaml/json-строку спеки в dict.

    JSON — подмножество YAML, поэтому для .json используем json.loads,
    остальное (yaml/yml/без расширения) отдаём yaml.safe_load.
    """
    # FIX(audit5-2): глубоко вложенный документ роняет парсер RecursionError'ом —
    # приводим к ValueError, как остальные ошибки разбора спеки.
    try:
        if name.endswith(".json"):
            data: Any = json.loads(raw)
        else:
            import yaml  # ленивый импорт: нужен только при загрузке спеки

            data = yaml.safe_load(raw)
    except RecursionError as exc:
        raise ValueError(f"Спека {name or '<spec>'} вложена слишком глубоко") from exc

    if not isinstance(data, dict):
        raise TypeError(f"Спека {name or '<spec>'} разобрана не в mapping")
    check_spec_complexity(data, name or "<spec>")  # FIX(audit4-1)
    return data


# --- FIX(spec-cache): in-memory кэш разобранных спецификаций -------------------


def file_fingerprint(path: str) -> tuple[float, int] | None:
    """Отпечаток файла спеки (mtime, размер); None — файл отсутствует.

    Дешёвый stat() вместо хэша содержимого: достаточно для детекта изменения
    на диске watcher'ом; сам watcher работает по событию/интервалу, а не на
    каждый запрос.
    """
    try:
        stat = os.stat(path)
    except OSError:
        return None
    return (stat.st_mtime, stat.st_size)


@dataclass(frozen=True)
class CacheEntry:
    """Одна запись кэша: результат парсинга + метаданные загрузки."""

    spec: dict[str, Any]
    source: str
    loaded_at: float
    # (mtime, size) для файловых источников; None — URL или файла нет на диске.
    fingerprint: tuple[float, int] | None = None


class SpecCache:
    """Asyncio-safe in-memory кэш разобранных спеков (single-flight на ключ).

    Ключ — строка-источник (путь к файлу или URL). Гарантируется single-flight:
    конкурентные промахи по одному ключу ждут первого загрузчика и получают
    его результат, а не запускают параллельный parse/fetch.

    Loop-safety: asyncio.Lock привязан к loop'у первого захвата; кэш может
    использоваться из разных loop'ов (сборка сервера в worker-потоке _run_build,
    затем loop pytest-asyncio) — при смене loop'а устаревшие локи сбрасываются,
    записи (чистые данные) переживают.
    """

    def __init__(self) -> None:
        self._entries: dict[str, CacheEntry] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def entries(self) -> dict[str, CacheEntry]:
        """Снимок записей кэша (копия словаря)."""
        return dict(self._entries)

    def peek(self, key: str) -> CacheEntry | None:
        """Синхронный fast-path без лока (чтение dict атомарно под GIL)."""
        return self._entries.get(key)

    def _lock_for(self, key: str) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._loop is not None and self._loop is not loop:
            # Другой event loop — старые локи привязаны к чужому loop'у.
            self._locks.clear()
        self._loop = loop
        return self._locks.setdefault(key, asyncio.Lock())

    async def get_or_load(
        self, key: str, loader: Callable[[], Awaitable[dict[str, Any]]]
    ) -> dict[str, Any]:
        """Спека для ключа из кэша или через loader (single-flight на ключ).

        Успешный результат кэшируется; исключение loader'а — нет (битая/пропавшая
        спека переживает восстановление без ручной инвалидации).
        """
        entry = self._entries.get(key)
        if entry is not None:
            return entry.spec
        lock = self._lock_for(key)
        async with lock:
            # Double-checked: пока ждали лок первого загрузчика, ключ мог
            # уже быть заполнен.
            entry = self._entries.get(key)
            if entry is not None:
                return entry.spec
            spec = await loader()
            self._entries[key] = CacheEntry(
                spec=spec,
                source=key,
                loaded_at=time.time(),
                fingerprint=file_fingerprint(key),  # None для URL-источников
            )
            logger.debug("SpecCache[%s]: заполнен (%d записей)", key, len(self._entries))
            return spec

    def invalidate(self, key: str | None = None) -> int:
        """Удалить одну запись (по ключу) или все; вернуть число удалённых."""
        if key is None:
            removed = len(self._entries)
            self._entries.clear()
            self._locks.clear()
            return removed
        existed = self._entries.pop(key, None) is not None
        self._locks.pop(key, None)
        return int(existed)

    def clear(self) -> None:
        """Инвалидировать весь кэш (хук SIGHUP / изоляция тестов)."""
        self.invalidate()

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, key: str) -> bool:
        return key in self._entries


_default_cache: SpecCache | None = None


def get_spec_cache() -> SpecCache:
    """Process-wide singleton кэша спеков (ленивое создание)."""
    global _default_cache  # noqa: PLW0603 — module-level singleton по контракту
    if _default_cache is None:
        _default_cache = SpecCache()
    return _default_cache


def clear_spec_cache() -> None:
    """Инвалидировать кэш singleton'а (хук SIGHUP / изоляция тестов)."""
    get_spec_cache().clear()


# --- FIX(spec-cache): hot reload — SIGHUP и watcher по mtime -------------------

_installed_signal_caches: set[int] = set()


def install_sighup_handler(cache: SpecCache | None = None, *, force: bool = False) -> bool:
    """Привязать SIGHUP → инвалидация кэша спеков. Идемпотентно.

    Возвращает True, если обработчик установлен. Вызывается лениво из
    load_spec/load_policy_spec; явный вызов нужен из main()/сигнального кода.
    ``force=True`` — переустановить (тесты/перепривязка другого кэша).

    Вне main-thread (сборка сервера в worker-потоке _run_build) signal.signal
    бросает ValueError — обработчик не ставится, это не ошибка: установка
    повторится при первом вызове из main-потока либо явно.
    """
    target = get_spec_cache() if cache is None else cache
    marker = id(target)
    if not force and marker in _installed_signal_caches:
        return True

    def _on_sighup(signum: int, frame: Any) -> None:  # noqa: ANN001 — сигнатура signal
        removed = target.invalidate()
        logger.info("SIGHUP получен: кэш спецификаций инвалидирован (%d записей)", removed)

    try:
        signal.signal(signal.SIGHUP, _on_sighup)
    except (ValueError, OSError, AttributeError):
        logger.debug("SIGHUP-обработчик не установлен: регистрация сигнала недоступна")
        return False
    _installed_signal_caches.add(marker)
    return True


async def check_spec_files(cache: SpecCache | None = None) -> list[str]:
    """Один проход watcher'а: инвалидировать записи с изменившимся файлом.

    Сравнение отпечатка (mtime, size). URL-источники отпечатка не имеют —
    они перезагружаются только по SIGHUP. Возвращает список инвалидированных
    ключей (для логов/метрик/тестов).
    """
    target = get_spec_cache() if cache is None else cache
    changed: list[str] = []
    for key, entry in list(target.entries.items()):
        current = file_fingerprint(key)
        if (
            current is not None
            and entry.fingerprint is not None
            and current != entry.fingerprint
        ):
            target.invalidate(key)
            changed.append(key)
            logger.info("Спека %s изменилась на диске — запись кэша инвалидирована", key)
    return changed


async def watch_spec_files(cache: SpecCache | None = None, *, interval: float = 30.0) -> None:
    """Фоновый watcher: check_spec_files каждые ``interval`` секунд.

    Готовая фоновая задача (запускается через asyncio.create_task / lifespan);
    альтернатива SIGHUP для сред без сигнального управления.
    """
    while True:
        await check_spec_files(cache)
        await asyncio.sleep(interval)
