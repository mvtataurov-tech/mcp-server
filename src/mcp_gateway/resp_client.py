r"""Минимальный async RESP2-клиент для Redis (свой, вместо redis-py).

Зачем свой: gateway использует ровно восемь команд — GET, SET ... EX, DEL,
INCR, EXPIRE, TTL, PING и EVAL (атомарный Lua-скрипт fixed-window rate
limiter'а) — и runtime-зависимость ``redis>=5.2`` ради этого профиля
избыточна. Публичные контракты (TokenCache, RateLimiterBackend, Settings,
/ready, /health) не меняются: меняется только то, чем создается клиент в
RedisTokenCache/RedisRateLimiter.

Поддержка протокола RESP:
  * ``+simple string`` → str;
  * ``-error``         → RespError (типизированное исключение);
  * ``:integer``       → int;
  * ``$bulk string``   → bytes | None ($-1);
  * ``*array``         → list (рекурсивно; null-массив → None);
  * RESP3-lite: ``_`` (null) → None, ``,`` (double) → float,
    ``~`` (set) / ``>`` (push) → list. Неизвестный тип → NotImplementedError
    с сообщением (наш сервер их не шлёт — это страховка от апгрейда Redis).

URL: ``redis://[:password@]host[:port][/db]``, ``rediss://`` — TLS
(``ssl.create_default_context()``). Unix-socket и прочие схемы отклоняются
понятной ошибкой (gateway их не использует; дефолты port=6379, db=0).

Модель соединения: одно соединение на клиент + ``asyncio.Lock`` на команду.
Без пула: gateway исполняет команды последовательно под локом (кэш токенов
и fixed-window лимитер), профиль нагрузки — I/O-bound на IdP/downstream, а не
на Redis; пул добавил бы сложность без выигрыша. FIX(perf-3.2): проверено —
соединение персистентное (ленивый connect, повторное использование), TCP/TLS
на каждый запрос не создаётся; RedisTokenCache/RedisRateLimiter держат по
одному общему клиенту, /ready пингует его же. Инварианты покрыты регрессионными
тестами (test_resp_client.py, секция FIX(perf-3.2)). Reconnect при обрыве — одна
попытка (переподключение + повтор отправки); timeout на connect и I/O
(конфигурируемый, дефолт 5 с) — соединение сбрасывается и TimeoutError
пробрасывается БЕЗ повтора: команда могла уже исполниться сервером (INCR не
идемпотентен), слепой повтор исказил бы счётчик окна.

Гигиена логов: логируются имя команды и ключ (ключи — уже sha256-хэши или
client_id+номер окна, это безопасно); значения bulk-стрингов (в кэше бывают
обменные токены) и аргументы AUTH не логируются никогда.
"""

import asyncio
import logging
import ssl
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse

logger = logging.getLogger(__name__)

_CRLF = b"\r\n"
DEFAULT_TIMEOUT_SECONDS = 5.0

# FIX(N5): повтор после обрыва допустим только для идемпотентных чтений.
# Записи (INCR/EVAL/SET/DEL/EXPIRE), ушедшие в сокет, не повторяются — команда
# могла уже исполниться сервером, слепой повтор исказил бы счётчик/значение.
_IDEMPOTENT_READ_COMMANDS = frozenset({"GET", "TTL", "PING"})


class RespError(Exception):
    """Ошибка сервера (ответ ``-error``). Текст — сообщение Redis, без токенов."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class RedisEndpoint:
    """Разобранный redis:// URL.

    Формы: ``redis://host``, ``redis://host:6380/2``, ``redis://:pass@host/db``;
    ``rediss://`` — то же поверх TLS. Unix-socket намеренно не поддерживается.
    """

    host: str
    port: int
    db: int
    password: str | None
    tls: bool
    # FIX(N11): username для Redis ACL (AUTH username password). None — legacy
    # одноаргументный AUTH password. Credentials в логи не попадают.
    username: str | None = None

    @classmethod
    def from_url(cls, url: str) -> "RedisEndpoint":
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme == "rediss":
            tls = True
        elif scheme == "redis":
            tls = False
        else:
            raise ValueError(
                f"Неподдерживаемая схема RESP-URL: {parsed.scheme!r} "
                "(ожидается redis:// или rediss://; unix-socket не поддерживается)"
            )
        host = parsed.hostname
        if not host:
            raise ValueError(
                "В RESP-URL нет хоста — форма unix-socket не поддерживается "
                "(используйте redis://host:port/db)"
            )
        db_raw = parsed.path.strip("/")
        try:
            db = int(db_raw) if db_raw else 0
        except ValueError as exc:
            raise ValueError(f"Некорректный индекс БД в RESP-URL: {parsed.path!r}") from exc
        return cls(
            host=host,
            port=parsed.port or 6379,
            db=db,
            # FIX(audit7-1): urlparse не декодирует userinfo — «p%40ss» уходило в AUTH как есть.
            password=unquote(parsed.password) if parsed.password is not None else None,
            tls=tls,
            username=unquote(parsed.username) if parsed.username else None,
        )


def encode_command(*args: object) -> bytes:
    """Команда → RESP-массив bulk strings (CRLF-framing, inline не нужно).

    Пайплайны сознательно не поддерживаются: все команды gateway'а —
    request/response под локом.
    """
    parts: list[bytes] = [b"*", str(len(args)).encode(), _CRLF]
    for arg in args:
        raw = arg if isinstance(arg, bytes) else str(arg).encode()
        parts.extend((b"$", str(len(raw)).encode(), _CRLF, raw, _CRLF))
    return b"".join(parts)


MAX_BULK_BYTES = 8 * 1024 * 1024
MAX_ARRAY_ITEMS = 10_000
MAX_REPLY_DEPTH = 8


class RespReader:
    """Чтение RESP-ответов поверх ``asyncio.StreamReader``.

    Framing обеспечивает сам stream (readline/readexactly), поэтому склеенные
    фреймы («два ответа в одном read») разбираются корректно без ручного
    буфера. Обрыв посреди фрейма → ConnectionError; обрезанный bulk →
    IncompleteReadError (подкласс EOFError) — клиент трактует оба как обрыв.
    """

    def __init__(self, stream: asyncio.StreamReader) -> None:
        self._stream = stream

    async def _read_line(self) -> bytes:
        line = await self._stream.readline()
        if not line:
            raise ConnectionError("RESP: соединение закрыто посреди фрейма")
        if line.endswith(_CRLF):
            return line[:-2]
        if line.endswith(b"\n"):  # сервер с голым LF — терпим
            return line[:-1]
        raise ConnectionError("RESP: обрезанный фрейм (нет CRLF перед EOF)")

    async def read_reply(self, _depth: int = 0) -> Any:
        """Один ответ → str | int | float | bytes | None | list.

        FIX(audit2-12): длина bulk и глубина вложенности ограничены —
        недоверенный/скомпрометированный Redis не должен вызывать раздувание
        памяти или переполнение рекурсии.
        """
        if _depth > MAX_REPLY_DEPTH:
            raise ConnectionError("RESP: слишком глубокая вложенность ответа")
        line = await self._read_line()
        kind, rest = line[:1], line[1:]
        if kind == b"+":
            return rest.decode()
        if kind == b"-":
            raise RespError(rest.decode())
        if kind == b":":
            return int(rest)
        if kind == b"$":
            length = int(rest)
            if length < 0:
                return None
            if length > MAX_BULK_BYTES:
                raise ConnectionError(f"RESP: bulk-ответ {length} байт превышает лимит")
            data = await self._stream.readexactly(length + len(_CRLF))
            return data[:length]
        if kind in (b"*", b"~", b">"):
            count = int(rest)
            if count < 0:
                return None
            if count > MAX_ARRAY_ITEMS:
                raise ConnectionError(f"RESP: массив из {count} элементов превышает лимит")
            return [await self.read_reply(_depth + 1) for _ in range(count)]
        if kind == b"_":
            return None
        if kind == b",":
            return float(rest)
        raise NotImplementedError(
            f"RESP: неподдерживаемый тип ответа {kind.decode()!r} "
            "(ожидается + - : $ * или RESP3-lite _ , ~ >)"
        )


class RespClient:
    """Минимальный async-клиент: одно соединение + lock на команду.

    Методы — ровно набор gateway'а: get/set(EX)/delete/incr/expire/ttl/ping/eval
    плюс aclose(). Соединение ленивое: ``from_url`` не открывает сокет до
    первой команды (важно для фабрик и тестов без сети).
    """

    def __init__(
        self, endpoint: RedisEndpoint, *, timeout: float = DEFAULT_TIMEOUT_SECONDS
    ) -> None:
        self._endpoint = endpoint
        self._timeout = max(0.01, timeout)
        self._lock = asyncio.Lock()
        # FIX(audit2-12): потолок ожидания лока — несколько таймаутов команды.
        self._lock_timeout = self._timeout * 3
        self._reader: RespReader | None = None
        self._writer: asyncio.StreamWriter | None = None

    @classmethod
    def from_url(cls, url: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> "RespClient":
        """Фабрика из redis:// / rediss:// URL (connect — ленивый)."""
        return cls(RedisEndpoint.from_url(url), timeout=timeout)

    # --- Соединение ---------------------------------------------------------------

    def _is_open(self) -> bool:
        return self._reader is not None and self._writer is not None

    async def _drop(self) -> None:
        """Закрыть сокет best-effort (идемпотентно)."""
        writer, self._writer = self._writer, None
        self._reader = None
        if writer is not None:
            try:
                writer.close()
            except Exception as exc:  # noqa: BLE001 — закрытие не должно ронять cleanup
                # FIX: S110 — сбой закрытия логируем (debug), не глотаем молча.
                logger.debug("RESP: ошибка при закрытии соединения: %s", exc)

    async def _connect(self) -> None:
        """open_connection + инициализация: AUTH (если пароль) → SELECT db."""
        endpoint = self._endpoint
        ssl_context: ssl.SSLContext | None = ssl.create_default_context() if endpoint.tls else None
        reader, writer = await asyncio.open_connection(
            host=endpoint.host, port=endpoint.port, ssl=ssl_context
        )
        self._reader, self._writer = RespReader(reader), writer
        try:
            if endpoint.password is not None:
                # Аргументы AUTH в лог не попадают — только имя команды.
                # FIX(N11): Redis ACL — двухаргументный AUTH username password,
                # иначе legacy одноаргументный AUTH password.
                if endpoint.username:
                    await self._roundtrip("AUTH", ("AUTH", endpoint.username, endpoint.password))
                else:
                    await self._roundtrip("AUTH", ("AUTH", endpoint.password))
            if endpoint.db != 0:
                await self._roundtrip("SELECT", ("SELECT", endpoint.db))
        except BaseException:
            await self._drop()
            raise

    async def _roundtrip(self, name: str, args: tuple[object, ...]) -> Any:
        """Одна команда поверх открытого соединения (без лока/ретрая)."""
        reader, writer = self._reader, self._writer
        if reader is None or writer is None:  # инвариант _execute
            raise RuntimeError("RESP: соединение не открыто")
        writer.write(encode_command(*args))
        await writer.drain()
        return await reader.read_reply()

    async def _execute(self, name: str, *args: object) -> Any:
        """Команда под локом; reconnect (одна попытка) при обрыве соединения.

        FIX(N5): повтор после обрыва допустим только для идемпотентных чтений
        (GET/TTL/PING) либо если ошибка произошла ДО отправки команды (сбой
        connect). Для записей (INCR/EVAL/SET/DEL/EXPIRE), ушедших в сокет,
        бросаем ConnectionError без повтора — команда могла уже исполниться
        сервером.

        Логируется только имя команды и ключ (args[0]) — значения bulk-стрингов
        и аргументы AUTH не логируются никогда. У EVAL первым args идёт текст
        скрипта: в debug-логе он виден целиком, но это статический код
        лимитера без ключей/значений — утечки нет.
        """
        logger.debug("RESP %s key=%s", name, args[0] if args else "-")
        idempotent_read = name in _IDEMPOTENT_READ_COMMANDS
        # FIX(audit2-12): ожидание лока ограничено — медленная команда не должна
        # подвешивать все остальные (в том числе /ready) бессрочно.
        try:
            async with asyncio.timeout(self._lock_timeout):
                await self._lock.acquire()
        except TimeoutError as exc:
            raise TimeoutError(f"RESP {name}: ожидание соединения превысило таймаут") from exc
        try:
            return await self._execute_locked(name, idempotent_read, args)
        finally:
            self._lock.release()

    async def _execute_locked(
        self, name: str, idempotent_read: bool, args: tuple[object, ...]
    ) -> Any:
        """Тело команды; вызывать только под self._lock."""
        for attempt in (1, 2):
            # FIX(N5): «ушедшей в сокет» команда считается только после
            # успешных write+drain (перед чтением ответа). Сбой connect/write/
            # drain означает, что команда не доставлена целиком → повтор
            # допустим и для записи (обрыв idle-соединения переподключается).
            awaiting_reply = False
            try:
                async with asyncio.timeout(self._timeout):
                    if not self._is_open():
                        await self._connect()
                    reader, writer = self._reader, self._writer
                    if reader is None or writer is None:  # инвариант
                        raise RuntimeError("RESP: соединение не открыто")
                    # FIX: имя команды — первый элемент RESP-массива
                    # (так же формируются AUTH/SELECT в _connect).
                    writer.write(encode_command(name, *args))
                    await writer.drain()
                    awaiting_reply = True
                    return await reader.read_reply()
            except asyncio.CancelledError:
                # FIX(audit2-1): отмена посреди ожидания ответа оставляла бы
                # ответ в сокете, и следующая команда прочитала бы чужой ответ
                # (утечка значений между ключами/пользователями). Соединение
                # сбрасываем всегда, затем пробрасываем отмену дальше.
                await self._drop()
                raise
            except TimeoutError:
                # Таймаут connect/I/O — сбрасываем соединение и пробрасываем
                # без повтора: команда могла уже исполниться на сервере.
                await self._drop()
                raise
            except (ValueError, NotImplementedError, UnicodeDecodeError) as exc:
                # FIX(audit7-2): нарушение протокола RESP (битый кадр, слишком длинная
                # строка) оставляло непрочитанный хвост в сокете — следующая команда
                # получала чужой ответ. Соединение сбрасываем, повтор не делаем.
                await self._drop()
                raise ConnectionError(f"RESP {name}: нарушение протокола ответа") from exc
            except (OSError, EOFError) as exc:
                await self._drop()
                # FIX(N5): повторяем только идемпотентное чтение или если
                # команда ещё не ушла в сокет (сбой connect/write/drain).
                # Запись, по которой ждали ответ (команда могла исполниться),
                # не повторяем — иначе INCR удвоил бы счётчик окна.
                if attempt == 1 and (idempotent_read or not awaiting_reply):
                    logger.debug("RESP %s: переподключение после обрыва", name)
                    continue
                raise ConnectionError(f"RESP {name}: соединение потеряно") from exc
        raise AssertionError("недостижимо: цикл всегда возвращает или бросает")

    # --- Публичные методы (ровно набор gateway'а) -----------------------------------

    async def get(self, key: str) -> bytes | None:
        """GET → bulk string (bytes) или None."""
        reply = await self._execute("GET", key)
        return reply if isinstance(reply, bytes) else None

    async def set(self, key: str, value: str, ex: int | None = None, nx: bool = False) -> bool:
        """SET key value [EX seconds] [NX] → True (+OK), False если NX не сработал.

        FIX(N5): опциональный ``nx=True`` (SET … NX) — атомарное создание ключа
        только если его ещё нет; используется лимитером для гарантии TTL с
        момента создания. Без NX поведение прежнее (возврат True на +OK).
        """
        args: list[object] = [key, value]
        if ex is not None:
            args.extend(("EX", max(1, int(ex))))
        if nx:
            args.append("NX")
        reply = await self._execute("SET", *args)
        # SET без NX → +OK; SET NX при существующем ключе → nil (None).
        return reply is not None

    async def delete(self, key: str) -> int:
        """DEL → число удалённых ключей."""
        return int(await self._execute("DEL", key))

    async def incr(self, key: str) -> int:
        """INCR → новое значение счётчика (RespError, если значение не целое)."""
        return int(await self._execute("INCR", key))

    async def expire(self, key: str, seconds: int) -> bool:
        """EXPIRE → был ли установлен TTL."""
        return bool(await self._execute("EXPIRE", key, seconds))

    async def ttl(self, key: str) -> int:
        """TTL → остаток секунд (-1 без истечения, -2 если ключа нет)."""
        return int(await self._execute("TTL", key))

    async def ping(self) -> bool:
        """PING → True на +PONG (readiness-проба /ready)."""
        reply = await self._execute("PING")
        return reply == "PONG" or reply is True

    async def eval(self, script: str, numkeys: int, *args: object) -> Any:
        """EVAL script numkeys key [key...] [arg ...] → ответ скрипта (обычно int).

        FIX(N5): атомарный Lua-вызов для fixed-window rate limiter'а — INCR и
        условный EXPIRE исполняются на стороне Redis одним сообщением, между
        ними нет точки обрыва соединения. EVAL не входит в
        ``_IDEMPOTENT_READ_COMMANDS``: скрипт с записью после отправки в сокет
        не повторяется (иначе INCR удвоил бы счётчик окна).
        """
        return await self._execute("EVAL", script, numkeys, *args)

    async def aclose(self) -> None:
        """Закрыть соединение (идемпотентно; безопасно в cleanup-стеке)."""
        async with self._lock:
            await self._drop()
