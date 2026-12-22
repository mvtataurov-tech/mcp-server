"""Тесты своего RESP-клиента (шаг D).

1. Юнит-тесты парсера на bytes-фикстурах: все типы ответов, -error,
   bulk=None, составные/вложенные массивы, склеенные фреймы (два ответа в
   одном read), RESP3-lite типы и неизвестный тип → NotImplementedError.
2. Fake Redis server in-process (asyncio.start_server): dict-хранилище +
   TTL-логика для EXPIRE/TTL, INCR с ошибкой на не-целое значение, AUTH/SELECT.
   Прогоняем через него все 7 команд, reconnect после закрытия соединения
   сервером и timeout на «чёрной дыре» (accept без ответа).
3. Опциональный integration-тест против реального Redis: маркер
   ``redis_integration``, skip если не задан REDIS_TEST_URL.
"""

import asyncio
import logging
import math
import os
import time
from collections.abc import AsyncIterator
from typing import Any

import pytest

from mcp_gateway.backends import RedisRateLimiter, RedisTokenCache
from mcp_gateway.resp_client import (
    RedisEndpoint,
    RespClient,
    RespError,
    RespReader,
    encode_command,
)

logger = logging.getLogger(__name__)


# --- Парсер: bytes-фикстуры -----------------------------------------------------------


def _reader(data: bytes) -> RespReader:
    """RespReader поверх StreamReader с предкормленными данными (без transport'а)."""
    stream = asyncio.StreamReader()
    stream.feed_data(data)
    stream.feed_eof()
    return RespReader(stream)


async def test_parse_simple_string() -> None:
    assert await _reader(b"+OK\r\n").read_reply() == "OK"
    assert await _reader(b"+PONG\r\n").read_reply() == "PONG"


async def test_parse_error_raises_resp_error() -> None:
    with pytest.raises(RespError, match="WRONGTYPE"):
        await _reader(b"-WRONGTYPE Operation against a key\r\n").read_reply()


async def test_parse_integer() -> None:
    assert await _reader(b":42\r\n").read_reply() == 42
    assert await _reader(b":-3\r\n").read_reply() == -3


async def test_parse_bulk_and_null_bulk() -> None:
    assert await _reader(b"$5\r\nhello\r\n").read_reply() == b"hello"
    assert await _reader(b"$0\r\n\r\n").read_reply() == b""
    assert await _reader(b"$-1\r\n").read_reply() is None


async def test_parse_array_mixed_and_nested() -> None:
    data = b"*3\r\n$1\r\na\r\n:7\r\n*2\r\n+P\r\n+Q\r\n"
    # FIX: bulk-элементы — bytes по контракту парсера (см. docstring и
    # test_parse_bulk_and_null_bulk); ожидание str "a" было ошибочным.
    assert await _reader(data).read_reply() == [b"a", 7, ["P", "Q"]]


async def test_parse_null_array() -> None:
    assert await _reader(b"*-1\r\n").read_reply() is None


async def test_parse_coalesced_frames() -> None:
    """Два ответа в одном read — framing не должен их смешивать."""
    reader = _reader(b"+PONG\r\n$2\r\nhi\r\n")
    assert await reader.read_reply() == "PONG"
    assert await reader.read_reply() == b"hi"


async def test_parse_resp3_lite_types() -> None:
    reader = _reader(b"_\r\n,3.5\r\n~2\r\n$1\r\nx\r\n$1\r\ny\r\n")
    assert await reader.read_reply() is None  # null
    assert await reader.read_reply() == 3.5  # double
    assert await reader.read_reply() == [b"x", b"y"]  # set


async def test_parse_unknown_type_not_implemented() -> None:
    with pytest.raises(NotImplementedError, match="неподдерживаемый тип"):
        await _reader(b"!100\r\n").read_reply()


async def test_parse_truncated_frame_is_connection_error() -> None:
    """EOF посреди строки → ConnectionError (клиент трактует как обрыв)."""
    # FIX: первый фрейм (+OK) завершён и читается штатно; обрыв — на втором,
    # обрезанном фрейме. Один read_reply не мог бросить исключение.
    reader = _reader(b"+OK\r\n$5\r")
    assert await reader.read_reply() == "OK"
    with pytest.raises(ConnectionError):
        await reader.read_reply()


async def test_encode_command_bulk_framing() -> None:
    assert encode_command("SET", "k", "v") == (b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n")


# --- Парсинг URL ---------------------------------------------------------------------------


def test_endpoint_from_url_defaults() -> None:
    ep = RedisEndpoint.from_url("redis://cache.internal")
    assert (ep.host, ep.port, ep.db, ep.password, ep.tls) == (
        "cache.internal",
        6379,
        0,
        None,
        False,
    )


def test_endpoint_from_url_full() -> None:
    ep = RedisEndpoint.from_url("rediss://:s3cret@cache.internal:1234/2")
    assert (ep.host, ep.port, ep.db, ep.password, ep.tls) == (
        "cache.internal",
        1234,
        2,
        "s3cret",
        True,
    )


def test_endpoint_rejects_unix_socket_and_bad_scheme() -> None:
    with pytest.raises(ValueError, match="схем"):
        RedisEndpoint.from_url("redis+socket:///tmp/redis.sock")
    with pytest.raises(ValueError, match="unix-socket|хоста"):
        RedisEndpoint.from_url("redis:///var/run/redis.sock")


# --- Fake Redis server in-process -------------------------------------------------------------


def _bulk(value: bytes | None) -> bytes:
    if value is None:
        return b"$-1\r\n"
    return b"$%d\r\n%s\r\n" % (len(value), value)


class FakeRedisServer:
    """RESP-сервер на asyncio.start_server: dict + TTL для EXPIRE/TTL.

    Поддерживает ровно команды gateway'а (GET/SET EX/DEL/INCR/EXPIRE/TTL/PING)
    плюс AUTH/SELECT; истечение ключей — ленивое, по monotonic-дедлайну;
    INCR не-целого значения → -ERR (как у настоящего Redis).
    """

    def __init__(self, *, password: str | None = None) -> None:
        self._password = password
        self.store: dict[str, bytes] = {}
        self.expirations: dict[str, float] = {}
        self.authenticated = False
        self.selected_db = 0
        self._writers: list[asyncio.StreamWriter] = []
        self._server: asyncio.Server | None = None

    @property
    def url(self) -> str:
        assert self._server is not None and self._server.sockets
        port = self._server.sockets[0].getsockname()[1]
        auth = f":{self._password}@" if self._password else ""
        return f"redis://{auth}127.0.0.1:{port}/0"

    async def start(self) -> None:
        assert self._server is None
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for writer in list(self._writers):
            writer.close()
        self._writers.clear()

    def close_connections(self) -> None:
        """Обрыв соединения на стороне сервера (тест reconnect)."""
        writers, self._writers = self._writers, []
        for writer in writers:
            try:
                writer.close()
            except Exception as exc:  # noqa: BLE001 — best-effort
                logger.debug("fake-server: ошибка закрытия соединения: %s", exc)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._writers.append(writer)
        try:
            while True:
                command = await self._read_command(reader)
                if command is None:
                    break
                writer.write(self._dispatch(command))
                await writer.drain()
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                self._writers.remove(writer)
            except ValueError:
                pass
            writer.close()

    async def _read_command(self, reader: asyncio.StreamReader) -> list[bytes] | None:
        line = await reader.readline()
        if not line or not line.startswith(b"*"):
            return None  # EOF или inline-команда — закрываем соединение
        count = int(line[1:].strip())
        args: list[bytes] = []
        for _ in range(count):
            header = await reader.readline()
            length = int(header[1:-2])
            payload = await reader.readexactly(length + 2)
            args.append(payload[:length])
        return args

    def _live(self, key: str) -> bool:
        # FIX: отсутствующий ключ считался "живым" (нет дедлайна → True),
        # и TTL отдавал -1 вместо -2 как настоящий Redis; EXPIRE на
        # несуществующем ключе тоже возвращал 1 вместо 0.
        if key not in self.store:
            return False
        deadline = self.expirations.get(key)
        if deadline is not None and time.monotonic() >= deadline:
            self.store.pop(key, None)
            self.expirations.pop(key, None)
            return False
        return True

    def _dispatch(self, args: list[bytes]) -> bytes:
        name = args[0].upper().decode()
        # AUTH-gate: до аутентификации разрешены только AUTH/QUIT.
        if self._password and not self.authenticated and name != "AUTH":
            return b"-NOAUTH Authentication required.\r\n"
        if name == "AUTH":
            self.authenticated = len(args) > 1 and args[1].decode() == self._password
            return b"+OK\r\n" if self.authenticated else b"-ERR invalid password\r\n"
        if name == "SELECT":
            self.selected_db = int(args[1])
            return b"+OK\r\n"
        if name == "PING":
            return b"+PONG\r\n"
        if name == "GET":
            key = args[1].decode()
            return _bulk(self.store.get(key)) if self._live(key) else b"$-1\r\n"
        if name == "SET":
            key, value = args[1].decode(), args[2]
            self.store[key] = value
            self.expirations.pop(key, None)
            upper = [arg.upper() for arg in args[3:]]
            if b"EX" in upper:
                seconds = int(args[3 + upper.index(b"EX") + 1])
                self.expirations[key] = time.monotonic() + seconds
            return b"+OK\r\n"
        if name == "DEL":
            key = args[1].decode()
            self._live(key)
            removed = int(self.store.pop(key, None) is not None)
            self.expirations.pop(key, None)
            return b":%d\r\n" % removed
        if name == "INCR":
            key = args[1].decode()
            raw = self.store.get(key) if self._live(key) else None
            current = 0
            if raw is not None:
                try:
                    current = int(raw)
                except ValueError:
                    return b"-ERR value is not an integer or out of range\r\n"
            current += 1
            self.store[key] = str(current).encode()
            return b":%d\r\n" % current
        if name == "EXPIRE":
            key = args[1].decode()
            if not self._live(key):
                return b":0\r\n"
            self.expirations[key] = time.monotonic() + int(args[2])
            return b":1\r\n"
        if name == "TTL":
            key = args[1].decode()
            if not self._live(key):
                return b":-2\r\n"
            deadline = self.expirations.get(key)
            if deadline is None:
                return b":-1\r\n"
            return b":%d\r\n" % max(1, math.ceil(deadline - time.monotonic()))
        if name == "EVAL":
            # Эмуляция Lua-скрипта лимитера: INCR + EXPIRE при первом инкременте.
            numkeys = int(args[2])
            key = args[3].decode()
            raw = self.store.get(key) if self._live(key) else None
            current = (int(raw) if raw is not None else 0) + 1
            self.store[key] = str(current).encode()
            if current == 1:
                self.expirations[key] = time.monotonic() + int(args[3 + numkeys])
            return b":%d\r\n" % current
        return b"-ERR unknown command\r\n"


@pytest.fixture
async def server() -> AsyncIterator[FakeRedisServer]:
    srv = FakeRedisServer()
    await srv.start()
    yield srv
    await srv.stop()


# --- Команды через fake-сервер -------------------------------------------------------------------


async def test_commands_roundtrip(server: FakeRedisServer) -> None:
    client = RespClient.from_url(server.url)
    try:
        assert await client.ping() is True
        assert await client.get("missing") is None
        assert await client.set("k", "v", ex=100) is True
        assert await client.get("k") == b"v"
        ttl = await client.ttl("k")
        assert 0 < ttl <= 100
        assert await client.expire("k", 50) is True
        assert 0 < await client.ttl("k") <= 50
        assert await client.delete("k") == 1
        assert await client.get("k") is None
    finally:
        await client.aclose()


async def test_ttl_semantics_missing_and_no_expiry(server: FakeRedisServer) -> None:
    client = RespClient.from_url(server.url)
    try:
        assert await client.ttl("no-such-key") == -2  # ключа нет
        await client.set("forever", "v")
        assert await client.ttl("forever") == -1  # без истечения
    finally:
        await client.aclose()


async def test_incr_and_type_error(server: FakeRedisServer) -> None:
    client = RespClient.from_url(server.url)
    try:
        assert await client.incr("counter") == 1
        assert await client.incr("counter") == 2
        await client.set("text", "abc")
        with pytest.raises(RespError, match="not an integer"):
            await client.incr("text")
    finally:
        await client.aclose()


async def test_auth_and_select(server: FakeRedisServer) -> None:
    srv = FakeRedisServer(password="s3cret-fixture")  # пароль фикстуры, не секрет
    await srv.start()
    try:
        base = srv.url.rsplit("/", 1)[0]
        client = RespClient.from_url(f"{base}/2")
        assert await client.ping() is True
        assert srv.authenticated is True  # AUTH ушёл до первой команды
        assert srv.selected_db == 2  # SELECT db при инициализации
    finally:
        await client.aclose()
        await srv.stop()


async def test_reconnect_after_server_drop(server: FakeRedisServer) -> None:
    """Сервер закрыл соединение → идемпотентное чтение переподключается.

    FIX(N5): повтор после обрыва допустим только для идемпотентных чтений
    (GET/TTL/PING) или до отправки команды. Запись, ушедшая в сокет, не
    повторяется (команда могла исполниться) — поэтому reconnect проверяем
    на GET, а no-retry для записи — отдельным тестом.
    """
    client = RespClient.from_url(server.url)
    try:
        assert await client.set("before-drop", "v") is True
        assert await client.ping() is True
        server.close_connections()
        # GET попадает в мёртвый сокет → reconnect + повтор (идемпотентно).
        assert await client.get("before-drop") == b"v"
    finally:
        await client.aclose()


async def test_timeout_blackhole_server() -> None:
    """Сервер принимает, но не отвечает → TimeoutError, соединение сброшено."""
    conns: list[asyncio.StreamWriter] = []

    async def blackhole(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conns.append(writer)  # держим ссылку, иначе GC закроет транспорт
        await asyncio.sleep(30)  # никогда не отвечаем

    srv = await asyncio.start_server(blackhole, "127.0.0.1", 0)
    assert srv.sockets
    port = srv.sockets[0].getsockname()[1]
    client = RespClient.from_url(f"redis://127.0.0.1:{port}/0", timeout=0.3)
    try:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(client.ping(), timeout=5.0)
    finally:
        await client.aclose()
        srv.close()
        for writer in conns:
            writer.close()


async def test_logs_never_contain_bulk_values(
    server: FakeRedisServer, caplog: pytest.LogCaptureFixture
) -> None:
    """Гигиена логов: имя команды и ключ — да; значение (токен в кэше) — нет."""
    client = RespClient.from_url(server.url)
    try:
        with caplog.at_level(logging.DEBUG, logger="mcp_gateway.resp_client"):
            await client.set("mcp-gw:tx:abc", "Bearer svc::secret-token-value", ex=60)
            await client.get("mcp-gw:tx:abc")
    finally:
        await client.aclose()

    assert caplog.text  # логи вообще есть (команда + ключ)
    assert "secret-token-value" not in caplog.text
    assert "mcp-gw:tx:abc" in caplog.text


# --- Опциональный integration-тест против реального Redis ------------------------------------------


# --- FIX(perf-3.2): персистентность соединения и exception-safety --------------
# Проверка по промту 3.2: TCP/TLS на каждый запрос НЕ создаётся (одно ленивое
# персистентное соединение на клиент), операции освобождают lock и сбрасывают
# соединение при сбоях. Пул не нужен — решение зафиксировано в докстринге
# resp_client.py; ниже регрессионные тесты на эти инварианты.


async def test_single_connection_reused_across_commands(
    server: FakeRedisServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    connects = 0
    real_open = asyncio.open_connection

    async def counting_open(*args: Any, **kwargs: Any) -> Any:
        nonlocal connects
        connects += 1
        return await real_open(*args, **kwargs)

    monkeypatch.setattr("mcp_gateway.resp_client.asyncio.open_connection", counting_open)
    client = RespClient.from_url(server.url)
    try:
        for i in range(5):
            assert await client.set(f"k{i}", "v", ex=60) is True
            assert await client.get(f"k{i}") == b"v"
        assert await client.ping() is True
    finally:
        await client.aclose()
    assert connects == 1  # 11 команд — одно TCP-соединение


async def test_resp_error_keeps_connection_and_lock(
    server: FakeRedisServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    connects = 0
    real_open = asyncio.open_connection

    async def counting_open(*args: Any, **kwargs: Any) -> Any:
        nonlocal connects
        connects += 1
        return await real_open(*args, **kwargs)

    monkeypatch.setattr("mcp_gateway.resp_client.asyncio.open_connection", counting_open)
    client = RespClient.from_url(server.url)
    try:
        await client.set("text", "abc")
        with pytest.raises(RespError, match="not an integer"):
            await client.incr("text")
        # Ошибка сервера не рвёт соединение и не оставляет lock захваченным.
        assert not client._lock.locked()
        assert await client.get("text") == b"abc"
        assert await client.ping() is True
    finally:
        await client.aclose()
    assert connects == 1


async def test_write_to_closed_server_no_retry_lock_released() -> None:
    async def closing_handler(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    srv = await asyncio.start_server(closing_handler, "127.0.0.1", 0)
    assert srv.sockets
    port = srv.sockets[0].getsockname()[1]
    client = RespClient.from_url(f"redis://127.0.0.1:{port}/0", timeout=2)
    try:
        with pytest.raises(ConnectionError):
            await client.set("k", "v")  # запись не повторяется (FIX(N5))
        assert not client._lock.locked()
        # Следующая команда не висит на локе и тоже получает ConnectionError.
        with pytest.raises(ConnectionError):
            await client.get("k")
        assert not client._lock.locked()
    finally:
        await client.aclose()
        srv.close()
        await srv.wait_closed()


async def test_cancellation_drops_connection_and_reconnects() -> None:
    connections = 0

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        try:
            if connections == 1:
                await asyncio.sleep(2.0)  # первая попытка будет отменена
                return
            await reader.readexactly(len(encode_command("PING")))
            writer.write(b"+PONG\r\n")
            await writer.drain()
        finally:
            # Python 3.12: wait_closed() ждёт закрытия всех клиентских
            # транспортов — закрываем server-side writer (gh-104344).
            writer.close()

    srv = await asyncio.start_server(handler, "127.0.0.1", 0)
    assert srv.sockets
    port = srv.sockets[0].getsockname()[1]
    client = RespClient.from_url(f"redis://127.0.0.1:{port}/0", timeout=5)
    try:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(client.ping(), timeout=0.1)
        # Отмена сбросила соединение и освободила lock (FIX(audit2-1)).
        assert not client._lock.locked()
        assert await client.ping() is True  # новая попытка — новое соединение
        assert connections == 2
    finally:
        await client.aclose()
        srv.close()
        await srv.wait_closed()


async def test_backends_create_one_client_not_per_request(
    server: FakeRedisServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    created = 0
    real_from_url = RespClient.from_url

    def counting_from_url(url: str, **kwargs: Any) -> RespClient:
        nonlocal created
        created += 1
        return real_from_url(url, **kwargs)

    monkeypatch.setattr("mcp_gateway.backends.RespClient.from_url", counting_from_url)
    cache = RedisTokenCache(server.url)
    limiter = RedisRateLimiter(server.url)
    try:
        for i in range(3):
            await cache.set(f"key{i}", "token-value", ttl_seconds=60)
            assert await cache.get(f"key{i}") == "token-value"
            decision = await limiter.allow("subject", 10, 60.0)
            assert decision.allowed
        # /ready использует тот же экземпляр клиента (FIX(3.3)).
        assert cache.redis_client is cache._client
        assert limiter.redis_client is limiter._client
    finally:
        await cache.aclose()
        await limiter.aclose()
    assert created == 2  # по одному клиенту на бэкенд, не на запрос


# --- Опциональный integration-тест против реального Redis ----------------------


@pytest.mark.redis_integration
async def test_real_redis_roundtrip() -> None:
    """Прогон: REDIS_TEST_URL=redis://host:6379/0 pytest -m redis_integration."""
    url = os.environ.get("REDIS_TEST_URL")
    if not url:
        pytest.skip("REDIS_TEST_URL не задан — реального Redis нет")
    client = RespClient.from_url(url)
    key = "mcp-gw:test:resp-client"
    try:
        assert await client.ping() is True
        assert await client.set(key, "42", ex=60) is True
        assert await client.get(key) == b"42"
        assert 0 < await client.ttl(key) <= 60
        assert await client.delete(key) == 1
        assert await client.get(key) is None
    finally:
        await client.aclose()
