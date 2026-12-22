"""Circuit breaker + retry с экспоненциальным backoff (кастомный слой).

Применяются к обмену токенами и вызовам downstream-сервисов:
  * CircuitBreaker — не долбит IdP/сервис, когда тот уже падает
    (closed → open после N ошибок подряд; half-open probe через recovery_timeout);
  * retry_async — повторяет только транспортные ошибки (не HTTP 4xx/5xx);
  * CircuitBreakerRegistry — агрегация состояний всех breaker'ов процесса для
    readiness-пробы /ready (FIX(S3)): open-сервис, который не восстанавливается,
    выводит pod из балансировки Kubernetes (503), пока downstream жив.

State breaker'а — in-process: на несколько реплик допустимо расхождение
(каждая реплика independently открывает свой breaker), это не требует Redis.
"""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import TypeVar

import httpx

logger = logging.getLogger(__name__)

T = TypeVar("T")


class CircuitOpenError(RuntimeError):
    """Breaker открыт — вызов не отправлялся."""

    def __init__(self, name: str, retry_after: float) -> None:
        super().__init__(f"Circuit breaker '{name}' открыт; probe через ~{retry_after:.0f}s")
        self.name = name
        self.retry_after = retry_after


def counts_as_downstream_failure(exc: BaseException) -> bool:
    """Считать ли исключение отказом downstream/IdP (FIX(S1)).

    Клиентские ошибки (HTTP 4xx, кроме 429 и 408) — это проблема конкретного
    запроса или токена пользователя (например, ``invalid_grant`` для просроченного
    subject-токена), а не недоступность сервиса. Если их учитывать, пять плохих
    токенов открывают breaker для ВСЕХ пользователей. Определение duck-typing'ом
    (атрибут ``status_code`` или ``response.status_code``), чтобы не импортировать
    token_exchange и не получить циклическую зависимость.
    """
    if isinstance(exc, CircuitOpenError):
        return False
    status = getattr(exc, "status_code", None)
    if not isinstance(status, int):
        response = getattr(exc, "response", None)
        status = getattr(response, "status_code", None)
    return not (isinstance(status, int) and 400 <= status < 500 and status not in (408, 429))


class CircuitBreaker:
    """Три состояния: closed → open (порог ошибок) → half_open (probe).

    Thundering herd в half_open: переход open → half_open и захват probe-флага
    атомарны под ``asyncio.Lock`` (по смыслу — CAS: состояние меняется вместе
    с меткой «probe запущен»). Ровно один запрос проходит как probe; остальные
    параллельные получают CircuitOpenError, пока probe не завершится.

    FIX(cancelled-probe): сброс _probe_in_flight гарантирован try/finally —
    отмена probe-задачи (shutdown/timeout вызывающего), даже доставленная на
    ``await self._lock`` внутри except-обработчика, не оставляет флаг залипшим:
    breaker в half_open не вечно отдаёт CircuitOpenError без попыток восстановления.
    """

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        name: str = "service",
        is_failure: Callable[[BaseException], bool] = counts_as_downstream_failure,
    ) -> None:
        # FIX(S1): предикат «исключение = отказ downstream»; по умолчанию 4xx
        # (кроме 408/429) не считаются. Можно передать ``lambda _: True``.
        self._is_failure = is_failure
        self._failure_threshold = max(1, failure_threshold)
        self._recovery_timeout = recovery_timeout
        self.name = name
        self._state = "closed"
        self._failures = 0
        self._opened_at = 0.0
        # FIX: race condition — проверка состояния и переходы open → half_open /
        # half_open → open теперь атомарны под asyncio.Lock; в half_open
        # пропускается ровно один probe (_probe_in_flight), остальные запросы
        # получают CircuitOpenError вместо лавины параллельных проб на упавший
        # downstream.
        self._lock = asyncio.Lock()
        self._probe_in_flight = False
        # FIX(audit4-6): статусы HTTP-ответа, считающиеся отказом (для guarded_response).
        self.failure_statuses: frozenset[int] = DEFAULT_FAILURE_STATUSES

    @property
    def state(self) -> str:
        return self._state

    async def call(self, fn: Callable[[], Awaitable[T]]) -> T:
        is_probe = False
        async with self._lock:  # FIX: атомарная проверка состояния + переход
            now = time.monotonic()
            if self._state == "open":
                elapsed = now - self._opened_at
                if elapsed < self._recovery_timeout:
                    raise CircuitOpenError(self.name, self._recovery_timeout - elapsed)
                self._state = "half_open"
                logger.info("Circuit breaker '%s': half_open probe", self.name)
            if self._state == "half_open":
                # FIX: в half_open разрешён ровно один одновременный probe;
                # остальные параллельные запросы получают CircuitOpenError,
                # пока probe не даст ответ.
                if self._probe_in_flight:
                    raise CircuitOpenError(self.name, self._recovery_timeout)
                self._probe_in_flight = True
                is_probe = True

        try:
            result = await fn()
        except BaseException as exc:
            async with self._lock:  # FIX: учёт результата тоже атомарен
                # FIX(thundering herd): флаг снимает ТОЛЬКО сам probe. Без этой
                # проверки «поздний» запрос, зашедший в closed до перехода
                # breaker'а в half_open, снял бы чужой probe-флаг — и следующие
                # параллельные вызовы запустили бы лавину проб на упавший
                # downstream.
                if is_probe:
                    self._probe_in_flight = False
                # FIX(cancelled-probe/2.2): CancelledError — BaseException, не
                # Exception: отмена probe-задачи (shutdown/timeout вызывающего)
                # не является отказом downstream и НЕ увеличивает _failures —
                # иначе отмена во время drain роняла бы breaker обратно в open.
                # Флаг уже снят выше; CancelledError пробрасывается дальше
                # (raise внизу обработчика): breaker остаётся в half_open, и
                # следующий вызов снова станет probe'ом — флаг не зависает.
                if isinstance(exc, asyncio.CancelledError):
                    logger.debug(
                        "Circuit breaker '%s': probe отменён вызывающим — не отказ", self.name
                    )
                elif isinstance(exc, Exception) and not self._is_failure(exc):
                    # FIX(S1): клиентская ошибка (4xx) — не отказ downstream; для
                    # probe это означает, что сервис ответил, значит он жив.
                    if self._state == "half_open":
                        self._state = "closed"
                        self._failures = 0
                        logger.info("Circuit breaker '%s' → closed (client error)", self.name)
                elif isinstance(exc, Exception):
                    self._failures += 1
                    if self._state == "half_open" or self._failures >= self._failure_threshold:
                        self._state = "open"
                        self._opened_at = time.monotonic()
                        logger.warning(
                            "Circuit breaker '%s' → open (failures=%d)", self.name, self._failures
                        )
            raise
        else:
            async with self._lock:  # FIX: сброс состояния тоже атомарен
                if is_probe:
                    self._probe_in_flight = False
                if self._state != "closed":
                    logger.info("Circuit breaker '%s' → closed", self.name)
                self._state = "closed"
                self._failures = 0
            return result
        finally:
            # FIX(cancelled-probe/finally): гарантия сброса probe-флага. Отмена,
            # доставленная на `await self._lock` ВНУТРИ except/else-обработчика
            # (зазор между выходом из try и сбросом _probe_in_flight), прерывала
            # сам обработчик — флаг залипал навсегда, и breaker в half_open вечно
            # отдавал CircuitOpenError даже после восстановления downstream.
            # В нормальных ветках флаг уже снят — здесь это no-op. shield:
            # повторная отмена во время захвата лока не прерывает сброс (он
            # завершится фоновой задачей _release_probe).
            if is_probe and self._probe_in_flight:
                await asyncio.shield(self._release_probe())

    async def _release_probe(self) -> None:
        """Снять probe-флаг под локом (идемпотентно; страховка finally в call())."""
        async with self._lock:
            self._probe_in_flight = False

    def _on_failure(self) -> None:  # pragma: no cover — запасной хук для тестов
        self._failures += 1


class _ServerErrorResponse(Exception):
    """Внутренний сигнал: downstream ответил 5xx (учитывается breaker'ом как отказ)."""

    def __init__(self, response: httpx.Response) -> None:
        super().__init__(f"downstream HTTP {response.status_code}")
        self.response = response
        self.status_code = response.status_code


# FIX(audit3-2/audit4-6): какие ответы считаются отказом downstream. По умолчанию —
# 502/503/504; 500 — чаще ошибка конкретного запроса. Набор хранится на breaker'е
# (его выставляет реестр при register), а не в глобальной переменной модуля.
DEFAULT_FAILURE_STATUSES: frozenset[int] = frozenset({502, 503, 504})
ALL_5XX_FAILURE_STATUSES: frozenset[int] = frozenset(range(500, 600))


async def guarded_response(
    breaker: "CircuitBreaker", fn: Callable[[], Awaitable[httpx.Response]]
) -> httpx.Response:
    """Выполнить HTTP-вызов под breaker'ом сервиса (FIX(audit2-3)).

    Отказом считаются исключения транспорта/таймауты и ответы 502/503/504
    (все 5xx — при count_500, 429 — при count_429); прочие 4xx (400/401/403/404…)
    — признак живого сервиса и счётчик сбоев НЕ инкрементируют (FIX(bug-2.2):
    один некорректный запрос пользователя не открывает breaker для всех).
    Ответ 5xx возвращается вызывающему как обычный ``httpx.Response`` (контракт
    вызова не меняется), но breaker его учитывает; при открытом breaker
    выбрасывается CircuitOpenError.
    """

    async def _inner() -> httpx.Response:
        response = await fn()
        if response.status_code in breaker.failure_statuses:
            raise _ServerErrorResponse(response)
        return response

    try:
        return await breaker.call(_inner)
    except _ServerErrorResponse as exc:
        return exc.response


class BreakerAsyncClient(httpx.AsyncClient):
    """httpx.AsyncClient, чей ``send`` идёт через breaker сервиса (FIX(audit2-3)).

    Покрывает и fastmcp-инструменты (from_openapi), и invoke_operation, так как
    оба используют один клиент. ``breaker=None`` — поведение обычного клиента.
    """

    def __init__(
        self,
        *args: object,
        breaker: "CircuitBreaker | None" = None,
        max_response_bytes: int | None = None,
        **kwargs: object,
    ):
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self._service_breaker = breaker
        # FIX(audit2-7): потолок размера тела для нестримовых запросов (fastmcp
        # from_openapi читает ответ целиком): больше лимита → 413 с JSON-ошибкой.
        self._max_response_bytes = max_response_bytes

    async def _send_limited(self, request: httpx.Request, **kwargs: object) -> httpx.Response:
        limit = self._max_response_bytes
        if limit is None or kwargs.get("stream"):
            return await super().send(request, **kwargs)  # type: ignore[arg-type]
        kwargs["stream"] = True
        response = await super().send(request, **kwargs)  # type: ignore[arg-type]
        try:
            chunks: list[bytes] = []
            total = 0
            async for chunk in response.aiter_bytes():
                chunks.append(chunk)
                total += len(chunk)
                if total > limit:
                    break
        finally:
            await response.aclose()
        if total > limit:
            return httpx.Response(
                413,
                json={
                    "error": "response_too_large",
                    "message": f"Ответ сервиса больше {limit} байт; уточните запрос.",
                },
                request=request,
            )
        headers = [
            (k, v)
            for k, v in response.headers.multi_items()
            if k.lower() not in {"content-encoding", "content-length", "transfer-encoding"}
        ]
        return httpx.Response(
            response.status_code, headers=headers, content=b"".join(chunks), request=request
        )

    async def send(self, request: httpx.Request, **kwargs: object) -> httpx.Response:
        breaker = self._service_breaker
        if breaker is None:
            return await self._send_limited(request, **kwargs)

        async def _do() -> httpx.Response:
            return await self._send_limited(request, **kwargs)

        return await guarded_response(breaker, _do)


class CircuitBreakerRegistry:
    """Реестр breaker'ов процесса для агрегации состояния в /ready.

    FIX(S3): readiness раньше знал только про спеку/JWKS/Redis — состояние
    downstream-сервисов было видно лишь в gauge circuit_breaker метрик. Теперь
    ``create_app`` регистрирует здесь все breaker'ы (per-service, legacy,
    billing-executor), а health-router спрашивает реестр: любой breaker в
    состоянии ``open`` → /ready отдаёт 503 Service Unavailable, и Kubernetes
    выводит pod из балансировки, направляя трафик на здоровые реплики.

    Семантика состояний для readiness:
      * ``closed`` — сервис считается здоровым;
      * ``half_open`` — идёт probe-восстановление, отказом НЕ считаем (иначе
        один неудачный probe ронял бы readiness на весь recovery_timeout,
        хотя breaker штатно пробует восстановиться);
      * ``open`` — порог ошибок исчерпан и probe ещё не подтвердил
        восстановление → not ready.

    Loop-safety: ``register`` вызывается на старте (сборка приложения в одном
    event loop до начала serving), чтение — из coroutine /ready; внутри нет
    await-точек, поэтому гонки между параллельными запросами невозможны.
    Дубликаты имён допустимы (например, breaker смонтированного сервиса и его
    же DownstreamExecutor'а) — ``open_breakers`` дедуплицирует имена.
    """

    def __init__(self, *, count_500: bool = False, count_429: bool = False) -> None:
        self._breakers: list[CircuitBreaker] = []
        # FIX(audit4-6): политика статусов-отказов для всех HTTP-breaker'ов реестра.
        # FIX(bug-2.2): 4xx по умолчанию не отказы; 429 — opt-in (MCP_CB_COUNT_429),
        # по аналогии с count_500.
        base = ALL_5XX_FAILURE_STATUSES if count_500 else DEFAULT_FAILURE_STATUSES
        self.failure_statuses = (base | frozenset({429})) if count_429 else base

    def register(self, breaker: CircuitBreaker) -> None:
        """Добавить breaker под наблюдение readiness-пробы.

        Args:
            breaker: Экземпляр ``CircuitBreaker``, созданный при сборке
                приложения (per-service / legacy / executor).
        """
        breaker.failure_statuses = self.failure_statuses
        self._breakers.append(breaker)

    def states(self) -> dict[str, str]:
        """Снимок ``name → state`` всех зарегистрированных breaker'ов.

        При дублях имён побеждает последний зарегистрированный (см. докстринг
        класса: open_breakers дедуплицирует имена, states — нет).
        """
        return {breaker.name: breaker.state for breaker in self._breakers}

    def open_breakers(self) -> list[str]:
        """Имена breaker'ов в состоянии ``open`` (порядок регистрации, без дублей)."""
        names: list[str] = []
        seen: set[str] = set()
        for breaker in self._breakers:
            if breaker.state == "open" and breaker.name not in seen:
                seen.add(breaker.name)
                names.append(breaker.name)
        return names


def _is_retryable(exc: BaseException, retry_on: tuple[type[BaseException], ...]) -> bool:
    return isinstance(exc, retry_on)


async def retry_async(
    fn: Callable[[], Awaitable[T]],
    *,
    attempts: int = 2,
    base_delay: float = 0.5,
    retry_on: tuple[type[BaseException], ...] = (httpx.TransportError,),
) -> T:
    """Повторяет ``fn`` до ``attempts`` раз с экспоненциальной задержкой.

    Повторяются только ошибки из ``retry_on`` (по умолчанию — транспортные
    httpx); прикладные 4xx/5xx и TokenExchangeError всплывают сразу.
    """
    # FIX: attempts < 0 → range(attempts + 1) пуст, fn не вызывался и падало
    # на assert last; нормализуем до 0 (минимум один вызов fn без повторов).
    attempts = max(0, attempts)
    last: BaseException | None = None
    for attempt in range(attempts + 1):
        try:
            return await fn()
        except Exception as exc:
            if not _is_retryable(exc, retry_on):
                raise
            last = exc
            if attempt < attempts:
                delay = base_delay * (2**attempt)
                logger.debug(
                    "retry_async: попытка %d/%d, sleep %.1fs", attempt + 1, attempts, delay
                )
                await asyncio.sleep(delay)
    if last is None:  # недостижимо при attempts >= 0
        raise RuntimeError("retry: нет результата")
    raise last
