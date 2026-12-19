"""Bounded, best-effort hints for participant mail on a separate Redis channel."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from hashlib import sha256
import logging
import math
from uuid import UUID

from redis.exceptions import RedisError

from aweb.live_authority import elapsed

logger = logging.getLogger(__name__)

MAX_STREAMS = 64
MAX_PENDING = 128
STATUS_MAX_AGE_SECONDS = 2
_REDIS_TIMEOUT = 2
_PING_INTERVAL = 15


def mail_change_scope(team_id: str, actor_id: str, did: str) -> str:
    return sha256(f"{team_id}\0{actor_id}\0{did}".encode()).hexdigest()


@dataclass(frozen=True)
class MailHint:
    scope: str
    message_id: UUID


@dataclass(eq=False)
class MailChangeSubscription:
    pending: asyncio.Queue[UUID | None] = field(
        default_factory=lambda: asyncio.Queue(MAX_PENDING)
    )
    lost: bool = False

    def end(self) -> None:
        self.lost = True
        if self.pending.empty():
            self.pending.put_nowait(None)

    def offer(self, message_id: UUID) -> None:
        if self.lost:
            return
        try:
            self.pending.put_nowait(message_id)
        except asyncio.QueueFull:
            self.end()


class MailChangeReadBudget:
    """Bound live verification work across one process, without caching authority."""

    def __init__(self) -> None:
        self._slots = asyncio.Semaphore(4)
        self._pace = asyncio.Lock()
        self._process_next = 0.0
        self._issuer_next: dict[str, float] = {}
        self._team_next: dict[str, float] = {}

        self._waiting: dict[tuple[str, ...], asyncio.Task] = {}
        self._reads: set[asyncio.Task] = set()

    async def observe(self, key: tuple[str, ...], read):
        # Only jobs present before acquisition can use the same observation.
        # The exact authority/credential key is supplied by the route.
        task = self._waiting.get(key)
        if task is None:
            task = asyncio.create_task(self._observe(key, read))
            self._waiting[key] = task
            self._reads.add(task)
            task.add_done_callback(self._read_finished)
        return await asyncio.shield(task)

    def _read_finished(self, task: asyncio.Task) -> None:
        self._reads.discard(task)
        if not task.cancelled():
            task.exception()

    async def _observe(self, key, read):
        try:
            issuer, team, *_ = key
            async with self.acquire(issuer, team) as began:
                del self._waiting[key]
                async with asyncio.timeout(STATUS_MAX_AGE_SECONDS):
                    return began, await read()
        finally:
            if self._waiting.get(key) is asyncio.current_task():
                del self._waiting[key]

    async def close(self) -> None:
        pending = tuple(self._reads)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    @asynccontextmanager
    async def acquire(self, issuer: str, team: str):
        requested = elapsed()
        took_slot = False
        try:
            async with asyncio.timeout(1):
                await self._slots.acquire()
                took_slot = True
                async with self._pace:
                    now = elapsed()
                    if not math.isfinite(now):
                        raise TimeoutError
                    earliest = max(
                        self._process_next,
                        self._issuer_next.get(issuer, 0.0),
                        self._team_next.get(team, 0.0),
                    )
                    if earliest > now:
                        await asyncio.sleep(earliest - now)
                    began = elapsed()
                    if not 0 <= began - requested <= 1:
                        raise TimeoutError
                    self._issuer_next = {
                        key: until
                        for key, until in self._issuer_next.items()
                        if until > began
                    }
                    self._team_next = {
                        key: until
                        for key, until in self._team_next.items()
                        if until > began
                    }
                    self._process_next = began + 0.25
                    self._issuer_next[issuer] = began + 0.5
                    self._team_next[team] = began + 1
            yield began
        finally:
            if took_slot:
                self._slots.release()


class MailChangeHub:
    """One listener and one publisher per native application, independent of wakes."""

    def __init__(self, redis, origin: str) -> None:
        self._redis = redis
        self.authority = MailChangeReadBudget()
        namespace = sha256(origin.encode()).hexdigest()
        self._channel = f"aweb-participant-mail:{namespace}"
        self._subscribers: dict[str, set[MailChangeSubscription]] = {}
        self._stream_count = 0
        self._listening = False
        self._outgoing: asyncio.Queue[MailHint] = asyncio.Queue(MAX_PENDING)
        self._report_loss = False
        self._tasks: list[asyncio.Task] = []
        self._publish_needed = asyncio.Event()

    def start(self) -> None:
        self._tasks = [
            asyncio.create_task(self._listen(), name="participant-mail-listener"),
            asyncio.create_task(self._publish(), name="participant-mail-publisher"),
        ]

    async def close(self) -> None:
        self._listening = False
        self._end_subscriptions()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        await self.authority.close()

    @contextmanager
    def subscribe(self, scope: str):
        if not self._listening or self._stream_count >= MAX_STREAMS:
            yield None
            return
        subscription = MailChangeSubscription()
        watchers = self._subscribers.setdefault(scope, set())
        watchers.add(subscription)
        self._stream_count += 1
        try:
            yield subscription
        finally:
            watchers.remove(subscription)
            if not watchers:
                del self._subscribers[scope]
            self._stream_count -= 1

    def submit(self, hints: set[MailHint], *, incomplete: bool) -> None:
        if not self._tasks:
            return
        if incomplete:
            self._lost_publication()
        for hint in hints:
            try:
                self._outgoing.put_nowait(hint)
            except asyncio.QueueFull:
                self._lost_publication()
                break
        self._publish_needed.set()

    def _end_subscriptions(self) -> None:
        for watchers in self._subscribers.values():
            for subscription in watchers:
                subscription.end()

    def _lost_publication(self) -> None:
        self._report_loss = True
        self._end_subscriptions()

    async def _publish(self) -> None:
        while True:
            await self._publish_needed.wait()
            self._publish_needed.clear()
            while self._report_loss or not self._outgoing.empty():
                try:
                    async with asyncio.timeout(_REDIS_TIMEOUT):
                        if self._report_loss:
                            self._report_loss = False
                            await self._redis.publish(self._channel, "lost")
                        else:
                            hint = self._outgoing.get_nowait()
                            await self._redis.publish(
                                self._channel, f"{hint.scope}:{hint.message_id}"
                            )
                except (RedisError, OSError, TimeoutError):
                    self._lost_publication()
                    logger.warning("Participant mail publication lost", exc_info=True)
                    await asyncio.sleep(1)

    async def _listen(self) -> None:
        while True:
            try:
                async with self._redis.pubsub() as pubsub:
                    async with asyncio.timeout(_REDIS_TIMEOUT):
                        await pubsub.subscribe(self._channel)
                        while True:
                            frame = await pubsub.get_message(timeout=0.1)
                            if frame and frame["type"] == "subscribe":
                                break
                    self._listening = True
                    await self._receive(pubsub)
            except (RedisError, OSError, TimeoutError):
                logger.warning(
                    "Participant mail subscriber disconnected", exc_info=True
                )
            finally:
                self._listening = False
                self._end_subscriptions()
            await asyncio.sleep(1)

    async def _receive(self, pubsub) -> None:
        loop = asyncio.get_running_loop()
        last_ping = loop.time()
        awaiting_pong = False
        while True:
            async with asyncio.timeout(_REDIS_TIMEOUT):
                frame = await pubsub.get_message(timeout=1)
            if frame:
                if frame["type"] == "message":
                    self._dispatch(frame["data"])
                elif frame["type"] == "pong":
                    awaiting_pong = False
                else:
                    # redis-py can resubscribe on reconnect. The old generation
                    # has lost observation even if that reconnect succeeded.
                    return
            now = loop.time()
            if awaiting_pong and now - last_ping >= _REDIS_TIMEOUT:
                return
            if not awaiting_pong and now - last_ping >= _PING_INTERVAL:
                async with asyncio.timeout(_REDIS_TIMEOUT):
                    await pubsub.ping()
                last_ping = now
                awaiting_pong = True

    def _dispatch(self, data: bytes | str) -> None:
        if isinstance(data, bytes):
            data = data.decode("ascii", errors="replace")
        if data == "lost":
            self._end_subscriptions()
            return
        scope, _, message = data.partition(":")
        watchers = self._subscribers.get(scope)
        if not watchers:
            return
        try:
            message_id = UUID(message)
        except ValueError:
            self._end_subscriptions()
            return
        for subscription in watchers:
            subscription.offer(message_id)


@dataclass
class _Capture:
    hints: set[MailHint] = field(default_factory=set)
    incomplete: bool = False


_capture: ContextVar[_Capture | None] = ContextVar("mail_change_capture", default=None)


def record_mail_change(
    message_id: UUID,
    team_id: str | None,
    *,
    sender: tuple[str | None, str],
    recipient: tuple[str | None, str],
) -> None:
    """Capture immutable row routing, with no network or database work."""
    capture = _capture.get()
    if capture is None or team_id is None:
        return
    for actor_id, did in (sender, recipient):
        if not actor_id:
            continue
        if len(capture.hints) >= MAX_PENDING:
            capture.incomplete = True
            return
        capture.hints.add(
            MailHint(mail_change_scope(team_id, actor_id, did), message_id)
        )


class MailChangeCaptureMiddleware:
    """Hand off candidates only after the serving operation's transaction has ended."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        app = scope.get("app")
        hub = getattr(app.state, "mail_change_hub", None) if app else None
        if scope["type"] != "http" or scope["method"] != "POST" or hub is None:
            await self.app(scope, receive, send)
            return
        capture = _Capture()
        token = _capture.set(capture)
        try:
            await self.app(scope, receive, send)
        finally:
            _capture.reset(token)
            # The handler can raise after commit. An eventual hint needs an
            # exact committed-row check, so rollback cannot produce a frame.
            if capture.hints or capture.incomplete:
                hub.submit(capture.hints, incomplete=capture.incomplete)
