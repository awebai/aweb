"""Agent stream wakes: published by writers after commit, read by agent event streams.

A wake carries no content. It names a key and the kinds of state that may have
changed under it; the stream recomputes those kinds from Postgres, which stays
the only source of truth. Each key is the predicate the stream's snapshot
query filters on:

- ``did:{did}``: mail and chat addressed to an identity DID;
- ``agent:{agent_id}``: control signals and app events for one agent;
- ``machine:{did_aw}``: acts for one computer from its owner. It wakes that
  computer's held call (``aweb.held_call``), not a stream.

Writers record wakes with ``record_agent_wake`` inside an ``agent_wake_scope``
opened by the owner of the outermost transaction. The scope hands them to the
publisher when it exits, after that transaction ended, so a stream is never
woken before the row it must read is visible.

The publisher bumps a counter per key and kind (``agent-mark:{kind}:{key}``)
and publishes on
``agent-wake:{key}`` in one pipeline, from its own task, so a Redis fault never
fails or delays the write. A failed publication is retried with backoff until
Redis accepts it. Streams compare the counters on their slow reconcile, which
recovers a wake lost while their subscriber was disconnected.

The hub's subscriber also reads the live draft channels (``aweb.message_draft``).
A draft is not a wake: it carries the text of a mail that is not sent yet, it is
never counted, and a stream that misses one recovers nothing.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import Generator, Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field

from aweb.application_state import native_application_state
from aweb.message_draft import DraftBuffer, draft_channel, is_draft_channel
from aweb.reconnect import ReconnectBackoff

logger = logging.getLogger(__name__)

WAKE_MARK_TTL_SECONDS = 24 * 60 * 60
PUBLISH_RETRY_INITIAL_SECONDS = 1.0
PUBLISH_RETRY_MAX_SECONDS = 5.0
SHUTDOWN_FLUSH_SECONDS = 2.0
SUBSCRIBE_CONFIRM_TIMEOUT_SECONDS = 2.0
HUB_READ_TIMEOUT_SECONDS = 0.05
HUB_PING_INTERVAL_SECONDS = 15.0
HUB_RECONNECT_MAX_SECONDS = 5.0

WAKE_KINDS = frozenset({"mail", "chat", "control", "app", "act"})
_KINDS_BY_KEY_TYPE = {
    "did": ("mail", "chat"),
    "agent": ("control", "app"),
    "machine": ("act",),
}


def did_wake_key(did: str) -> str:
    """Name the canonical identity wake stream without resolving authority."""
    return f"did:{did}"


def agent_wake_key(agent_id: str) -> str:
    """Name the local actor wake stream for the given agent ID."""
    return f"agent:{agent_id}"


def machine_wake_key(did_aw: str) -> str:
    """Name what waits for one computer."""
    return f"machine:{did_aw}"


def wake_kinds_for_key(key: str) -> tuple[str, ...]:
    """The kinds of state a key can wake, in snapshot order."""
    return _KINDS_BY_KEY_TYPE.get(key.split(":", 1)[0], ())


def wake_channel(key: str) -> str:
    """Map a wake key to its Redis subscription channel."""
    return f"agent-wake:{key}"


def wake_mark(key: str, kind: str) -> str:
    """Name the Redis key holding a persisted wake marker."""
    return f"agent-mark:{kind}:{key}"


def _merge(into: dict[str, set[str]], wakes: Mapping[str, Iterable[str]]) -> None:
    for key, kinds in wakes.items():
        into.setdefault(key, set()).update(kinds)


def _merge_sequences(into: dict[tuple[str, str], int], sequences) -> None:
    for key_kind, seq in sequences.items():
        into[key_kind] = max(into.get(key_kind, 0), seq)


@dataclass
class _WakeScope:
    wakes: dict[str, set[str]] = field(default_factory=dict)
    sequences: dict[tuple[str, str], int] = field(default_factory=dict)


_current_scope: ContextVar[_WakeScope | None] = ContextVar(
    "agent_wake_scope", default=None
)


def record_agent_wake(key: str, kind: str) -> None:
    """Record that state under ``key`` changed, for publication after commit."""
    if kind not in WAKE_KINDS:
        raise ValueError(f"Unknown agent wake kind: {kind}")
    if not key:
        return
    scope = _current_scope.get()
    if scope is None:
        logger.warning(
            "Agent wake %s (%s) recorded outside a wake scope; it is not published",
            key,
            kind,
        )
        return
    scope.wakes.setdefault(key, set()).add(kind)


def record_did_wakes(dids: Iterable[str], kind: str) -> None:
    """Record a wake for each DID of one identity."""
    for did in dict.fromkeys(did for did in dids if did):
        record_agent_wake(did_wake_key(did), kind)


def record_sequence_wakes(rows) -> None:
    scope = _current_scope.get()
    if scope is not None:
        for row in rows:
            _merge_sequences(
                scope.sequences,
                {
                    (row["recipient_key"], row["kind"]): row["seq"],
                },
            )


@contextlib.contextmanager
def agent_wake_scope(publisher: AgentWakePublisher | None) -> Generator[None]:
    """Collect wakes recorded inside; hand them to the publisher when it exits.

    Open it around the outermost transaction. A nested scope records into the
    outermost one, so wakes are published once, after the outermost
    transaction ended. They are published on every exit, an exception
    included: the write may have committed before the failure, and a wake for
    a write that rolled back costs only one snapshot. Without a publisher (no
    Redis) the wakes are dropped and streams rely on their reconcile.
    """
    if _current_scope.get() is not None:
        yield
        return
    scope = _WakeScope()
    token = _current_scope.set(scope)
    try:
        yield
    except BaseException:
        # A nested mutation may have rolled back. A legacy wake is harmless,
        # but this exit cannot attest a durable sequence.
        scope.sequences.clear()
        raise
    finally:
        _current_scope.reset(token)
        if publisher is not None:
            if scope.sequences:
                publisher.submit(scope.wakes, sequences=scope.sequences)
            elif scope.wakes:
                publisher.submit(scope.wakes)


def agent_wake_publisher(state) -> AgentWakePublisher | None:
    """The process's publisher on an application state, if it runs one."""

    state = native_application_state(state)
    return getattr(state, "agent_wake_publisher", None)


class AgentWakePublisher:
    """Publishes wakes from one task per process, retrying until Redis accepts them.

    The task runs only while wakes are pending.
    """

    def __init__(self, redis) -> None:
        self._redis = redis
        self._pending: dict[str, set[str]] = {}
        self._sequences: dict[tuple[str, str], int] = {}
        self._task: asyncio.Task | None = None

    def submit(self, wakes: Mapping[str, Iterable[str]], *, sequences=None) -> None:
        """Queue a committed mutation wake for publication by this serving process."""
        _merge(self._pending, wakes)
        if sequences:
            _merge_sequences(self._sequences, sequences)
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run(), name="agent-wake-publisher")

    async def close(self) -> None:
        """Stop, first publishing what is still pending, within a bound.

        A deploy or restart is the common way a writer process ends; its
        pending wakes are sent once, for at most SHUTDOWN_FLUSH_SECONDS.
        """
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        if not self._pending and not self._sequences:
            return
        pending, self._pending = self._pending, {}
        sequences, self._sequences = self._sequences, {}
        try:
            await asyncio.wait_for(
                send_agent_wakes(self._redis, pending, sequences=sequences),
                SHUTDOWN_FLUSH_SECONDS,
            )
        except Exception:
            logger.warning(
                "%d agent wake keys unpublished at shutdown; their streams see the "
                "change when they reopen or read",
                len(pending),
                exc_info=True,
            )

    async def _run(self) -> None:
        """Send until nothing is pending, then end; submit starts it again."""
        delay = PUBLISH_RETRY_INITIAL_SECONDS
        while self._pending or self._sequences:
            batch, self._pending = self._pending, {}
            sequences, self._sequences = self._sequences, {}
            try:
                await send_agent_wakes(self._redis, batch, sequences=sequences)
            except asyncio.CancelledError:
                _merge(self._pending, batch)
                _merge_sequences(self._sequences, sequences)
                raise
            except Exception:
                _merge(self._pending, batch)
                _merge_sequences(self._sequences, sequences)
                logger.warning(
                    "Agent wake publication failed; retrying in %.0f s (%d keys pending)",
                    delay,
                    len(self._pending),
                    exc_info=True,
                )
                await asyncio.sleep(delay)
                delay = min(delay * 2, PUBLISH_RETRY_MAX_SECONDS)
                continue
            delay = PUBLISH_RETRY_INITIAL_SECONDS


async def send_agent_wakes(
    redis, wakes: Mapping[str, Iterable[str]], *, sequences=None
) -> None:
    """Count and publish wakes in one pipeline; raises when Redis does not take them.

    For callers that already run after commit with their own retry, such as a
    durable outbox. Request paths use a scope and the publisher instead.
    """
    pipe = redis.pipeline(transaction=False)
    changes: dict[str, list[dict[str, str | int]]] = {}
    for (key, kind), seq in (sequences or {}).items():
        changes.setdefault(key, []).append(
            {"recipient_key": key, "kind": kind, "seq": seq}
        )
    for key in dict.fromkeys((*wakes, *changes)):
        kinds = sorted(set(wakes.get(key, ())))
        for kind in kinds:
            pipe.incr(wake_mark(key, kind))
            pipe.expire(wake_mark(key, kind), WAKE_MARK_TTL_SECONDS)
        payload = {"kinds": kinds}
        if key in changes:
            payload["changes"] = changes[key]
        pipe.publish(wake_channel(key), json.dumps(payload))
    await pipe.execute()


async def read_wake_marks(
    redis, keys: Iterable[str]
) -> dict[tuple[str, str], str | None]:
    """Return the change counter of every (key, kind) the keys can wake.

    One MGET. A missing counter reads as None; callers compare by inequality,
    so an expired or flushed counter can only cause an extra snapshot.
    """
    marks = [
        (key, kind) for key in dict.fromkeys(keys) for kind in wake_kinds_for_key(key)
    ]
    if not marks:
        return {}
    values = await redis.mget([wake_mark(key, kind) for key, kind in marks])
    return {
        mark: (value.decode() if isinstance(value, bytes) else value)
        for mark, value in zip(marks, values, strict=True)
    }


@dataclass(frozen=True)
class AgentWakeBatch:
    kinds: frozenset[str]
    resync: bool
    drafts: tuple[dict, ...] = ()


class AgentWakeSubscription:
    """One stream's view of the hub: the kinds woken since it last took them.

    ``draft_keys`` are the keys whose live drafts the stream also reads.
    """

    def __init__(
        self, keys: Iterable[str], draft_keys: Iterable[str] = (), *, sequenced=False
    ) -> None:
        self.keys = tuple(dict.fromkeys(keys))
        self.draft_keys = tuple(dict.fromkeys(draft_keys))
        self.sequenced = sequenced
        self._kinds: set[str] = set()
        self._resync = False
        self._drafts = DraftBuffer()
        self._event = asyncio.Event()

    def _notify(self, kinds: Iterable[str]) -> None:
        self._kinds.update(kinds)
        self._event.set()

    def _notify_resync(self) -> None:
        self._resync = True
        self._event.set()

    def _notify_draft(self, data: str) -> None:
        if self._drafts.add(data):
            self._event.set()

    async def wait(self) -> None:
        """Wait for a wake without consuming the accumulated reasons."""
        await self._event.wait()

    def take(self) -> AgentWakeBatch:
        """Consume the reasons accumulated since the previous read."""
        batch = AgentWakeBatch(
            kinds=frozenset(self._kinds),
            resync=self._resync,
            drafts=self._drafts.take(),
        )
        self._kinds.clear()
        self._resync = False
        self._event.clear()
        return batch


class AgentWakeHub:
    """One Redis subscriber per process, shared by every agent event stream.

    Channels are reference-counted across streams. Only the reader task touches
    the PubSub connection; subscribe and unsubscribe requests are queued to it.
    After the connection is lost the reader reconnects, resubscribes every
    channel and then asks every stream to resync from Postgres.
    """

    def __init__(self, redis) -> None:
        self._redis = redis
        self._subscriptions: dict[str, set[AgentWakeSubscription]] = {}
        self._confirmed: set[str] = set()
        self._waiters: dict[str, list[asyncio.Future]] = {}
        self._requests: asyncio.Queue[tuple[str, list[str]]] = asyncio.Queue()
        self._task: asyncio.Task | None = None

    @property
    def is_running(self) -> bool:
        """Whether this resource has an active serving task."""
        return self._task is not None and not self._task.done()

    async def start(self) -> None:
        """Start the native subscriber once; repeated starts reuse the running task."""
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="agent-wake-hub")

    async def close(self) -> None:
        """Stop this native resource and release only the resources it owns."""
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    @contextlib.asynccontextmanager
    async def subscribe(
        self, keys: Iterable[str], draft_keys: Iterable[str] = (), *, sequenced=False
    ):
        """Subscribe a stream to ``keys``; returns once the channels are live.

        If Redis does not confirm within a bound the stream proceeds anyway:
        the reader subscribes when Redis returns and then asks it to resync.
        ``draft_keys`` adds the live draft channels of those keys.
        """
        subscription = AgentWakeSubscription(keys, draft_keys, sequenced=sequenced)
        channels = [wake_channel(key) for key in subscription.keys] + [
            draft_channel(key) for key in subscription.draft_keys
        ]
        loop = asyncio.get_running_loop()
        waits: list[tuple[str, asyncio.Future]] = []
        new_channels: list[str] = []
        for channel in channels:
            holders = self._subscriptions.setdefault(channel, set())
            if not holders:
                new_channels.append(channel)
            holders.add(subscription)
            if channel not in self._confirmed:
                waiter = loop.create_future()
                self._waiters.setdefault(channel, []).append(waiter)
                waits.append((channel, waiter))
        if new_channels:
            self._requests.put_nowait(("subscribe", new_channels))
        try:
            if waits:
                await asyncio.wait(
                    [waiter for _, waiter in waits],
                    timeout=SUBSCRIBE_CONFIRM_TIMEOUT_SECONDS,
                )
            yield subscription
        finally:
            # A caller that leaves before Redis confirms takes its own futures
            # with it; otherwise a channel never subscribed again keeps them.
            for channel, waiter in waits:
                waiter.cancel()
                pending = self._waiters.get(channel)
                if pending is not None:
                    with contextlib.suppress(ValueError):
                        pending.remove(waiter)
                    if not pending:
                        del self._waiters[channel]
            released = []
            for channel in channels:
                remaining_subscriptions = self._subscriptions.get(channel)
                if remaining_subscriptions is None:
                    continue
                remaining_subscriptions.discard(subscription)
                if not remaining_subscriptions:
                    del self._subscriptions[channel]
                    released.append(channel)
            if released:
                self._requests.put_nowait(("unsubscribe", released))

    async def _run(self) -> None:
        backoff = ReconnectBackoff(
            initial_delay=0.5, maximum_delay=HUB_RECONNECT_MAX_SECONDS
        )
        connected_before = False
        while True:
            pubsub = self._redis.pubsub()
            try:
                self._confirmed.clear()
                self._drain_requests()
                resync_pending = set(self._subscriptions) if connected_before else set()
                if self._subscriptions:
                    await pubsub.subscribe(*self._subscriptions)
                connected_before = True
                backoff.reset()
                await self._read(pubsub, resync_pending)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.warning(
                    "Agent wake subscriber lost Redis; reconnecting in %.1f s",
                    backoff.delay,
                    exc_info=True,
                )
                await asyncio.sleep(backoff.schedule(asyncio.get_running_loop().time()))
            finally:
                with contextlib.suppress(Exception):
                    await pubsub.aclose()

    def _drain_requests(self) -> list[tuple[str, list[str]]]:
        requests = []
        while not self._requests.empty():
            requests.append(self._requests.get_nowait())
        return requests

    async def _read(self, pubsub, resync_pending: set[str]) -> None:
        loop = asyncio.get_running_loop()
        last_pong = loop.time()
        next_ping = loop.time() + HUB_PING_INTERVAL_SECONDS
        while True:
            for action, channels in self._drain_requests():
                if action == "subscribe":
                    wanted = [c for c in channels if c in self._subscriptions]
                    if wanted:
                        await pubsub.subscribe(*wanted)
                else:
                    gone = [c for c in channels if c not in self._subscriptions]
                    if gone:
                        await pubsub.unsubscribe(*gone)
                        self._confirmed.difference_update(gone)
            now = loop.time()
            if not pubsub.subscribed:
                # PING is only answered on the subscriber connection once it
                # is in subscribe mode; until then there is nothing to watch.
                last_pong = now
                next_ping = now + HUB_PING_INTERVAL_SECONDS
            elif now >= next_ping:
                if now - last_pong > 2 * HUB_PING_INTERVAL_SECONDS:
                    raise ConnectionError("agent wake subscriber missed its pong")
                await pubsub.ping()
                next_ping = now + HUB_PING_INTERVAL_SECONDS
            if pubsub.connection is None:
                # No channel was ever subscribed on this connection.
                await asyncio.sleep(HUB_READ_TIMEOUT_SECONDS)
                continue
            message = await pubsub.get_message(timeout=HUB_READ_TIMEOUT_SECONDS)
            if message is None:
                continue
            kind = _text(message.get("type"))
            if kind == "pong" or (
                kind == "message" and _text(message.get("data")) == "PONG"
            ):
                last_pong = loop.time()
                continue
            channel = _text(message.get("channel"))
            if kind == "subscribe":
                self._confirmed.add(channel)
                for waiter in self._waiters.pop(channel, []):
                    if not waiter.done():
                        waiter.set_result(None)
                if resync_pending:
                    resync_pending.discard(channel)
                    if not resync_pending:
                        self._resync_all()
            elif kind == "message":
                self._dispatch(channel, _text(message.get("data")))

    def _dispatch(self, channel: str, data: str) -> None:
        holders = self._subscriptions.get(channel)
        if not holders:
            return
        if is_draft_channel(channel):
            for subscription in holders:
                subscription._notify_draft(data)
            return
        try:
            payload = json.loads(data)
            kinds = [k for k in payload.get("kinds", []) if k in WAKE_KINDS]
            sequenced = bool(payload.get("changes"))
        except (ValueError, AttributeError):
            kinds = []
            sequenced = False
        if sequenced:
            for subscription in holders:
                if kinds or subscription.sequenced:
                    subscription._notify(kinds)
            return
        if not kinds:
            # An unreadable wake still means "something changed": resync.
            for subscription in holders:
                subscription._notify_resync()
            return
        for subscription in holders:
            subscription._notify(kinds)

    def _resync_all(self) -> None:
        for holders in self._subscriptions.values():
            for subscription in holders:
                subscription._notify_resync()


def _text(value) -> str:
    if isinstance(value, bytes):
        return value.decode()
    return "" if value is None else str(value)
