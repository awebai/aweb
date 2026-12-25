"""Verify member standing statements against one registry's applied feed.

The statement and the feed are the registry's normative wire forms
(docs/awid-sot.md, "Member standing statements" and "Registry revocation
feed"). A FeedView is one process's volatile view of one issuer's feed: its
admission floor, applied cut, latest head observation and the denies that can
still defeat a live statement (docs/aweb-sot.md, "Local membership evidence
for standing"). Losing the view leaves the process cold. Fetching the feed
happens outside request verification; admission only reads the view.

Every decision takes the verifier's qualified UTC time, or None when the
clock cannot be shown sound, which refuses.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import enum
import heapq
import logging
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx
from nacl.exceptions import BadSignatureError

from awid.did import public_key_from_did
from awid.registry import RegistryError
from awid.signature_wire import verify_bytes
from awid.signing import canonical_json_bytes
from awid.standing_clock import TimeInterval


logger = logging.getLogger(__name__)

STATEMENT_PURPOSE = b"aweb.member-standing/1\n"
RANGE_PURPOSE = b"aweb.revocation-feed/1\n"
MARKED_RANGE_PURPOSE = b"aweb.revocation-feed/2\n"
STATEMENT_LIFETIME = timedelta(minutes=30)
FRESHNESS = timedelta(seconds=30)
MAX_POSITION = (1 << 63) - 1
_RETAIN_WITHOUT_BOUND = datetime.max.replace(tzinfo=timezone.utc)

_STATEMENT_CLAIMS = frozenset(
    {"certificate_sha256", "member_did_key", "issuer", "cut", "handle", "expires_at"}
)
_RANGE_CLAIMS = frozenset({"issuer", "after", "cut", "handles", "observed_at"})
_MARKED_RANGE_CLAIMS = _RANGE_CLAIMS | {"asked", "mark"}
_POSITION = re.compile(r"0|[1-9][0-9]{0,18}")
_MARK = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_UTC_SECOND = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


class StandingRefusalReason(enum.Enum):
    """Why ordinary standing refuses; the wire code is the caller's mapping."""

    MALFORMED = "malformed"
    BAD_SIGNATURE = "bad_signature"
    OTHER_ISSUER = "other_issuer"
    OTHER_CREDENTIAL = "other_credential"
    EXPIRED = "expired"
    BELOW_FLOOR = "below_floor"
    DENIED = "denied"
    STALE = "stale"
    INCOMPLETE = "incomplete"
    AHEAD = "ahead"
    CLOCK_UNQUALIFIED = "clock_unqualified"
    BAD_RANGE = "bad_range"
    OTHER_KEY = "other_key"
    LOST_HISTORY = "lost_history"


class StandingRefusal(Exception):
    def __init__(self, reason: StandingRefusalReason, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Statement:
    certificate_sha256: str
    member_did_key: str
    issuer: str
    cut: int
    handle: str
    expires_at: datetime


def _refuse(reason: StandingRefusalReason, detail: str) -> StandingRefusal:
    return StandingRefusal(reason, detail)


def _position(raw: object) -> int:
    if not isinstance(raw, str) or not _POSITION.fullmatch(raw):
        raise ValueError("position is not canonical")
    value = int(raw)
    if value > MAX_POSITION:
        raise ValueError("position is out of range")
    return value


def _canonical_base64url(raw: object, length: int) -> bytes:
    if not isinstance(raw, str) or "=" in raw:
        raise ValueError("value is not canonical unpadded base64url")
    try:
        decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("value is not base64url") from exc
    if (
        len(decoded) != length
        or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode() != raw
    ):
        raise ValueError("value is not canonical unpadded base64url")
    return decoded


def _utc_second(raw: object) -> datetime:
    if not isinstance(raw, str) or not _UTC_SECOND.fullmatch(raw):
        raise ValueError("time is not RFC 3339 UTC whole seconds")
    return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _verify_signed(
    signed: dict, claims: frozenset[str], purpose: bytes, registry_key: bytes
) -> dict:
    if set(signed) != claims | {"signature"}:
        raise ValueError("object does not carry exactly its claims and signature")
    signature = _canonical_base64url(signed["signature"], 64)
    body = {name: signed[name] for name in claims}
    try:
        verify_bytes(
            key=registry_key,
            payload=purpose + canonical_json_bytes(body),
            signature=signature,
        )
    except BadSignatureError as exc:
        raise _refuse(
            StandingRefusalReason.BAD_SIGNATURE, "registry signature does not verify"
        ) from exc
    return body


def verify_statement(
    raw: object,
    *,
    issuer: str,
    registry_key: bytes,
    certificate_fingerprint: str,
    member_did_key: str,
) -> Statement:
    """Verify the statement and its binding to the exact checked credential.

    `issuer` and `registry_key` are the registry independently selected for
    the certificate's domain; the statement cannot choose them. Expiry and
    feed decisions are FeedView.admit's.
    """
    if not isinstance(raw, dict):
        raise _refuse(StandingRefusalReason.MALFORMED, "standing is not an object")
    try:
        claims = _verify_signed(raw, _STATEMENT_CLAIMS, STATEMENT_PURPOSE, registry_key)
        fingerprint = claims["certificate_sha256"]
        if not isinstance(fingerprint, str) or not _SHA256_HEX.fullmatch(fingerprint):
            raise ValueError("certificate_sha256 is not lowercase SHA-256 hex")
        statement = Statement(
            certificate_sha256=fingerprint,
            member_did_key=claims["member_did_key"],
            issuer=claims["issuer"],
            cut=_position(claims["cut"]),
            handle=claims["handle"],
            expires_at=_utc_second(claims["expires_at"]),
        )
        _canonical_base64url(statement.handle, 16)
        if not isinstance(statement.member_did_key, str) or not isinstance(
            statement.issuer, str
        ):
            raise ValueError("member_did_key and issuer are strings")
    except ValueError as exc:
        raise _refuse(
            StandingRefusalReason.MALFORMED, f"standing is malformed: {exc}"
        ) from exc
    if statement.issuer != issuer:
        raise _refuse(
            StandingRefusalReason.OTHER_ISSUER, "standing names another registry"
        )
    if (
        statement.certificate_sha256 != certificate_fingerprint
        or statement.member_did_key != member_did_key
    ):
        raise _refuse(
            StandingRefusalReason.OTHER_CREDENTIAL,
            "standing does not attest this certificate and signer",
        )
    return statement


class FeedView:
    """One issuer's applied feed, published to admission as one coherent view."""

    def __init__(
        self, *, issuer: str, registry_key: bytes, max_denies: int | None = None
    ) -> None:
        self.issuer = issuer
        self.registry_key = registry_key
        self._max_denies = max_denies
        self._lock = threading.Lock()
        self._floor: int | None = None
        self._applied: int | None = None
        # The mark that the registry gave with the applied position, to know
        # its feed by; None at position 0 and from a registry without marks.
        self._mark: str | None = None
        self._complete = False
        # True once a complete head has been applied: the view is no longer
        # cold, though a gap or a key change can make it incomplete or stale.
        self._established = False
        self._overflow_cut = 0
        # The signed times of complete heads this view has applied.
        self._observations: frozenset[datetime] = frozenset()
        self._denies: dict[str, datetime] = {}
        # (retain_until, handle) in deadline order; stale entries are skipped.
        self._expiry: list[tuple[datetime, str]] = []
        self.generation = 0

    def key_generation(self) -> tuple[bytes, int]:
        """The current verification key and its generation, read together."""
        with self._lock:
            return self.registry_key, self.generation

    def rekey(self, registry_key: bytes) -> None:
        """Verify from now on under a new registry key.

        The verified prefix, floor and denies stay. Receipts verified under an
        earlier key refuse, and admission waits for a fresh head observation
        signed under the new key.
        """
        with self._lock:
            self.registry_key = registry_key
            self.generation += 1
            self._observations = frozenset()

    def established(self) -> bool:
        """Whether this view has applied a complete head since it was created."""
        with self._lock:
            return self._established

    def resume_after(self) -> int | None:
        """The position the next range read starts after, or None when cold."""
        with self._lock:
            return self._applied

    def place(self) -> tuple[int, str | None] | None:
        """The applied position and its mark, or None when cold."""
        with self._lock:
            return None if self._applied is None else (self._applied, self._mark)

    def _move(self, after: int) -> None:
        """Take a place that the registry names, for one that it does not know.

        Its feed has another history, or this view has none yet. Every deny
        stays. An observation said that all ends up to its time are applied,
        of the other history, so none is kept, and nothing is admitted until a
        fresh head is applied from here.
        """
        if self._applied is not None:
            logger.warning(
                "Standing feed %s: the registry does not know position %d, which "
                "this server had read; it goes on after %d",
                self.issuer,
                self._applied,
                after,
            )
        self._floor = self._applied = after
        self._mark = None
        self._complete = self._established = False
        self._overflow_cut = 0
        self._observations = frozenset()

    def begin_at_floor(self, cut: int) -> None:
        """Anchor a cold view at a verified fresh head or unexpired statement."""
        with self._lock:
            if self._applied is not None:
                return
            self._floor = cut
            self._applied = cut
            self._complete = False

    def apply(self, signed: object, *, now: TimeInterval | None) -> None:
        """Apply one verified range if it extends the applied prefix."""
        if not isinstance(signed, dict):
            raise _refuse(
                StandingRefusalReason.BAD_RANGE, "feed range is not an object"
            )
        try:
            with self._lock:
                registry_key, generation = self.registry_key, self.generation
            marked = "asked" in signed
            claims = _verify_signed(
                signed,
                _MARKED_RANGE_CLAIMS if marked else _RANGE_CLAIMS,
                MARKED_RANGE_PURPOSE if marked else RANGE_PURPOSE,
                registry_key,
            )
            after, cut = _position(claims["after"]), _position(claims["cut"])
            handles = claims["handles"]
            if (
                not isinstance(handles, list)
                or cut < after
                or len(handles) != cut - after
            ):
                raise ValueError("range does not carry exactly cut - after handles")
            for handle in handles:
                _canonical_base64url(handle, 16)
            mark = claims["mark"] if marked else None
            if marked and (
                mark is not None
                if cut == 0
                else not isinstance(mark, str) or not _MARK.fullmatch(mark)
            ):
                raise ValueError("range does not carry the mark of its cut")
            observed_at = (
                None
                if claims["observed_at"] is None
                else _utc_second(claims["observed_at"])
            )
        except StandingRefusal as exc:
            raise _refuse(StandingRefusalReason.BAD_RANGE, exc.detail) from exc
        except ValueError as exc:
            raise _refuse(
                StandingRefusalReason.BAD_RANGE, f"feed range is malformed: {exc}"
            ) from exc
        if claims["issuer"] != self.issuer:
            raise _refuse(
                StandingRefusalReason.BAD_RANGE, "feed range names another registry"
            )

        with self._lock:
            if generation != self.generation:
                return
            if marked:
                asked = None
                if self._applied is not None:
                    asked = {"after": str(self._applied), "mark": self._mark}
                if claims["asked"] != asked:
                    raise _refuse(
                        StandingRefusalReason.BAD_RANGE,
                        "feed range answers another question",
                    )
                if after != self._applied:
                    self._move(after)
            applied = 0 if self._applied is None else self._applied
            if after > applied:
                # A gap: keep the prefix and denies, and refuse until replayed.
                self._complete = False
                return
            if after < applied:
                if cut == applied and observed_at is not None:
                    self._observe(observed_at, now)
                return
            if now is not None:
                # Only once the earliest possible time proves it expired.
                while self._expiry and self._expiry[0][0] <= now.earliest:
                    until, handle = heapq.heappop(self._expiry)
                    if self._denies.get(handle) == until:
                        del self._denies[handle]
            if (
                self._max_denies is not None
                and max(len(self._denies), len(self._expiry)) + len(handles)
                > self._max_denies
            ):
                # Keep the prefix and live denies. A replay signed before this
                # range cannot restore readiness while the range is unapplied.
                self._complete = False
                self._overflow_cut = max(self._overflow_cut, cut)
                raise _refuse(
                    StandingRefusalReason.BAD_RANGE,
                    "the registry's feed exceeds the retained deny limit",
                )
            if self._applied is None:
                self._floor = 0
            # Each handle committed before this read reached us, so before the
            # qualified now; the range's observation can precede the snapshot.
            # A matching statement was observed before that commit and expires
            # within 30 minutes of it. Without a qualified now the commit is
            # unbounded, and so is the deny.
            # From the latest time the commit may have happened.
            retain_until = (
                max(now.latest, observed_at or now.latest) + STATEMENT_LIFETIME
                if now is not None
                else _RETAIN_WITHOUT_BOUND
            )
            for handle in handles:
                until = max(self._denies.get(handle, retain_until), retain_until)
                self._denies[handle] = until
                if until is not _RETAIN_WITHOUT_BOUND:
                    heapq.heappush(self._expiry, (until, handle))
            if marked or cut != applied:
                self._mark = mark
            self._applied = cut
            if observed_at is not None and cut >= self._overflow_cut:
                if not self._established:
                    logger.info(
                        "Standing feed %s: first complete head at %d observed at %s",
                        self.issuer,
                        cut,
                        observed_at.isoformat(),
                    )
                self._complete = True
                self._established = True
                self._observe(observed_at, now)

    def _observe(self, observed_at: datetime, now: TimeInterval | None) -> None:
        """Keep an applied head's time beside the earlier ones still in use.

        The clock may not yet prove the newest time past, so those before it
        stay until they are stale. An unqualified clock admits nothing and
        cannot tell which are stale, so only the newest stays.
        """
        kept = self._observations | {observed_at}
        if now is None:
            self._observations = frozenset({max(kept)})
        else:
            self._observations = frozenset(
                at for at in kept if now.latest < at + FRESHNESS
            )

    def admit(
        self, statement: Statement, *, now: TimeInterval | None, generation: int
    ) -> None:
        """Admit a statement verified under key `generation`, or refuse."""
        if now is None:
            raise _refuse(
                StandingRefusalReason.CLOCK_UNQUALIFIED,
                "verifier clock is not qualified",
            )
        with self._lock:
            floor, applied, complete = self._floor, self._applied, self._complete
            observations = self._observations
            denied_until = self._denies.get(statement.handle)
            current_generation = self.generation
        if generation != current_generation:
            raise _refuse(
                StandingRefusalReason.OTHER_KEY,
                "standing was verified under an earlier registry key",
            )
        if statement.issuer != self.issuer:
            raise _refuse(
                StandingRefusalReason.OTHER_ISSUER, "standing names another registry"
            )
        if now.latest >= statement.expires_at:
            raise _refuse(StandingRefusalReason.EXPIRED, "standing has expired")
        if applied is None or not complete:
            raise _refuse(
                StandingRefusalReason.INCOMPLETE, "feed prefix is not complete"
            )
        if floor is not None and statement.cut < floor:
            raise _refuse(
                StandingRefusalReason.BELOW_FLOOR,
                "standing predates the admission floor",
            )
        if statement.cut > applied:
            raise _refuse(
                StandingRefusalReason.AHEAD, "standing is ahead of the applied feed"
            )
        # Every observation's range is applied, so its cut is at or below
        # `applied`. A prefix that has since grown only adds denies: the
        # observation still proves that all those committed by its time are
        # applied.
        if not any(
            at <= now.earliest and now.latest < at + FRESHNESS for at in observations
        ):
            raise _refuse(StandingRefusalReason.STALE, "feed observation is not fresh")
        if denied_until is not None and now.earliest < denied_until:
            raise _refuse(
                StandingRefusalReason.DENIED, "credential standing was invalidated"
            )


class RegistryFeedReader:
    """Read one issuer's key and feed through the app's registry client.

    The registry client owns the HTTP: the configured registry's client, or
    its override transport for another selected registry origin.
    """

    def __init__(self, registry_client, issuer: str) -> None:
        self._client = registry_client
        self._issuer = issuer

    async def read_signing_key(self) -> str:
        return await self._client.registry_signing_key(registry_url=self._issuer)

    async def read_range(self, after: int | None, mark: str | None) -> dict:
        return await self._client.revocation_feed_range(
            registry_url=self._issuer, after=after, mark=mark
        )


# What a feed sync can fail with: the view is left as it was.
SYNC_ERRORS = (RegistryError, httpx.HTTPError, ValueError, StandingRefusal)


class FeedFollower:
    """Follow one registry's feed in the background for one process.

    The registry key comes from a configured pin, or from the issuer's
    signing-key route; a pin is never replaced. A cold view begins with the
    recent ends that the registry gives it. At a registry without marks it waits
    for an anchor (a verified statement's cut) and never pages from position 0
    by default. A range that fails its signature re-reads an unpinned key at a
    bounded rate; a new key starts a cold view, so statements under the old
    key refuse and members fetch new ones.
    """

    MAX_PAGES_PER_SYNC = 10_000

    def __init__(
        self,
        *,
        issuer: str,
        reader,
        clock: Callable[[], TimeInterval | None],
        pinned_key: bytes | None = None,
        max_denies: int | None = None,
        key_retry: timedelta = timedelta(minutes=1),
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.issuer = issuer
        self._monotonic = monotonic
        self._reader = reader
        self._clock = clock
        self._pinned = pinned_key is not None
        self._max_denies = max_denies
        self._key_retry = key_retry
        self._key_read_at: float | None = None
        # Refresh requests, counted: a read serves only those made before
        # it started, so a signal during a read stays pending.
        self._refresh_requests = 0
        self._refresh_served = 0
        self.registry_key: bytes | None = pinned_key
        self.view: FeedView | None = self._new_view(pinned_key) if pinned_key else None
        # The one sync in flight, shared by the background loop and by cold
        # requests waiting on it, and how many have started.
        self._sync: asyncio.Task | None = None
        self._syncs_started = 0

    def _new_view(self, key: bytes) -> FeedView:
        return FeedView(
            issuer=self.issuer, registry_key=key, max_denies=self._max_denies
        )

    async def _read_key(self) -> bytes:
        return public_key_from_did(await self._reader.read_signing_key())

    async def _discover_key(self, *, after_failure: bool = False) -> bool:
        """Read the key when needed and allowed; True once a read has run."""
        if self._pinned or (self.registry_key is not None and not after_failure):
            return True
        started = self._monotonic()
        if (
            self._key_read_at is not None
            and started - self._key_read_at < self._key_retry.total_seconds()
        ):
            return False
        self._key_read_at = started
        key = await self._read_key()
        logger.info(
            "Standing feed %s: key read %s",
            self.issuer,
            "unchanged" if key == self.registry_key else "applied",
        )
        if key != self.registry_key:
            self.registry_key = key
            if self.view is None:
                self.view = self._new_view(key)
            else:
                self.view.rekey(key)
        return True

    @property
    def pinned(self) -> bool:
        return self._pinned

    def request_key_refresh(self) -> None:
        """Ask the background loop to re-read an unpinned key; no I/O here."""
        if not self._pinned:
            self._refresh_requests += 1

    def anchor(self, statement: Statement) -> None:
        """Start a cold view at a verified, unexpired statement's cut."""
        if self.view is not None and statement.issuer == self.issuer:
            logger.info(
                "Standing feed %s: admission floor at %d", self.issuer, statement.cut
            )
            self.view.begin_at_floor(statement.cut)

    def cold(self) -> bool:
        """Whether the key is unknown or no complete head has been applied."""
        view = self.view
        return self.registry_key is None or view is None or not view.established()

    async def catch_up(self) -> bool:
        """Complete one sync started after this call; concurrent callers share it.

        True when it applied a complete head.

        A sync already running when this is called may have started before the
        caller's anchor, so it is waited out and a new one runs. Cancelling a
        caller leaves the shared sync running.
        """
        started = self._syncs_started
        while True:
            task = self._sync
            if task is None or task.done():
                self._syncs_started += 1
                task = self._sync = asyncio.get_running_loop().create_task(
                    self.sync_once()
                )
                # Retrieved here, so a sync whose callers all left logs nothing.
                task.add_done_callback(
                    lambda done: done.cancelled() or done.exception()
                )
                return await asyncio.shield(task)
            if self._syncs_started > started:
                return await asyncio.shield(task)
            await asyncio.wait({task})

    async def sync_once(self) -> bool:
        """Read and apply ranges from the applied position through the head;
        True when a complete head was applied."""
        # A requested refresh stays pending through the cooldown until the
        # bounded read actually runs.
        wanted = self._refresh_requests
        if await self._discover_key(after_failure=wanted > self._refresh_served):
            self._refresh_served = max(self._refresh_served, wanted)
        view = self.view
        if view is None:
            return False
        for _page in range(self.MAX_PAGES_PER_SYNC):
            place = view.place()
            after, mark = (None, None) if place is None else place
            signed = await self._reader.read_range(after, mark)
            if after is None and not (isinstance(signed, dict) and "asked" in signed):
                # A registry without marks: a statement must anchor the view.
                return False
            try:
                view.apply(signed, now=self._clock())
            except StandingRefusal as exc:
                logger.info(
                    "Standing feed %s: range after %s refused: %s",
                    self.issuer,
                    after,
                    exc.detail,
                )
                cause = exc.__cause__
                if (
                    isinstance(cause, StandingRefusal)
                    and cause.reason is StandingRefusalReason.BAD_SIGNATURE
                ):
                    wanted = self._refresh_requests
                    if await self._discover_key(after_failure=True):
                        self._refresh_served = max(self._refresh_served, wanted)
                    else:
                        self._refresh_requests += 1
                    return False
                raise
            observed = (
                isinstance(signed, dict) and signed.get("observed_at") is not None
            )
            logger.debug(
                "Standing feed %s: range after %s applied to %s (%s)",
                self.issuer,
                after,
                view.resume_after(),
                "a head" if observed else "more to read",
            )
            if observed:
                return True
            if view.place() == place:
                return False
        return False

    async def run(
        self,
        *,
        poll_interval: float = 5.0,
        keep_following: Callable[[], bool] | None = None,
    ) -> None:
        """Keep the view fresh while needed; errors leave it to go stale."""
        try:
            while keep_following is None or keep_following():
                try:
                    await self.catch_up()
                except SYNC_ERRORS:
                    logger.warning(
                        "Standing feed read failed for %s; ordinary admission refuses once the view is stale",
                        self.issuer,
                        exc_info=True,
                    )
                await asyncio.sleep(poll_interval)
        except asyncio.CancelledError:
            if self._sync is not None:
                self._sync.cancel()
            raise
