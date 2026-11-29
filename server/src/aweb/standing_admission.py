"""Admit an ordinary member request by its standing statement (aeal.5.4).

At the standing cutover every ordinary team-certificate request carries the
registry-signed statement in its v2 payload (docs/team-auth-envelope-v2.md,
"Ordinary member standing"). Admission makes no registry call: the
certificate is checked with the accepted team key of the member's
live-connect row, the statement with the row's issuer and this process's
applied feed (docs/aweb-sot.md, "Local membership evidence for standing").

The refusals use the existing error shape:
- 401 standing_required: the payload carries no statement;
- 401 standing_invalid: the statement does not prove standing; renew it;
- 403 standing_denied: the credential's standing ended, or this server has
  no live-connect row for it; connect again;
- 503 standing_unavailable: the clock, registry key or feed evidence is not
  available yet; retry.
"""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.util
import logging
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx
from awid.team_certificate import (
    CheckedTeamCertificate,
    TeamCertificateError,
    verify_team_certificate_claims,
)
from fastapi import HTTPException

from aweb.member_standing import (
    FeedFollower,
    FeedView,
    Statement,
    StandingRefusal,
    StandingRefusalReason,
    verify_statement,
)
from aweb.config import member_standing_key_pins
from aweb.team_auth import certificate_refusal


logger = logging.getLogger(__name__)

RETRY_AFTER_SECONDS = "5"

_UNAVAILABLE = frozenset(
    {
        StandingRefusalReason.STALE,
        StandingRefusalReason.INCOMPLETE,
        StandingRefusalReason.AHEAD,
        StandingRefusalReason.CLOCK_UNQUALIFIED,
        StandingRefusalReason.BAD_RANGE,
    }
)


def standing_required() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={
            "code": "standing_required",
            "message": "This request needs a member standing statement. Fetch your team certificate from the registry to obtain one, then retry.",
        },
    )


def _invalid(detail: str) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={
            "code": "standing_invalid",
            "message": f"The member standing statement was not accepted ({detail}). Fetch a new one with your team certificate, then retry.",
        },
    )


def _denied(detail: str) -> HTTPException:
    return HTTPException(
        status_code=403,
        detail={
            "code": "standing_denied",
            "message": f"Member standing is not established here ({detail}). Run aw connect with your current team certificate, then retry.",
        },
    )


def _unavailable(detail: str) -> HTTPException:
    return HTTPException(
        status_code=503,
        detail={
            "code": "standing_unavailable",
            "message": f"Member standing cannot be checked right now ({detail}). Retry shortly.",
        },
        headers={"Retry-After": RETRY_AFTER_SECONDS},
    )


def _statement_refusal(refusal: StandingRefusal) -> HTTPException:
    if refusal.reason is StandingRefusalReason.DENIED:
        return _denied(refusal.detail)
    if refusal.reason in _UNAVAILABLE:
        return _unavailable(refusal.detail)
    return _invalid(refusal.detail)


class StandingFeeds:
    """This process's feed followers, one per registry issuer."""

    def __init__(
        self,
        *,
        clock: Callable[[], datetime | None],
        http_for: Callable[[str], httpx.AsyncClient] | None = None,
        pins: Mapping[str, bytes] | None = None,
        poll_interval: float = 5.0,
    ) -> None:
        self.clock = clock
        self._http_for = http_for
        self._pins = dict(pins or {})
        self._poll_interval = poll_interval
        self._followers: dict[str, FeedFollower] = {}
        self._tasks: dict[str, asyncio.Task] = {}

    def add(self, follower: FeedFollower) -> None:
        self._followers[follower.issuer] = follower

    def follower(self, issuer: str) -> FeedFollower | None:
        """The issuer's follower, starting one in the background if none."""
        follower = self._followers.get(issuer)
        if follower is None and self._http_for is not None:
            follower = FeedFollower(
                issuer=issuer,
                http=self._http_for(issuer),
                clock=self.clock,
                pinned_key=self._pins.get(issuer),
            )
            self._followers[issuer] = follower
            self._tasks[issuer] = asyncio.get_running_loop().create_task(
                follower.run(poll_interval=self._poll_interval)
            )
        return follower

    async def aclose(self) -> None:
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()


def _checked_certificate(
    cert_header: str, *, did_key: str, row: Mapping
) -> CheckedTeamCertificate:
    try:
        return verify_team_certificate_claims(
            cert_header,
            subject_did_key=did_key,
            team_did_key=row["accepted_team_did_key"],
        )
    except TeamCertificateError as exc:
        raise certificate_refusal(exc) from None


@dataclass(frozen=True)
class AdmittedStanding:
    """The request's checked certificate and the statement that admitted it."""

    certificate: CheckedTeamCertificate
    statement: Statement
    view: FeedView
    # The key generation the statement was verified under; a later key
    # change refuses this receipt.
    generation: int


def standing_unavailable(detail: str) -> HTTPException:
    return _unavailable(detail)


async def require_bound_row(db, *, agent_id, admitted: AdmittedStanding) -> None:
    """Refuse unless the member's row still binds this request's credential.

    A same-key replacement or a cleared binding committed while this request
    waited moves the row to another credential: refuse with no write.
    """
    row = await db.fetch_one(
        """
        SELECT standing_certificate_sha256, standing_issuer
        FROM {{tables.agents}}
        WHERE agent_id = $1 AND deleted_at IS NULL
        """,
        agent_id,
    )
    if (
        row is None
        or row["standing_certificate_sha256"] != admitted.certificate.fingerprint
        or row["standing_issuer"] != admitted.statement.issuer
    ):
        raise _denied("the connected row no longer binds this credential")


def recheck_member_standing(feeds: StandingFeeds, admitted: AdmittedStanding) -> None:
    """Re-decide admission against the applied view, e.g. after a lock wait."""
    try:
        admitted.view.admit(
            admitted.statement, now=feeds.clock(), generation=admitted.generation
        )
    except StandingRefusal as refusal:
        raise _statement_refusal(refusal) from None


async def admit_member_standing(
    feeds: StandingFeeds,
    *,
    payload: Mapping,
    cert_header: str,
    did_key: str,
    row: Mapping | None,
) -> AdmittedStanding:
    """Admit the request's new ordinary effect, or raise its refusal."""
    if row is None or not row.get("standing_issuer"):
        raise _denied("no live-connect row binds this credential")
    checked = _checked_certificate(cert_header, did_key=did_key, row=row)
    if row.get("standing_certificate_sha256") != checked.fingerprint:
        raise _denied("the connected row binds another certificate")
    standing = payload.get("standing")
    if standing is None:
        raise standing_required()
    # The cohort carries exactly [team_statement]
    # (docs/team-auth-envelope-v2.md, "Ordinary member standing").
    if not isinstance(standing, list) or len(standing) != 1:
        raise _invalid("standing must be an array of one team statement")
    raw = standing[0]
    issuer = row["standing_issuer"]
    follower = feeds.follower(issuer)
    if follower is None or follower.registry_key is None or follower.view is None:
        raise _unavailable("the registry key is not known yet")
    view = follower.view
    registry_key, generation = view.key_generation()
    try:
        statement = verify_statement(
            raw,
            issuer=issuer,
            registry_key=registry_key,
            certificate_fingerprint=checked.fingerprint,
            member_did_key=did_key,
        )
        now = feeds.clock()
        if (
            view.resume_after() is None
            and now is not None
            and now < statement.expires_at
        ):
            follower.anchor(statement)
        view.admit(statement, now=now, generation=generation)
    except StandingRefusal as refusal:
        if (
            refusal.reason is StandingRefusalReason.BAD_SIGNATURE
            and not follower.pinned
        ):
            # The registry key may have changed: the background loop re-reads
            # it at its bounded rate. This request does no registry I/O.
            follower.request_key_refresh()
            raise _unavailable("the registry key is being re-read") from None
        raise _statement_refusal(refusal) from None
    return AdmittedStanding(checked, statement, view, generation)


_TIME_ERROR = 5


class KernelClockSync:
    """The kernel's NTP synchronization state: True, False, or None if unknown.

    On Linux, adjtimex() with no modes returns TIME_ERROR while the clock is
    not synchronized. The libc handle is resolved once, here, so a read on
    the request path does only the clock check. Elsewhere the state is
    unknown, which is unqualified.
    """

    def __init__(self) -> None:
        self._adjtimex = None
        if sys.platform == "linux":
            try:
                libc = ctypes.CDLL(
                    ctypes.util.find_library("c") or "libc.so.6", use_errno=True
                )
                self._adjtimex = libc.adjtimex
            except (OSError, AttributeError):
                self._adjtimex = None

    def __call__(self) -> bool | None:
        if self._adjtimex is None:
            return None
        timex = ctypes.create_string_buffer(512)
        state = self._adjtimex(ctypes.byref(timex))
        if state < 0:
            return None
        return state != _TIME_ERROR


class QualifiedClock:
    """The verifier's UTC time, or None when it cannot be shown sound.

    A known synchronization loss, an unknown sync state, or a step (wall time
    moving apart from the monotonic clock beyond the tolerance) is a fault.
    A fault stays in effect until the deployment's qualification reports a
    requalification after it (``qualified_since`` returns the monotonic time
    of the latest one); steady reads alone establish no UTC error bound.
    Without a qualification source a fault holds until restart.
    """

    def __init__(
        self,
        *,
        wall: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        synchronized: Callable[[], bool | None] | None = None,
        qualified_since: Callable[[], float | None] = lambda: None,
        step_tolerance: float = 0.5,
    ) -> None:
        self._wall = wall
        self._monotonic = monotonic
        self._synchronized = (
            synchronized if synchronized is not None else KernelClockSync()
        )
        self._qualified_since = qualified_since
        self._step_tolerance = step_tolerance
        self._lock = threading.Lock()
        self._baseline: float | None = None
        self._fault_at: float | None = None

    def __call__(self) -> datetime | None:
        synchronized = self._synchronized()
        wall, monotonic = self._wall(), self._monotonic()
        offset = wall - monotonic
        with self._lock:
            if synchronized is not True:
                self._fault_at = monotonic
                return None
            if (
                self._fault_at is None
                and self._baseline is not None
                and abs(offset - self._baseline) > self._step_tolerance
            ):
                self._fault_at = monotonic
            if self._fault_at is not None:
                qualified = self._qualified_since()
                if qualified is None or qualified < self._fault_at:
                    return None
                self._fault_at = None
                self._baseline = offset
            if self._baseline is None:
                self._baseline = offset
        return datetime.fromtimestamp(wall, timezone.utc)


def build_standing_feeds() -> StandingFeeds:
    """One process's followers, reading each issuer's public feed over HTTPS."""
    clients: list[httpx.AsyncClient] = []

    def http_for(issuer: str) -> httpx.AsyncClient:
        client = httpx.AsyncClient(base_url=issuer, timeout=5.0)
        clients.append(client)
        return client

    feeds = StandingFeeds(
        clock=QualifiedClock(), http_for=http_for, pins=member_standing_key_pins()
    )
    close = feeds.aclose

    async def aclose() -> None:
        await close()
        await asyncio.gather(*(client.aclose() for client in clients))

    feeds.aclose = aclose
    return feeds
