"""Admit an ordinary member request by its standing statements (aeal.5.4).

At the standing cutover every ordinary team-certificate request carries the
registry-signed team statement in its v2 payload, followed by the ID
statement when the member's nearest registered identity selects another
registry (docs/team-auth-envelope-v2.md, "Ordinary member standing").
Admission makes no registry call: the certificate is checked with the
accepted team key of the member's live-connect row, and each statement with
its own registry, recorded on the row, and this process's applied feed for
that registry (docs/aweb-sot.md, "Local membership evidence for standing").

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
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from awid.log import canonical_server_origin
from awid.team_certificate import (
    CheckedTeamCertificate,
    TeamCertificateError,
    verify_team_certificate_claims,
)
from fastapi import HTTPException

from awid.standing_clock import (
    KERNEL_CLOCK_CEILING,
    QualifiedClock,
    TimeInterval,
    kernel_clock_evidence,
    kernel_clock_report,
)
from awid.member_standing import (
    STATEMENT_LIFETIME,
    SYNC_ERRORS,
    FeedFollower,
    RegistryFeedReader,
    FeedView,
    Statement,
    StandingRefusal,
    StandingRefusalReason,
    verify_statement,
)
from aweb.config import member_standing_key_pins, require_member_standing
from aweb.id_chain_auth import stored_id_chain
from aweb.team_auth import certificate_refusal


logger = logging.getLogger(__name__)

RETRY_AFTER_SECONDS = "5"
# A request that finds its registry's view cold waits this long, at most, for
# one immediate sync: no longer than the retry it would otherwise be told.
COLD_SYNC_SECONDS = float(RETRY_AFTER_SECONDS)
MAX_NAMED_REGISTRY_DENIES = 20_000
MAX_NAMED_REGISTRIES_FOLLOWED = 32
NAMED_REGISTRY_IDLE_SECONDS = STATEMENT_LIFETIME.total_seconds()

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


# The refusals' words say only what their reader can do (aweb-adyx.43.3.1):
# a member's client renews its own statements and connects; an agent whose
# nearest registered ID is its machine gets the ID statement from that
# machine's wake service, never by fetching it itself.


def _invalid(detail: str, message: str | None = None) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={
            "code": "standing_invalid",
            "message": message
            or f"The member standing statement was not accepted ({detail}). The member's client reads a new one from its registry and retries.",
        },
    )


def _denied(detail: str, message: str | None = None) -> HTTPException:
    return HTTPException(
        status_code=403,
        detail={
            "code": "standing_denied",
            "message": message
            or f"Member standing is not established here ({detail}). Connect to this service again with the current team certificate, then retry.",
        },
    )


_NO_ID_STATEMENT = (
    "This member's nearest registered ID is at another registry, so each request "
    "also carries that ID's statement, and this one carries none. The member's "
    "client reads it from that registry; for an agent whose nearest registered ID "
    "is its machine, the machine's wake service keeps it (aweb wake service status)."
)
_NO_ID_HANDLE = (
    "This connection was made without the member's ID statement, so it recorded "
    "none, and requests that need one are refused. Connect again now that the "
    "statement is available (restarting the agent does this), then retry."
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


def _statement_refusal(refusal: StandingRefusal, role: str) -> HTTPException:
    detail = f"{role} statement: {refusal.detail}"
    if refusal.reason is StandingRefusalReason.DENIED:
        return _denied(detail)
    if refusal.reason in _UNAVAILABLE:
        return _unavailable(detail)
    return _invalid(detail)


class StandingFeeds:
    """This process's feed followers, one per registry issuer."""

    def __init__(
        self,
        *,
        clock: Callable[[], TimeInterval | None],
        reader_for: Callable[[str], object] | None = None,
        pins: Mapping[str, bytes] | None = None,
        poll_interval: float = 5.0,
        home: str | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.clock = clock
        self._home = home
        self._monotonic = monotonic
        self._reader_for = reader_for
        self._pins = dict(pins or {})
        self._poll_interval = poll_interval
        self._followers: dict[str, FeedFollower] = {}
        self._tasks: dict[str, asyncio.Task] = {}
        self._last_needed: dict[str, float] = {}

    def add(self, follower: FeedFollower) -> None:
        self._followers[follower.issuer] = follower

    def start(self) -> None:
        """Start following the home registry and every pinned one now."""
        for issuer in (self._home, *self._pins):
            if issuer is not None:
                self.follower(issuer)

    def follower(self, issuer: str) -> FeedFollower | None:
        """Find or start the issuer's follower within the named-registry limit."""
        follower = self._followers.get(issuer)
        if follower is None and self._reader_for is not None:
            kept = issuer == self._home or issuer in self._pins
            if not kept and len(self._last_needed) >= MAX_NAMED_REGISTRIES_FOLLOWED:
                return None
            follower = FeedFollower(
                issuer=issuer,
                reader=self._reader_for(issuer),
                clock=self.clock,
                pinned_key=self._pins.get(issuer),
                max_denies=None if kept else MAX_NAMED_REGISTRY_DENIES,
            )
            self._followers[issuer] = follower
            if kept:
                run = follower.run(poll_interval=self._poll_interval)
            else:
                self._last_needed[issuer] = self._monotonic()
                run = self._follow_named(follower)
            self._tasks[issuer] = asyncio.get_running_loop().create_task(run)
        elif issuer in self._last_needed:
            self._last_needed[issuer] = self._monotonic()
        return follower

    async def _follow_named(self, follower: FeedFollower) -> None:
        issuer = follower.issuer

        def needed() -> bool:
            return (
                self._monotonic() - self._last_needed[issuer]
                < NAMED_REGISTRY_IDLE_SECONDS
            )

        try:
            await follower.run(poll_interval=self._poll_interval, keep_following=needed)
        finally:
            # A later request must establish a fresh admission floor.
            del self._last_needed[issuer], self._tasks[issuer]
            if self._followers.get(issuer) is follower:
                del self._followers[issuer]

    async def aclose(self) -> None:
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # A task canceled before it starts cannot execute its finally block.
        for issuer in self._tasks:
            self._followers.pop(issuer, None)
        self._tasks.clear()
        self._last_needed.clear()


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
class AdmittedStatement:
    """One registry's statement and the applied view that admitted it."""

    statement: Statement
    view: FeedView
    # The key generation the statement was verified under; a later key
    # change refuses this receipt.
    generation: int
    # "team" or "ID": names the statement in a refusal.
    role: str

    def recheck(self, now: TimeInterval | None) -> None:
        try:
            self.view.admit(self.statement, now=now, generation=self.generation)
        except StandingRefusal as refusal:
            raise _statement_refusal(refusal, self.role) from None


@dataclass(frozen=True)
class AdmittedStanding:
    """The request's checked certificate and the statements that admitted it.

    ``identity`` is the ID statement, present when the member's nearest
    registered identity selects another registry than its team.
    """

    certificate: CheckedTeamCertificate
    team: AdmittedStatement
    identity: AdmittedStatement | None


def standing_unavailable(detail: str) -> HTTPException:
    return _unavailable(detail)


async def require_bound_row(db, *, agent_id, admitted: AdmittedStanding) -> None:
    """Refuse unless the member's row still binds this request's credential.

    A same-key replacement, a cleared binding or a new identity handle
    committed while this request waited moves the row to another credential:
    refuse with no write.
    """
    row = await db.fetch_one(
        """
        SELECT standing_certificate_sha256, standing_issuer, standing_id_handle
        FROM {{tables.agents}}
        WHERE agent_id = $1 AND deleted_at IS NULL
        """,
        agent_id,
    )
    identity_handle = (
        None if admitted.identity is None else admitted.identity.statement.handle
    )
    if (
        row is None
        or row["standing_certificate_sha256"] != admitted.certificate.fingerprint
        or row["standing_issuer"] != admitted.team.statement.issuer
        or row["standing_id_handle"] != identity_handle
    ):
        raise _denied("the connected row no longer binds this credential")


def recheck_member_standing(feeds: StandingFeeds, admitted: AdmittedStanding) -> None:
    """Re-decide admission against the applied views, e.g. after a lock wait."""
    now = feeds.clock()
    admitted.team.recheck(now)
    if admitted.identity is not None:
        admitted.identity.recheck(now)


def cross_issuer_identity_registry(
    *, team_issuer: str | None, identity_issuer: str | None, id_chain_result
) -> str | None:
    """The identity registry whose ID statement the member also carries, or None.

    docs/team-auth-envelope-v2.md, "Ordinary member standing": two statements
    when the member's nearest registered identity in its verified chain
    selects a registry other than its team's. A verified chain names that
    identity; ``identity_issuer`` is the registry covering it.
    """
    if not team_issuer or not identity_issuer or identity_issuer == team_issuer:
        return None
    if not isinstance(id_chain_result, Mapping):
        return None
    if id_chain_result.get("identity_valid") is not True:
        return None
    return identity_issuer


async def _cold_sync(follower: FeedFollower, deadline: float) -> bool:
    """One immediate sync, bounded, for a cold view or a warm one behind a
    statement's cut; a failure leaves the refusal. True when it began here and
    applied a complete head."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return False
    try:
        async with asyncio.timeout(remaining):
            return await follower.catch_up()
    except TimeoutError:
        logger.info(
            "Standing feed %s: cold sync did not finish in time", follower.issuer
        )
    except SYNC_ERRORS as exc:
        logger.info("Standing feed %s: cold sync failed: %r", follower.issuer, exc)
    return False


async def _admit_statement(
    feeds: StandingFeeds,
    raw: object,
    *,
    role: str,
    issuer: str,
    certificate_fingerprint: str,
    member_did_key: str,
) -> AdmittedStatement:
    """Admit one registry's statement against that registry's applied feed.

    A cold view (docs/aweb-sot.md, "Local membership evidence for standing")
    learns its key and reads the recent ends through a fresh head now, within
    COLD_SYNC_SECONDS, rather than on a later poll; at a registry without marks
    it takes this statement's cut as its floor and reads the suffix. A warm view
    behind the statement's cut reads its suffix the same way. What is still
    unverified then refuses.
    """
    follower = feeds.follower(issuer)
    if follower is None:
        raise _unavailable(f"{role} statement: the registry feed is not available yet")
    deadline = time.monotonic() + COLD_SYNC_SECONDS
    if follower.registry_key is None:
        await _cold_sync(follower, deadline)
    if follower.registry_key is None or follower.view is None:
        logger.debug("Standing admission at %s: registry key not known", issuer)
        raise _unavailable(f"{role} statement: the registry key is not known yet")
    view = follower.view
    registry_key, generation = view.key_generation()
    try:
        statement = verify_statement(
            raw,
            issuer=issuer,
            registry_key=registry_key,
            certificate_fingerprint=certificate_fingerprint,
            member_did_key=member_did_key,
        )
        if follower.cold():
            await _cold_sync(follower, deadline)
        now = feeds.clock()
        if (
            view.resume_after() is None
            and now is not None
            and now.latest < statement.expires_at
        ):
            follower.anchor(statement)
            await _cold_sync(follower, deadline)
            now = feeds.clock()
        try:
            view.admit(statement, now=now, generation=generation)
        except StandingRefusal as ahead:
            if ahead.reason is not StandingRefusalReason.AHEAD:
                raise
            # The registry has issued past this warm view's applied cut (a
            # write just before this request): read the signed suffix now,
            # within the same bound as a cold view, rather than on the next
            # poll (aweb-adyx.43.1). What is still unverified then refuses.
            caught_up = await _cold_sync(follower, deadline)
            try:
                view.admit(statement, now=feeds.clock(), generation=generation)
            except StandingRefusal as still:
                if caught_up and still.reason is StandingRefusalReason.AHEAD:
                    # The registry's own head, read after this statement came,
                    # is behind it: it was issued in a history that the
                    # registry has lost. Its holder reads a new one.
                    raise StandingRefusal(
                        StandingRefusalReason.LOST_HISTORY,
                        "standing is ahead of the registry's own feed",
                    ) from None
                raise
    except StandingRefusal as refusal:
        logger.debug("Standing admission at %s refused: %s", issuer, refusal.detail)
        if (
            refusal.reason is StandingRefusalReason.BAD_SIGNATURE
            and not follower.pinned
        ):
            # The registry key may have changed: the background loop re-reads
            # it at its bounded rate. This request does no registry I/O.
            follower.request_key_refresh()
            raise _unavailable(
                f"{role} statement: the registry key is being re-read"
            ) from None
        raise _statement_refusal(refusal, role) from None
    logger.debug("Standing admission at %s admitted", issuer)
    return AdmittedStatement(statement, view, generation, role)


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
    identity_issuer = cross_issuer_identity_registry(
        team_issuer=row["standing_issuer"],
        identity_issuer=row.get("standing_identity_issuer"),
        id_chain_result=stored_id_chain(row.get("standing_id_chain_result")),
    )
    # [team statement], or [team statement, ID statement] when the identity's
    # registry is not the team's (docs/team-auth-envelope-v2.md, "Ordinary
    # member standing").
    if identity_issuer is None:
        if not isinstance(standing, list) or len(standing) != 1:
            raise _invalid("standing must be an array of one team statement")
    elif not isinstance(standing, list) or len(standing) != 2:
        raise _invalid(
            "standing must be an array of the team and ID statements",
            _NO_ID_STATEMENT
            if isinstance(standing, list) and len(standing) == 1
            else None,
        )
    team = await _admit_statement(
        feeds,
        standing[0],
        role="team",
        issuer=row["standing_issuer"],
        certificate_fingerprint=checked.fingerprint,
        member_did_key=did_key,
    )
    identity = None
    if identity_issuer is not None:
        if not row.get("standing_id_handle"):
            raise _denied(
                "no live connect recorded this identity's standing handle",
                _NO_ID_HANDLE,
            )
        identity = await _admit_statement(
            feeds,
            standing[1],
            role="ID",
            issuer=identity_issuer,
            certificate_fingerprint=row["standing_id_certificate_sha256"],
            member_did_key=row["standing_id_did_key"],
        )
        if identity.statement.handle != row["standing_id_handle"]:
            raise _denied("the identity's standing handle changed since connect")
    return AdmittedStanding(checked, team, identity)


async def admit_connect_id_statement(
    feeds: StandingFeeds,
    standing: object,
    *,
    issuer: str,
    certificate_fingerprint: str,
    member_did_key: str,
) -> AdmittedStatement:
    """The ID statement a cross-issuer connect carries as its handle's source.

    docs/team-auth-envelope-v2.md, "Ordinary member standing": verified under
    the identity registry's independently trusted key, matched to the nearest
    registered identity's exact certificate and key, with no applied deny for
    its handle at or after its cut. The live check remains connect's
    authority. The caller re-decides the returned receipt after its storage
    lock waits, before it records the handle.
    """
    if not isinstance(standing, list) or len(standing) != 1:
        raise _invalid("a cross-issuer connect carries an array of one ID statement")
    return await _admit_statement(
        feeds,
        standing[0],
        role="ID",
        issuer=issuer,
        certificate_fingerprint=certificate_fingerprint,
        member_did_key=member_did_key,
    )


def build_standing_feeds(registry_client) -> StandingFeeds:
    """One process's followers, reading each issuer through the registry client."""
    # Whether member standing can be turned on here, before it is.
    logger.warning("Member standing's clock is %s", kernel_clock_report())
    feeds = StandingFeeds(
        clock=QualifiedClock(
            evidence=kernel_clock_evidence, ceiling=KERNEL_CLOCK_CEILING
        ),
        reader_for=lambda issuer: RegistryFeedReader(registry_client, issuer),
        pins=member_standing_key_pins(),
        home=canonical_server_origin(registry_client.registry_url),
    )
    if require_member_standing():
        feeds.start()
    return feeds
