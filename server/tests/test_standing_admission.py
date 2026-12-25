"""The ordinary member standing gate and its refusals (aeal.5.4).

The gate takes the signed v2 payload, the presented certificate and the
member's live-connect row. It makes no registry call: the certificate is
checked with the row's accepted team key, the statement with the row's
issuer and the process's applied feed view. Refusals follow protocol
coordination's mapping (401 standing_required and standing_invalid, 403
standing_denied, 503 standing_unavailable with Retry-After).
"""

import time
from datetime import datetime, timedelta

import pytest
from awid.team_certificate import verify_team_certificate_claims
from fastapi import HTTPException
from test_member_standing import OBSERVED, Registry
from test_messages_http import _encode_certificate, _make_certificate, _make_keypair

from awid.member_standing import FeedFollower, FeedView
from aweb.standing_admission import StandingFeeds, admit_member_standing


TEAM = "standing:example.test"


class Clock:
    def __init__(self, now: datetime | None) -> None:
        self.now = now

    def __call__(self):
        # An exact time: these tests model zero clock uncertainty explicitly.
        from awid.standing_clock import TimeInterval

        if self.now is None:
            return None
        return TimeInterval(self.now, self.now, "exact test time")


class Member:
    def __init__(self, registry: Registry) -> None:
        self.team_sk, _, self.team_did = _make_keypair()
        _sk, _, self.did_key = _make_keypair()
        cert = _make_certificate(
            self.team_sk,
            self.team_did,
            self.did_key,
            team_id=TEAM,
            alias="alice",
            identity_scope="local",
            certificate_id="standing-cert",
        )
        self.header = _encode_certificate(cert)
        self.fingerprint = verify_team_certificate_claims(
            self.header, subject_did_key=self.did_key, team_did_key=self.team_did
        ).fingerprint
        self.handle = registry.new_handle()
        self.registry = registry

    def row(self, **changes) -> dict:
        row = {
            "team_id": TEAM,
            "did_key": self.did_key,
            "accepted_team_did_key": self.team_did,
            "standing_certificate_sha256": self.fingerprint,
            "standing_issuer": self.registry.issuer,
        }
        row.update(changes)
        return row

    def payload(self, **statement_changes) -> dict:
        statement = self.registry.statement(
            cut=self.registry.head,
            handle=self.handle,
            member_did_key=self.did_key,
            fingerprint=self.fingerprint,
            **statement_changes,
        )
        return {"v": 2, "team_id": TEAM, "standing": [statement]}


@pytest.fixture
def registry() -> Registry:
    return Registry()


@pytest.fixture
def clock() -> Clock:
    return Clock(OBSERVED + timedelta(seconds=1))


@pytest.fixture
def feeds(registry, clock) -> StandingFeeds:
    feeds = StandingFeeds(clock=clock)
    follower = FeedFollower(
        issuer=registry.issuer, reader=None, clock=clock, pinned_key=registry.verify_key
    )
    follower.view.apply(registry.range(0, observed=OBSERVED), now=Clock(OBSERVED)())
    feeds.add(follower)
    return feeds


async def _admit(feeds, member, *, payload=None, row="default", header=None):
    return await admit_member_standing(
        feeds,
        payload=member.payload() if payload is None else payload,
        cert_header=member.header if header is None else header,
        did_key=member.did_key,
        row=member.row() if row == "default" else row,
    )


async def _refusal(coroutine) -> HTTPException:
    with pytest.raises(HTTPException) as refused:
        await coroutine
    return refused.value


@pytest.mark.asyncio
async def test_matching_row_statement_and_fresh_feed_admit(feeds, registry):
    member = Member(registry)
    admitted = await _admit(feeds, member)
    assert admitted.certificate.fingerprint == member.fingerprint


@pytest.mark.asyncio
async def test_missing_statement_is_standing_required(feeds, registry):
    member = Member(registry)
    refusal = await _refusal(_admit(feeds, member, payload={"v": 2, "team_id": TEAM}))
    assert (refusal.status_code, refusal.detail["code"]) == (401, "standing_required")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "row_change",
    [
        None,
        {"standing_certificate_sha256": None, "standing_issuer": None},
        {"standing_certificate_sha256": "f" * 64},
    ],
)
async def test_row_without_this_credential_is_denied_with_the_connect_remedy(
    feeds, registry, row_change
):
    member = Member(registry)
    row = None if row_change is None else member.row(**row_change)
    refusal = await _refusal(_admit(feeds, member, row=row))
    assert (refusal.status_code, refusal.detail["code"]) == (403, "standing_denied")
    assert "connect" in refusal.detail["message"]


@pytest.mark.asyncio
async def test_certificate_not_signed_by_the_rows_team_key_refuses(feeds, registry):
    member = Member(registry)
    _sk, _, other_team = _make_keypair()
    refusal = await _refusal(
        _admit(feeds, member, row=member.row(accepted_team_did_key=other_team))
    )
    assert refusal.status_code == 401


@pytest.mark.asyncio
async def test_invalid_statement_is_standing_invalid(feeds, registry):
    member = Member(registry)
    payload = member.payload()
    payload["standing"][0]["cut"] = "7"
    refusal = await _refusal(_admit(feeds, member, payload=payload))
    assert (refusal.status_code, refusal.detail["code"]) == (401, "standing_invalid")


@pytest.mark.asyncio
async def test_issuer_without_a_known_key_is_unavailable(registry, clock):
    member = Member(registry)
    refusal = await _refusal(_admit(StandingFeeds(clock=clock), member))
    assert (refusal.status_code, refusal.detail["code"]) == (
        503,
        "standing_unavailable",
    )
    assert refusal.headers["Retry-After"]


@pytest.mark.asyncio
async def test_stale_feed_is_unavailable(feeds, registry, clock):
    member = Member(registry)
    clock.now = OBSERVED + timedelta(seconds=30)
    refusal = await _refusal(_admit(feeds, member))
    assert (refusal.status_code, refusal.detail["code"]) == (
        503,
        "standing_unavailable",
    )


@pytest.mark.asyncio
async def test_unqualified_clock_is_unavailable(feeds, registry, clock):
    member = Member(registry)
    clock.now = None
    refusal = await _refusal(_admit(feeds, member))
    assert (refusal.status_code, refusal.detail["code"]) == (
        503,
        "standing_unavailable",
    )


@pytest.mark.asyncio
async def test_applied_deny_is_standing_denied(feeds, registry, clock):
    member = Member(registry)
    payload = member.payload()
    registry.invalidate(member.handle)
    later = OBSERVED + timedelta(seconds=5)
    feeds.follower(registry.issuer).view.apply(
        registry.range(0, observed=later), now=Clock(later)()
    )
    clock.now = later
    refusal = await _refusal(_admit(feeds, member, payload=payload))
    assert (refusal.status_code, refusal.detail["code"]) == (403, "standing_denied")


@pytest.mark.asyncio
async def test_expired_statement_is_standing_invalid(feeds, registry, clock):
    member = Member(registry)
    payload = member.payload()
    deadline = OBSERVED + timedelta(minutes=30)
    feeds.follower(registry.issuer).view.apply(
        registry.range(0, observed=deadline - timedelta(seconds=1)),
        now=Clock(deadline)(),
    )
    clock.now = deadline
    refusal = await _refusal(_admit(feeds, member, payload=payload))
    assert (refusal.status_code, refusal.detail["code"]) == (401, "standing_invalid")


class _UnreachableRegistry:
    """A registry whose feed cannot be read: the network is down."""

    async def read_range(self, after: int | None, mark: str | None) -> dict:
        from awid.registry_types import RegistryError

        raise RegistryError("registry unreachable", status_code=503)


@pytest.mark.asyncio
async def test_cold_view_anchors_on_the_statement_and_is_unavailable(registry, clock):
    # The cold request reads the suffix at once; while it cannot, it refuses.
    member = Member(registry)
    feeds = StandingFeeds(clock=clock)
    follower = FeedFollower(
        issuer=registry.issuer,
        reader=_UnreachableRegistry(),
        clock=clock,
        pinned_key=registry.verify_key,
    )
    feeds.add(follower)
    refusal = await _refusal(_admit(feeds, member))
    assert (refusal.status_code, refusal.detail["code"]) == (
        503,
        "standing_unavailable",
    )
    assert follower.view.resume_after() == registry.head


@pytest.mark.asyncio
async def test_recheck_after_a_lock_wait_applies_a_deny_that_arrived_meanwhile(
    feeds, registry, clock
):
    from aweb.standing_admission import recheck_member_standing

    member = Member(registry)
    admitted = await _admit(feeds, member)
    recheck_member_standing(feeds, admitted)
    registry.invalidate(member.handle)
    later = OBSERVED + timedelta(seconds=5)
    feeds.follower(registry.issuer).view.apply(
        registry.range(0, observed=later), now=Clock(later)()
    )
    clock.now = later
    with pytest.raises(HTTPException) as refused:
        recheck_member_standing(feeds, admitted)
    assert (refused.value.status_code, refused.value.detail["code"]) == (
        403,
        "standing_denied",
    )


@pytest.mark.asyncio
async def test_a_receipt_from_before_a_key_change_refuses_on_recheck(
    feeds, registry, clock
):
    from nacl.signing import SigningKey

    from aweb.standing_admission import recheck_member_standing

    member = Member(registry)
    admitted = await _admit(feeds, member)
    feeds.follower(registry.issuer).view.rekey(bytes(SigningKey.generate().verify_key))
    with pytest.raises(HTTPException) as refused:
        recheck_member_standing(feeds, admitted)
    assert (refused.value.status_code, refused.value.detail["code"]) == (
        401,
        "standing_invalid",
    )


@pytest.mark.asyncio
async def test_an_unpinned_bad_signature_signals_a_key_reread(registry, clock):
    member = Member(registry)
    feeds = StandingFeeds(clock=clock)
    follower = FeedFollower(issuer=registry.issuer, reader=None, clock=clock)
    follower.registry_key = Registry().verify_key
    follower.view = FeedView(issuer=registry.issuer, registry_key=follower.registry_key)
    feeds.add(follower)
    refusal = await _refusal(_admit(feeds, member))
    assert (refusal.status_code, refusal.detail["code"]) == (
        503,
        "standing_unavailable",
    )
    assert follower._refresh_requests > follower._refresh_served


@pytest.mark.asyncio
async def test_a_pinned_bad_signature_is_invalid(registry, clock):
    member = Member(registry)
    feeds = StandingFeeds(clock=clock)
    follower = FeedFollower(
        issuer=registry.issuer,
        reader=None,
        clock=clock,
        pinned_key=Registry().verify_key,
    )
    feeds.add(follower)
    refusal = await _refusal(_admit(feeds, member))
    assert (refusal.status_code, refusal.detail["code"]) == (401, "standing_invalid")


@pytest.mark.asyncio
@pytest.mark.parametrize("shape", ["object", "two", "empty"])
async def test_standing_is_exactly_one_team_statement(feeds, registry, shape):
    member = Member(registry)
    statement = member.payload()["standing"][0]
    standing = {"object": statement, "two": [statement, statement], "empty": []}[shape]
    refusal = await _refusal(
        _admit(feeds, member, payload={"v": 2, "team_id": TEAM, "standing": standing})
    )
    assert (refusal.status_code, refusal.detail["code"]) == (401, "standing_invalid")


# Review return 1, item 5: the production clock seam and configured pins.


class Sources:
    """Process-local clock inputs: the system wall clock, a suspend-inclusive
    elapsed clock, and the time owner's latest evidence (its UTC and bound at
    acquisition, when it was acquired, and its drift)."""

    def __init__(self) -> None:
        self.wall = 1_800_000_000.0
        self.mono = 100.0
        self.error_bound: float | None = 0.05
        self.acquired_at = 100.0
        # UTC and elapsed are acquired together; set wall, then reacquire().
        self.acquired_utc = self.wall
        self.drift = 0.0001

    def advance(self, seconds: float) -> None:
        self.wall += seconds
        self.mono += seconds

    def reacquire(self, error_bound: float = 0.05) -> None:
        self.error_bound = error_bound
        self.acquired_at = self.mono
        self.acquired_utc = self.wall

    def evidence(self):
        from awid.standing_clock import ClockEvidence

        if self.error_bound is None:
            return None
        return ClockEvidence(
            utc_at_acquisition=self.acquired_utc,
            error_bound=self.error_bound,
            acquired_at=self.acquired_at,
            drift_bound=self.drift,
            provenance="test time owner",
        )


def _clock(sources: "Sources", ceiling: float = 0.5):
    from awid.standing_clock import QualifiedClock

    return QualifiedClock(
        elapsed=lambda: sources.mono,
        evidence=sources.evidence,
        ceiling=ceiling,
    )


def test_without_a_time_owner_the_clock_is_unqualified():
    from awid.standing_clock import QualifiedClock

    assert QualifiedClock()() is None


def test_a_bounded_reading_is_an_interval_around_the_acquired_time():
    sources = Sources()
    clock = _clock(sources)
    now = clock()
    assert now is not None
    assert now.latest - now.earliest == timedelta(seconds=0.1)
    middle = now.earliest + (now.latest - now.earliest) / 2
    assert middle.timestamp() == pytest.approx(sources.wall)
    assert now.provenance == "test time owner"


def test_the_interval_is_carried_forward_on_the_elapsed_clock():
    sources = Sources()
    clock = _clock(sources)
    first = clock()
    sources.advance(10.0)
    later = clock()
    shift = (later.earliest + (later.latest - later.earliest) / 2) - (
        first.earliest + (first.latest - first.earliest) / 2
    )
    assert shift.total_seconds() == pytest.approx(10.0)


def test_uncertainty_grows_from_the_evidence_and_a_poll_cannot_restart_it():
    sources = Sources()
    clock = _clock(sources)
    first = clock()
    sources.advance(1000.0)
    later = clock()
    # 0.05 s at acquisition, plus 0.1 ms per second over 1000 s.
    assert (later.latest - later.earliest).total_seconds() == pytest.approx(0.3)
    assert (first.latest - first.earliest).total_seconds() == pytest.approx(0.1)


def test_unknown_or_excessive_error_is_unqualified():
    sources = Sources()
    sources.error_bound = None
    assert _clock(sources)() is None
    sources = Sources()
    sources.error_bound = 0.6
    assert _clock(sources)() is None


@pytest.mark.parametrize("step", [5.0, -5.0, 0.25, -0.25])
def test_a_wall_clock_step_does_not_move_the_interval(step):
    sources = Sources()
    clock = _clock(sources)
    before = clock()
    sources.wall += step
    after = clock()
    assert (after.earliest, after.latest) == (before.earliest, before.latest)


def test_an_elapsed_clock_that_goes_back_stays_unqualified_until_restart():
    sources = Sources()
    clock = _clock(sources)
    assert clock() is not None
    # The elapsed clock runs backwards: it cannot be trusted in this process.
    sources.mono -= 50.0
    assert clock() is None
    sources.advance(1.0)
    sources.reacquire()
    sources.advance(0.5)
    # Even evidence acquired on the reset clock does not requalify it.
    assert clock() is None
    # A new process starts a new clock, which the new evidence qualifies.
    assert _clock(sources)() is not None


def test_only_evidence_acquired_after_the_fault_restores_the_clock():
    sources = Sources()
    clock = _clock(sources)
    assert clock() is not None
    sources.error_bound = 0.6
    assert clock() is None
    sources.error_bound = 0.05
    # The evidence the fault was detected with cannot clear it.
    assert clock() is None
    sources.advance(1.0)
    sources.reacquire()
    sources.advance(0.1)
    restored = clock()
    assert restored is not None
    middle = restored.earliest + (restored.latest - restored.earliest) / 2
    assert middle.timestamp() == pytest.approx(sources.wall)


def test_lost_evidence_stays_unqualified_until_new_evidence():
    sources = Sources()
    clock = _clock(sources)
    assert clock() is not None
    sources.error_bound = None
    assert clock() is None
    sources.error_bound = 0.05
    sources.advance(1.0)
    # The same, older evidence returns: still before the fault.
    assert clock() is None
    sources.reacquire()
    sources.advance(0.1)
    assert clock() is not None


def test_through_loss_and_recovery_stale_feeds_and_expired_statements_refuse(
    registry,
):
    from awid.did import did_key_from_signing_key
    from nacl.signing import SigningKey

    from awid.member_standing import (
        StandingRefusal,
        StandingRefusalReason,
        verify_statement,
    )

    sources = Sources()
    sources.wall = OBSERVED.timestamp() + 1.0
    sources.reacquire()
    clock = _clock(sources)
    member = did_key_from_signing_key(bytes(SigningKey.generate()))
    statement = verify_statement(
        registry.statement(cut=0, handle=registry.new_handle(), member_did_key=member),
        issuer=registry.issuer,
        registry_key=registry.verify_key,
        certificate_fingerprint="a" * 64,
        member_did_key=member,
    )
    view = FeedView(issuer=registry.issuer, registry_key=registry.verify_key)
    view.apply(registry.range(0, observed=OBSERVED), now=clock())
    view.admit(statement, now=clock(), generation=view.generation)

    def refused(reason):
        with pytest.raises(StandingRefusal) as raised:
            view.admit(statement, now=clock(), generation=view.generation)
        assert raised.value.reason is reason

    sources.error_bound = None
    refused(StandingRefusalReason.CLOCK_UNQUALIFIED)
    sources.error_bound = 0.05
    sources.advance(39.0)
    refused(StandingRefusalReason.CLOCK_UNQUALIFIED)
    sources.reacquire()
    sources.advance(0.1)
    refused(StandingRefusalReason.STALE)
    sources.advance(31 * 60.0)
    sources.reacquire()
    sources.advance(0.1)
    refused(StandingRefusalReason.EXPIRED)


@pytest.mark.asyncio
async def test_a_configured_origin_pin_reaches_the_production_follower(monkeypatch):
    import json

    from awid.did import did_key_from_signing_key
    from nacl.signing import SigningKey

    from aweb.standing_admission import build_standing_feeds

    key = SigningKey.generate()
    monkeypatch.setenv(
        "AWEB_STANDING_KEY_PINS",
        json.dumps({"https://registry.example": did_key_from_signing_key(bytes(key))}),
    )
    from awid.registry import RegistryClient

    registry_client = RegistryClient(registry_url="https://registry.example")
    feeds = build_standing_feeds(registry_client)
    try:
        follower = feeds.follower("https://registry.example")
        assert follower.pinned
        assert follower.registry_key == bytes(key.verify_key)
    finally:
        await feeds.aclose()
        await registry_client.aclose()


@pytest.mark.skipif(
    not hasattr(time, "CLOCK_BOOTTIME"), reason="the server's elapsed clock is Linux's"
)
@pytest.mark.asyncio
async def test_the_production_feeds_read_the_kernels_clock(monkeypatch):
    from awid.registry import RegistryClient
    from awid.standing_clock import ClockEvidence

    from aweb import standing_admission

    monkeypatch.setattr(
        standing_admission,
        "kernel_clock_evidence",
        lambda: ClockEvidence(
            utc_at_acquisition=OBSERVED.timestamp(),
            error_bound=standing_admission.KERNEL_CLOCK_CEILING - 0.01,
            acquired_at=time.clock_gettime(time.CLOCK_BOOTTIME),
            drift_bound=0.0,
            provenance="a synchronised kernel",
        ),
    )
    registry_client = RegistryClient(registry_url="https://registry.example")
    feeds = standing_admission.build_standing_feeds(registry_client)
    try:
        now = feeds.clock()
        assert now is not None
        assert now.provenance == "a synchronised kernel"
    finally:
        await feeds.aclose()
        await registry_client.aclose()


@pytest.mark.parametrize("warm", [True, False], ids=["warm", "first-read"])
@pytest.mark.parametrize("step", [0.0, -0.25], ids=["no-step", "quarter-second-back"])
def test_a_subtolerance_step_cannot_admit_after_the_signed_deadline(
    registry, warm, step
):
    """Review regression f6ed7a19: an aged bound must stay anchored to its
    acquisition, so a wall-clock step cannot move the interval off UTC."""
    from datetime import timezone

    from awid.did import did_key_from_signing_key
    from nacl.signing import SigningKey

    from awid.member_standing import (
        StandingRefusal,
        StandingRefusalReason,
        verify_statement,
    )
    from awid.standing_clock import TimeInterval

    sources = Sources()
    sources.wall = OBSERVED.timestamp() + 1.0
    sources.reacquire()
    clock = _clock(sources)
    member = did_key_from_signing_key(bytes(SigningKey.generate()))
    statement = verify_statement(
        registry.statement(cut=0, handle=registry.new_handle(), member_did_key=member),
        issuer=registry.issuer,
        registry_key=registry.verify_key,
        certificate_fingerprint="a" * 64,
        member_did_key=member,
    )
    view = FeedView(issuer=registry.issuer, registry_key=registry.verify_key)
    acquired_utc = datetime.fromtimestamp(sources.wall, timezone.utc)
    acquisition = TimeInterval(
        acquired_utc - timedelta(seconds=sources.error_bound),
        acquired_utc + timedelta(seconds=sources.error_bound),
        "test time owner at acquisition",
    )
    initial = clock() if warm else acquisition
    view.apply(registry.range(0, observed=OBSERVED), now=initial)
    view.admit(statement, now=initial, generation=view.generation)

    # UTC and the elapsed clock advance normally. Only the system wall clock
    # steps back; the time owner's original observation is not renewed.
    sources.advance(29.10)
    true_utc = acquired_utc + timedelta(seconds=29.10)
    sources.wall += step
    assert true_utc >= OBSERVED + timedelta(seconds=30)
    reading = clock()
    with pytest.raises(StandingRefusal) as refused:
        view.admit(statement, now=reading, generation=view.generation)
    assert refused.value.reason in {
        StandingRefusalReason.STALE,
        StandingRefusalReason.CLOCK_UNQUALIFIED,
    }


@pytest.mark.parametrize("field", ["error_bound", "drift_bound", "acquired_at"])
def test_nonfinite_time_owner_evidence_is_unqualified(field):
    """Review regression f6ed7a19: a non-finite observation is unqualified."""
    from dataclasses import replace

    from awid.standing_clock import QualifiedClock

    sources = Sources()
    invalid = replace(sources.evidence(), **{field: float("nan")})
    clock = QualifiedClock(
        elapsed=lambda: sources.mono,
        evidence=lambda: invalid,
        ceiling=0.5,
    )
    assert clock() is None


@pytest.mark.parametrize("warm", [True, False], ids=["warm", "first-read"])
def test_the_actual_original_acquisition_anchors_the_first_poll(warm):
    """Review regression 3661c882: UTC and elapsed are acquired together."""
    from awid.standing_clock import QualifiedClock

    sources = Sources()
    sources.wall = OBSERVED.timestamp() + 1.0
    sources.reacquire()
    original = sources.evidence()
    clock = QualifiedClock(
        elapsed=lambda: sources.mono, evidence=lambda: original, ceiling=0.5
    )
    if warm:
        assert clock() is not None
    sources.advance(29.1)
    sources.wall -= 0.25
    reading = clock()
    actual = OBSERVED + timedelta(seconds=30.1)
    assert reading is not None
    assert reading.earliest <= actual <= reading.latest


@pytest.mark.parametrize(
    "rollback", [0.0, 10.0], ids=["no-reset", "reset-above-acquisition"]
)
def test_an_elapsed_reset_cannot_reopen_a_stale_feed(registry, rollback):
    """Review regression 3661c882."""
    from awid.did import did_key_from_signing_key
    from nacl.signing import SigningKey

    from awid.member_standing import (
        StandingRefusal,
        StandingRefusalReason,
        verify_statement,
    )

    sources = Sources()
    sources.wall = OBSERVED.timestamp() + 1.0
    sources.reacquire()
    clock = _clock(sources)
    member = did_key_from_signing_key(bytes(SigningKey.generate()))
    statement = verify_statement(
        registry.statement(cut=0, handle=registry.new_handle(), member_did_key=member),
        issuer=registry.issuer,
        registry_key=registry.verify_key,
        certificate_fingerprint="a" * 64,
        member_did_key=member,
    )
    view = FeedView(issuer=registry.issuer, registry_key=registry.verify_key)
    view.apply(registry.range(0, observed=OBSERVED), now=clock())
    view.admit(statement, now=clock(), generation=view.generation)
    sources.advance(31.0)  # True UTC is now observation + 32 seconds.
    with pytest.raises(StandingRefusal) as expired_view:
        view.admit(statement, now=clock(), generation=view.generation)
    assert expired_view.value.reason is StandingRefusalReason.STALE
    sources.mono -= rollback
    assert sources.mono >= sources.acquired_at
    with pytest.raises(StandingRefusal) as refused:
        view.admit(statement, now=clock(), generation=view.generation)
    assert refused.value.reason is (
        StandingRefusalReason.CLOCK_UNQUALIFIED
        if rollback
        else StandingRefusalReason.STALE
    )


def test_a_nonfinite_elapsed_fault_does_not_resume_on_the_old_evidence():
    """Review regression 3661c882."""
    sources = Sources()
    clock = _clock(sources)
    assert clock() is not None
    sources.mono = float("nan")
    assert clock() is None
    sources.mono = 101.0
    assert clock() is None


@pytest.mark.parametrize("utc", [1_800_000_000_000.0, -1e20])
def test_a_finite_unrepresentable_utc_is_an_unqualified_reading(utc):
    """Review regression 3661c882."""
    from dataclasses import replace

    from awid.standing_clock import QualifiedClock

    sources = Sources()
    observation = replace(sources.evidence(), utc_at_acquisition=utc)
    clock = QualifiedClock(
        elapsed=lambda: sources.mono, evidence=lambda: observation, ceiling=0.5
    )
    assert clock() is None


@pytest.mark.parametrize("reset", [False, True], ids=["continuous", "elapsed-reset"])
def test_prefault_evidence_cannot_requalify_after_elapsed_catches_up(registry, reset):
    """Review regression c0f26a62: an elapsed discontinuity is terminal."""
    from awid.did import did_key_from_signing_key
    from nacl.signing import SigningKey

    from awid.member_standing import (
        StandingRefusal,
        StandingRefusalReason,
        verify_statement,
    )

    sources = Sources()
    sources.wall = OBSERVED.timestamp() + 1.0
    sources.reacquire()
    clock = _clock(sources)
    member = did_key_from_signing_key(bytes(SigningKey.generate()))
    statement = verify_statement(
        registry.statement(cut=0, handle=registry.new_handle(), member_did_key=member),
        issuer=registry.issuer,
        registry_key=registry.verify_key,
        certificate_fingerprint="a" * 64,
        member_did_key=member,
    )
    view = FeedView(issuer=registry.issuer, registry_key=registry.verify_key)
    view.apply(registry.range(0, observed=OBSERVED), now=clock())
    sources.advance(31.0)  # UTC +32; the consumer's last sound reading becomes 131.
    head_observation = OBSERVED + timedelta(seconds=30)
    view.apply(registry.range(0, observed=head_observation), now=clock())
    view.admit(statement, now=clock(), generation=view.generation)

    sources.advance(9.0)  # UTC +41, elapsed 140: acquired before the fault.
    sources.reacquire()
    assert sources.acquired_at == 140.0
    sources.advance(1.0)  # UTC +42, elapsed 141.
    if reset:
        sources.mono -= 20.0
        assert clock() is None  # 121 < the last consumer reading 131.
    else:
        view.admit(statement, now=clock(), generation=view.generation)

    sources.advance(20.0)  # True UTC +62: the signed observation +30 is now stale.
    assert sources.acquired_at == 140.0  # No post-fault evidence was acquired.
    assert sources.wall == pytest.approx((OBSERVED + timedelta(seconds=62)).timestamp())
    reading = clock()
    with pytest.raises(StandingRefusal) as refused:
        view.admit(statement, now=reading, generation=view.generation)
    assert refused.value.reason in {
        StandingRefusalReason.CLOCK_UNQUALIFIED,
        StandingRefusalReason.STALE,
    }
