"""Member standing statements and the registry feed view (aeal.5.4).

The cases follow the trust model's paired standing cases
(docs/spec/trust-model/README.md, rows 80-87): each admitted case has refused
neighbours that change one input. Statements and feed ranges are signed here
with the registry's real Ed25519 key in the normative wire forms
(docs/awid-sot.md, "Member standing statements" and "Registry revocation
feed").
"""

import base64
import secrets
from datetime import datetime, timedelta, timezone

import pytest
from nacl.signing import SigningKey

from awid.did import did_key_from_signing_key
from awid.signing import canonical_json_bytes

from awid.member_standing import (
    FeedView,
    StandingRefusal,
    StandingRefusalReason,
    verify_statement,
)


ISSUER = "https://registry.example"
OTHER_ISSUER = "https://other-registry.example"
FINGERPRINT = "a" * 64
OBSERVED = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)


def _at(moment: datetime):
    """An exact time: a test models zero clock uncertainty explicitly."""
    from awid.standing_clock import TimeInterval

    return TimeInterval(moment, moment, "exact test time")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _utc(moment: datetime) -> str:
    return (
        moment.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _sign(key: SigningKey, purpose: bytes, claims: dict) -> dict:
    signature = key.sign(purpose + canonical_json_bytes(claims)).signature
    return {**claims, "signature": _b64url(signature)}


class Registry:
    """A registry key and committed feed, signed in the wire forms."""

    def __init__(self, issuer: str = ISSUER) -> None:
        self.issuer = issuer
        self.key = SigningKey.generate()
        self.handles: list[str] = []

    @property
    def verify_key(self) -> bytes:
        return bytes(self.key.verify_key)

    def new_handle(self) -> str:
        return _b64url(secrets.token_bytes(16))

    def invalidate(self, handle: str) -> int:
        self.handles.append(handle)
        return len(self.handles)

    @property
    def head(self) -> int:
        return len(self.handles)

    def statement(
        self,
        *,
        cut: int,
        handle: str,
        observed: datetime = OBSERVED,
        member_did_key: str,
        fingerprint: str = FINGERPRINT,
        **overrides,
    ) -> dict:
        claims = {
            "certificate_sha256": fingerprint,
            "member_did_key": member_did_key,
            "issuer": self.issuer,
            "cut": str(cut),
            "handle": handle,
            "expires_at": _utc(observed + timedelta(minutes=30)),
        }
        claims.update(overrides)
        return _sign(self.key, b"aweb.member-standing/1\n", claims)

    def range(
        self, after: int, *, observed: datetime | None, cut: int | None = None
    ) -> dict:
        cut = self.head if cut is None else cut
        claims = {
            "issuer": self.issuer,
            "after": str(after),
            "cut": str(cut),
            "handles": self.handles[after:cut],
            "observed_at": None
            if observed is None or cut != self.head
            else _utc(observed),
        }
        return _sign(self.key, b"aweb.revocation-feed/1\n", claims)


@pytest.fixture
def registry() -> Registry:
    return Registry()


@pytest.fixture
def member_key() -> str:
    return did_key_from_signing_key(bytes(SigningKey.generate()))


def _verify(registry: Registry, raw: dict, member_key: str, **overrides):
    arguments = {
        "issuer": registry.issuer,
        "registry_key": registry.verify_key,
        "certificate_fingerprint": FINGERPRINT,
        "member_did_key": member_key,
    }
    arguments.update(overrides)
    return verify_statement(raw, **arguments)


def _refused(reason: StandingRefusalReason, action) -> None:
    with pytest.raises(StandingRefusal) as refused:
        action()
    assert refused.value.reason is reason


def _view_at(registry: Registry, *, observed: datetime = OBSERVED) -> FeedView:
    view = FeedView(issuer=registry.issuer, registry_key=registry.verify_key)
    view.apply(registry.range(0, observed=observed), now=_at(observed))
    return view


# Row 81 and 82: the statement's signature, issuer and exact binding.


def test_statement_binds_issuer_certificate_and_member(registry, member_key):
    handle = registry.new_handle()
    statement = _verify(
        registry,
        registry.statement(cut=0, handle=handle, member_did_key=member_key),
        member_key,
    )
    assert (statement.cut, statement.handle) == (0, handle)
    assert statement.expires_at == OBSERVED + timedelta(minutes=30)


def test_statement_signed_by_another_registry_refused(registry, member_key):
    raw = Registry().statement(
        cut=0, handle=registry.new_handle(), member_did_key=member_key
    )
    _refused(
        StandingRefusalReason.BAD_SIGNATURE, lambda: _verify(registry, raw, member_key)
    )


def test_statement_from_another_issuer_refused(registry, member_key):
    raw = registry.statement(
        cut=0,
        handle=registry.new_handle(),
        member_did_key=member_key,
        issuer=OTHER_ISSUER,
    )
    _refused(
        StandingRefusalReason.OTHER_ISSUER, lambda: _verify(registry, raw, member_key)
    )


def test_statement_for_another_certificate_refused(registry, member_key):
    raw = registry.statement(
        cut=0,
        handle=registry.new_handle(),
        member_did_key=member_key,
        fingerprint="b" * 64,
    )
    _refused(
        StandingRefusalReason.OTHER_CREDENTIAL,
        lambda: _verify(registry, raw, member_key),
    )


def test_statement_for_another_signer_refused(registry, member_key):
    raw = registry.statement(
        cut=0, handle=registry.new_handle(), member_did_key=member_key
    )
    other_signer = did_key_from_signing_key(bytes(SigningKey.generate()))
    _refused(
        StandingRefusalReason.OTHER_CREDENTIAL,
        lambda: _verify(registry, raw, member_key, member_did_key=other_signer),
    )


def test_tampered_statement_refused(registry, member_key):
    raw = registry.statement(
        cut=0, handle=registry.new_handle(), member_did_key=member_key
    )
    raw["cut"] = "1"
    _refused(
        StandingRefusalReason.BAD_SIGNATURE, lambda: _verify(registry, raw, member_key)
    )


@pytest.mark.parametrize(
    "change",
    [
        {"cut": "01"},
        {"cut": "-1"},
        {"cut": "9223372036854775808"},
        {"handle": _b64url(b"x" * 15)},
        {"handle": _b64url(b"x" * 16) + "="},
        {"expires_at": "2026-11-29T12:30:00+00:00"},
        {"expires_at": "2026-11-29T12:30:00.5Z"},
        {"certificate_sha256": "A" * 64},
        {"extra": "claim"},
    ],
)
def test_non_canonical_statement_refused(registry, member_key, change):
    claims = {"cut": 0, "handle": registry.new_handle(), **change}
    raw = registry.statement(member_did_key=member_key, **claims)
    _refused(
        StandingRefusalReason.MALFORMED, lambda: _verify(registry, raw, member_key)
    )


def test_statement_missing_a_claim_refused(registry, member_key):
    raw = registry.statement(
        cut=0, handle=registry.new_handle(), member_did_key=member_key
    )
    del raw["handle"]
    _refused(
        StandingRefusalReason.MALFORMED, lambda: _verify(registry, raw, member_key)
    )


# Rows 80, 83 and 84: expiry and freshness at the head.


def test_fresh_statement_admits(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = _view_at(registry)
    view.admit(
        statement, generation=view.generation, now=_at(OBSERVED + timedelta(seconds=1))
    )


def test_statement_admits_one_second_before_expiry_and_refuses_at_it(
    registry, member_key
):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    deadline = OBSERVED + timedelta(minutes=30)
    view = _view_at(registry, observed=deadline - timedelta(seconds=10))
    view.admit(
        statement, generation=view.generation, now=_at(deadline - timedelta(seconds=1))
    )
    _refused(
        StandingRefusalReason.EXPIRED,
        lambda: view.admit(statement, generation=view.generation, now=_at(deadline)),
    )


def test_idle_observation_admits_at_29_seconds_and_refuses_at_30(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = _view_at(registry)
    view.admit(
        statement, generation=view.generation, now=_at(OBSERVED + timedelta(seconds=29))
    )
    _refused(
        StandingRefusalReason.STALE,
        lambda: view.admit(
            statement,
            generation=view.generation,
            now=_at(OBSERVED + timedelta(seconds=30)),
        ),
    )


def test_idle_renewal_at_the_unchanged_cut_admits_again(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = _view_at(registry)
    renewed = OBSERVED + timedelta(seconds=40)
    view.apply(registry.range(0, observed=renewed), now=_at(renewed))
    view.admit(
        statement, generation=view.generation, now=_at(renewed + timedelta(seconds=1))
    )


def test_a_full_deny_view_renews_then_refuses_until_it_reaches_the_refused_cut(
    registry, member_key
):
    view = FeedView(
        issuer=registry.issuer, registry_key=registry.verify_key, max_denies=1
    )
    handle = registry.new_handle()
    registry.invalidate(registry.new_handle())
    view.apply(registry.range(0, observed=OBSERVED), now=_at(OBSERVED))
    renewed = OBSERVED + timedelta(seconds=40)
    idle = registry.range(1, observed=renewed)
    raw = registry.statement(
        cut=1, handle=handle, observed=renewed, member_did_key=member_key
    )
    statement = _verify(registry, raw, member_key)
    view.apply(idle, now=_at(renewed))
    view.admit(statement, now=_at(renewed), generation=view.generation)

    registry.invalidate(handle)
    valid_next = registry.range(1, observed=renewed)
    _refused(
        StandingRefusalReason.BAD_RANGE,
        lambda: view.apply(valid_next, now=_at(renewed)),
    )
    view.apply(idle, now=_at(renewed))
    assert view.resume_after() == 1
    _refused(
        StandingRefusalReason.INCOMPLETE,
        lambda: view.admit(statement, now=_at(renewed), generation=view.generation),
    )

    # The earlier deny has expired, but the matching statement is still live.
    recovered = OBSERVED + timedelta(minutes=30, seconds=1)
    view.apply(registry.range(1, observed=recovered), now=_at(recovered))
    assert view.resume_after() == 2
    _refused(
        StandingRefusalReason.DENIED,
        lambda: view.admit(statement, now=_at(recovered), generation=view.generation),
    )
    current = _verify(
        registry,
        registry.statement(
            cut=2,
            handle=registry.new_handle(),
            observed=recovered,
            member_did_key=member_key,
        ),
        member_key,
    )
    view.admit(current, now=_at(recovered), generation=view.generation)


def test_unqualified_time_cannot_free_space_for_another_deny(registry):
    view = FeedView(
        issuer=registry.issuer, registry_key=registry.verify_key, max_denies=1
    )
    registry.invalidate(registry.new_handle())
    view.apply(registry.range(0, observed=OBSERVED), now=None)
    registry.invalidate(registry.new_handle())
    later = OBSERVED + timedelta(minutes=31)
    _refused(
        StandingRefusalReason.BAD_RANGE,
        lambda: view.apply(registry.range(1, observed=later), now=_at(later)),
    )
    assert view.resume_after() == 1


def test_observation_ahead_of_the_clock_refused(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = _view_at(registry)
    _refused(
        StandingRefusalReason.STALE,
        lambda: view.admit(
            statement,
            generation=view.generation,
            now=_at(OBSERVED - timedelta(seconds=1)),
        ),
    )


def test_unqualified_clock_refuses(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = _view_at(registry)
    _refused(
        StandingRefusalReason.CLOCK_UNQUALIFIED,
        lambda: view.admit(statement, generation=view.generation, now=None),
    )


def test_page_ending_before_the_head_does_not_renew_freshness(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = _view_at(registry)
    registry.invalidate(registry.new_handle())
    registry.invalidate(registry.new_handle())
    later = OBSERVED + timedelta(seconds=5)
    view.apply(registry.range(0, observed=later, cut=1), now=_at(later))
    view.admit(statement, generation=view.generation, now=_at(later))
    _refused(
        StandingRefusalReason.STALE,
        lambda: view.admit(
            statement,
            generation=view.generation,
            now=_at(OBSERVED + timedelta(seconds=30)),
        ),
    )


# Row 85: an incomplete prefix, a statement ahead of the applied cut, resync.


def test_no_applied_prefix_refused(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = FeedView(issuer=registry.issuer, registry_key=registry.verify_key)
    _refused(
        StandingRefusalReason.INCOMPLETE,
        lambda: view.admit(statement, generation=view.generation, now=_at(OBSERVED)),
    )


def test_gap_leaves_the_prefix_incomplete_until_resync(registry, member_key):
    registry.invalidate(registry.new_handle())
    view = _view_at(registry)
    registry.invalidate(registry.new_handle())
    registry.invalidate(registry.new_handle())
    later = OBSERVED + timedelta(seconds=5)
    view.apply(registry.range(2, observed=later), now=_at(later))
    statement = _verify(
        registry,
        registry.statement(
            cut=1, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    _refused(
        StandingRefusalReason.INCOMPLETE,
        lambda: view.admit(statement, generation=view.generation, now=_at(later)),
    )
    assert view.resume_after() == 1
    view.apply(registry.range(1, observed=later), now=_at(later))
    view.admit(statement, generation=view.generation, now=_at(later))


def test_statement_ahead_of_the_applied_cut_refused_until_applied(registry, member_key):
    view = _view_at(registry)
    registry.invalidate(registry.new_handle())
    statement = _verify(
        registry,
        registry.statement(
            cut=1, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    _refused(
        StandingRefusalReason.AHEAD,
        lambda: view.admit(statement, generation=view.generation, now=_at(OBSERVED)),
    )
    later = OBSERVED + timedelta(seconds=5)
    view.apply(registry.range(0, observed=later), now=_at(later))
    view.admit(statement, generation=view.generation, now=_at(later))


def test_range_that_is_not_an_extension_leaves_the_view_unchanged(registry, member_key):
    registry.invalidate(registry.new_handle())
    view = _view_at(registry)
    stale = registry.range(0, observed=OBSERVED + timedelta(seconds=5), cut=0)
    view.apply(stale, now=_at(OBSERVED + timedelta(seconds=5)))
    assert view.resume_after() == 1


@pytest.mark.parametrize("change", ["signature", "issuer", "count"])
def test_invalid_range_is_not_applied(registry, change):
    registry.invalidate(registry.new_handle())
    signed = registry.range(0, observed=OBSERVED)
    if change == "signature":
        signed = Registry().range(0, observed=OBSERVED)
        signed["issuer"] = registry.issuer
    elif change == "issuer":
        signed = Registry(OTHER_ISSUER).range(0, observed=OBSERVED)
    else:
        signed = _sign(
            registry.key,
            b"aweb.revocation-feed/1\n",
            {**{k: v for k, v in signed.items() if k != "signature"}, "cut": "2"},
        )
    view = FeedView(issuer=registry.issuer, registry_key=registry.verify_key)
    with pytest.raises(StandingRefusal) as refused:
        view.apply(signed, now=_at(OBSERVED))
    assert refused.value.reason is StandingRefusalReason.BAD_RANGE
    assert view.resume_after() is None


# Row 87: a matching applied deny refuses, whether or not it was seen before.


def test_applied_deny_refuses_its_statement(registry, member_key):
    handle = registry.new_handle()
    statement = _verify(
        registry,
        registry.statement(cut=0, handle=handle, member_did_key=member_key),
        member_key,
    )
    view = _view_at(registry)
    registry.invalidate(handle)
    later = OBSERVED + timedelta(seconds=5)
    view.apply(registry.range(0, observed=later), now=_at(later))
    _refused(
        StandingRefusalReason.DENIED,
        lambda: view.admit(statement, generation=view.generation, now=_at(later)),
    )


def test_deny_applied_before_its_statement_is_seen_still_refuses(registry, member_key):
    handle = registry.new_handle()
    registry.invalidate(handle)
    view = _view_at(registry)
    statement = _verify(
        registry,
        registry.statement(cut=0, handle=handle, member_did_key=member_key),
        member_key,
    )
    _refused(
        StandingRefusalReason.DENIED,
        lambda: view.admit(statement, generation=view.generation, now=_at(OBSERVED)),
    )


def test_deny_is_retained_through_every_matching_statement_expiry(registry, member_key):
    handle = registry.new_handle()
    statement = _verify(
        registry,
        registry.statement(cut=0, handle=handle, member_did_key=member_key),
        member_key,
    )
    registry.invalidate(handle)
    view = _view_at(registry)
    renewed = statement.expires_at - timedelta(seconds=5)
    view.apply(registry.range(1, observed=renewed), now=_at(renewed))
    _refused(
        StandingRefusalReason.DENIED,
        lambda: view.admit(statement, generation=view.generation, now=_at(renewed)),
    )


# The admission floor for a cold consumer (aweb-sot.md, "Local membership
# evidence for standing").


def test_cold_consumer_admits_from_a_statement_floor(registry, member_key):
    for _ in range(3):
        registry.invalidate(registry.new_handle())
    statement = _verify(
        registry,
        registry.statement(
            cut=3, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = FeedView(issuer=registry.issuer, registry_key=registry.verify_key)
    view.begin_at_floor(statement.cut)
    assert view.resume_after() == 3
    _refused(
        StandingRefusalReason.INCOMPLETE,
        lambda: view.admit(statement, generation=view.generation, now=_at(OBSERVED)),
    )
    view.apply(registry.range(3, observed=OBSERVED), now=_at(OBSERVED))
    view.admit(statement, generation=view.generation, now=_at(OBSERVED))


def test_statement_below_the_floor_refused(registry, member_key):
    for _ in range(3):
        registry.invalidate(registry.new_handle())
    older = _verify(
        registry,
        registry.statement(
            cut=1, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = FeedView(issuer=registry.issuer, registry_key=registry.verify_key)
    view.begin_at_floor(3)
    view.apply(registry.range(3, observed=OBSERVED), now=_at(OBSERVED))
    _refused(
        StandingRefusalReason.BELOW_FLOOR,
        lambda: view.admit(older, generation=view.generation, now=_at(OBSERVED)),
    )


def test_floor_never_moves_a_verified_prefix_backward(registry: Registry):
    registry.invalidate(registry.new_handle())
    view = _view_at(registry)
    view.begin_at_floor(0)
    assert view.resume_after() == 1


def test_deny_applied_without_a_known_time_is_retained(registry, member_key):
    handle = registry.new_handle()
    view = _view_at(registry)
    issued = OBSERVED + timedelta(minutes=20)
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=handle, observed=issued, member_did_key=member_key
        ),
        member_key,
    )
    registry.invalidate(handle)
    registry.invalidate(registry.new_handle())
    view.apply(registry.range(0, observed=None, cut=1), now=None)
    renewed = OBSERVED + timedelta(minutes=35)
    view.apply(registry.range(1, observed=renewed), now=_at(renewed))
    _refused(
        StandingRefusalReason.DENIED,
        lambda: view.admit(statement, generation=view.generation, now=_at(renewed)),
    )


# Review return 1, item 1: a registry key change.


def test_key_change_refuses_old_receipts_and_keeps_prefix_and_denies(
    registry, member_key
):
    denied_handle, kept_handle = registry.new_handle(), registry.new_handle()
    old = _verify(
        registry,
        registry.statement(cut=0, handle=kept_handle, member_did_key=member_key),
        member_key,
    )
    view = _view_at(registry)
    generation = view.generation
    view.admit(old, now=_at(OBSERVED), generation=generation)
    registry.invalidate(denied_handle)
    view.apply(registry.range(0, observed=OBSERVED), now=_at(OBSERVED))

    registry.key = SigningKey.generate()
    view.rekey(registry.verify_key)
    _refused(
        StandingRefusalReason.OTHER_KEY,
        lambda: view.admit(old, now=_at(OBSERVED), generation=generation),
    )
    assert view.resume_after() == 1
    fresh = _verify(
        registry,
        registry.statement(cut=1, handle=kept_handle, member_did_key=member_key),
        member_key,
    )
    _refused(
        StandingRefusalReason.STALE,
        lambda: view.admit(fresh, now=_at(OBSERVED), generation=view.generation),
    )
    renewed = OBSERVED + timedelta(seconds=5)
    view.apply(registry.range(1, observed=renewed), now=_at(renewed))
    view.admit(fresh, now=_at(renewed), generation=view.generation)
    denied = _verify(
        registry,
        registry.statement(cut=1, handle=denied_handle, member_did_key=member_key),
        member_key,
    )
    _refused(
        StandingRefusalReason.DENIED,
        lambda: view.admit(denied, now=_at(renewed), generation=view.generation),
    )


# Review return 1, item 6: expiry costs what expires, not every live deny.


def test_idle_renewal_beside_many_retained_denies_stays_cheap(registry):
    import time as clock

    for _ in range(100_000):
        registry.handles.append(registry.new_handle())
    view = _view_at(registry)
    started = clock.monotonic()
    for second in range(3_000):
        moment = OBSERVED + timedelta(seconds=second)
        view.apply(registry.range(registry.head, observed=moment), now=_at(moment))
    elapsed = clock.monotonic() - started
    assert view.resume_after() == 100_000
    assert elapsed < 6.0, (
        f"3,000 idle renewals took {elapsed:.1f}s beside 100,000 denies"
    )


# The clock is an interval [earliest, latest] (protocol coordination 8a18fb07):
# admission needs earliest >= the observation and latest before both the
# expiry and the observation plus 30 seconds.


def _around(moment: datetime, seconds: float):
    from awid.standing_clock import TimeInterval

    return TimeInterval(
        moment - timedelta(seconds=seconds),
        moment + timedelta(seconds=seconds),
        "bounded test time",
    )


def test_a_time_that_may_be_past_the_freshness_edge_refuses(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = _view_at(registry)
    # The wall time reads 29.75 s after the observation; the true time may be 30.25 s.
    _refused(
        StandingRefusalReason.STALE,
        lambda: view.admit(
            statement,
            generation=view.generation,
            now=_around(OBSERVED + timedelta(seconds=29.75), 0.5),
        ),
    )
    view.admit(
        statement,
        generation=view.generation,
        now=_around(OBSERVED + timedelta(seconds=29.25), 0.5),
    )


def test_a_time_that_may_precede_the_observation_refuses(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = _view_at(registry)
    _refused(
        StandingRefusalReason.STALE,
        lambda: view.admit(
            statement,
            generation=view.generation,
            now=_around(OBSERVED + timedelta(seconds=0.25), 0.5),
        ),
    )


@pytest.mark.parametrize("bound", [0.05, 1.5])
@pytest.mark.parametrize("milliseconds", [0, 10, 30, 49, 51, 500])
def test_an_observation_not_yet_provably_past_leaves_the_ones_before_it(
    registry, member_key, bound, milliseconds
):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = _view_at(registry)
    for second in range(1, 4):
        moment = OBSERVED + timedelta(seconds=second, milliseconds=milliseconds)
        view.apply(
            registry.range(0, observed=moment.replace(microsecond=0)),
            now=_around(moment, bound),
        )
    view.admit(statement, generation=view.generation, now=_around(moment, bound))


def test_an_earlier_observation_admits_nothing_the_later_range_revoked(
    registry, member_key
):
    revoked_handle = registry.new_handle()
    revoked, kept = (
        _verify(
            registry,
            registry.statement(cut=0, handle=handle, member_did_key=member_key),
            member_key,
        )
        for handle in (revoked_handle, registry.new_handle())
    )
    view = _view_at(registry)
    registry.invalidate(revoked_handle)
    later = OBSERVED + timedelta(seconds=5)
    now = _around(later, 0.5)
    view.apply(registry.range(0, observed=later), now=now)
    view.admit(kept, generation=view.generation, now=now)
    _refused(
        StandingRefusalReason.DENIED,
        lambda: view.admit(revoked, generation=view.generation, now=now),
    )


def test_an_earlier_observation_keeps_its_own_thirty_seconds(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    view = _view_at(registry)
    # Neither time below proves the second observation past. The first is
    # surely under 30 s old at 29.2 s, and may be over it at 29.5 s.
    now = _around(OBSERVED + timedelta(seconds=29.2), 0.7)
    view.apply(registry.range(0, observed=OBSERVED + timedelta(seconds=29)), now=now)
    view.admit(statement, generation=view.generation, now=now)
    _refused(
        StandingRefusalReason.STALE,
        lambda: view.admit(
            statement,
            generation=view.generation,
            now=_around(OBSERVED + timedelta(seconds=29.5), 0.7),
        ),
    )


def test_observations_do_not_accumulate(registry):
    view = _view_at(registry)
    for second in range(300):
        moment = OBSERVED + timedelta(seconds=second)
        view.apply(registry.range(0, observed=moment), now=_around(moment, 0.5))
    assert len(view._observations) <= 31
    for second in range(300, 600):
        moment = OBSERVED + timedelta(seconds=second)
        view.apply(registry.range(0, observed=moment), now=None)
    assert len(view._observations) == 1


def test_a_time_that_may_be_past_the_expiry_refuses(registry, member_key):
    statement = _verify(
        registry,
        registry.statement(
            cut=0, handle=registry.new_handle(), member_did_key=member_key
        ),
        member_key,
    )
    deadline = OBSERVED + timedelta(minutes=30)
    view = _view_at(registry, observed=deadline - timedelta(seconds=10))
    _refused(
        StandingRefusalReason.EXPIRED,
        lambda: view.admit(
            statement,
            generation=view.generation,
            now=_around(deadline - timedelta(seconds=0.25), 0.5),
        ),
    )
    view.admit(
        statement,
        generation=view.generation,
        now=_around(deadline - timedelta(seconds=1), 0.5),
    )


def test_a_deny_is_retained_from_the_latest_possible_time(registry, member_key):
    handle = registry.new_handle()
    view = _view_at(registry)
    registry.invalidate(handle)
    applied_at = OBSERVED + timedelta(seconds=10)
    view.apply(registry.range(0, observed=applied_at), now=_around(applied_at, 0.5))
    # A matching statement may have been observed as late as applied_at + 0.5 s,
    # so the deny lasts until then plus the statement lifetime. Expiry refuses
    # such a statement first, so this reads the view's retained deny directly.
    retained_until = applied_at + timedelta(seconds=0.5) + timedelta(minutes=30)
    almost = retained_until - timedelta(seconds=0.25)
    view.apply(registry.range(1, observed=almost), now=_around(almost, 0.5))
    assert handle in view._denies
    surely_past = retained_until + timedelta(seconds=1)
    view.apply(registry.range(1, observed=surely_past), now=_around(surely_past, 0.5))
    assert handle not in view._denies
