"""The background feed follower against the real registry feed (aeal.5.4).

The registry app signs real ranges from committed credential changes
(awid_service.standing_feed). The follower discovers the registry key, stays
cold until a verified statement anchors it, never pages from position 0 by
default, and applies real removals as denies (docs/aweb-sot.md, "Local
membership evidence for standing").
"""

import base64
from contextlib import aclosing
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest
from awid.did import did_key_from_signing_key, generate_keypair
from awid.dns_verify import DomainAuthority
from awid.registry import RegistryClient
from awid.signing import canonical_json_bytes
from awid_service.deps import get_domain_verifier
from awid_service.standing_feed import StandingSigner
from nacl.signing import SigningKey
from test_awid_transport import awid as awid, db_infra as db_infra
from test_cli_never_grants import registry_listener
from registry_without_marks import WithoutMarks
from test_dashboard_privacy import privacy_app as privacy_app
from test_messages_http import _encode_certificate, _make_certificate, _make_keypair

from awid.member_standing import (
    FeedFollower,
    RegistryFeedReader,
    StandingRefusal,
    StandingRefusalReason,
    verify_statement,
)

__all__ = ["awid", "db_infra", "privacy_app"]

ISSUER = "https://registry.example"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _qualified_now():
    """An exact time: the test models zero clock uncertainty explicitly."""
    from awid.standing_clock import TimeInterval

    moment = datetime.now(timezone.utc)
    return TimeInterval(moment, moment, "exact test time")


def _statement(seed: bytes, *, cut: int, handle: bytes, member: str) -> dict:
    observed = datetime.now(timezone.utc).replace(microsecond=0)
    claims = {
        "certificate_sha256": "c" * 64,
        "member_did_key": member,
        "issuer": ISSUER,
        "cut": str(cut),
        "handle": _b64url(handle),
        "expires_at": (observed + timedelta(minutes=30))
        .isoformat()
        .replace("+00:00", "Z"),
    }
    signature = (
        SigningKey(seed)
        .sign(b"aweb.member-standing/1\n" + canonical_json_bytes(claims))
        .signature
    )
    return {**claims, "signature": _b64url(signature)}


class Registry:
    def __init__(self, env, writer, name):
        self.env, self.writer, self.name = env, writer, name

    async def member(self):
        _sk, _, did_key = _make_keypair()
        cert = _make_certificate(
            self.env.team_sk,
            self.env.team_did,
            did_key,
            team_id=self.name + ":example.test",
            alias="m" + uuid4().hex[:8],
            identity_scope="local",
            certificate_id="follow-" + uuid4().hex,
        )
        await self.writer.register_team_certificate(
            "example.test",
            self.name,
            team_controller_signing_key=self.env.team_sk,
            certificate_id=cert["certificate_id"],
            member_did_key=did_key,
            member_did_aw=None,
            member_address=None,
            alias=cert["alias"],
            identity_scope="local",
            certificate=_encode_certificate(cert),
        )
        handle = await self.env.registry_db.fetch_value(
            "SELECT standing_handle FROM {{tables.team_certificates}} WHERE certificate_id=$1",
            cert["certificate_id"],
        )
        return cert["certificate_id"], did_key, bytes(handle)

    async def remove(self, certificate_id):
        await self.writer.revoke_team_certificate(
            "example.test",
            self.name,
            team_controller_signing_key=self.env.team_sk,
            certificate_id=certificate_id,
        )

    async def head(self) -> int:
        return await self.env.registry_db.fetch_value(
            "SELECT position FROM {{tables.standing_feed_head}} WHERE singleton"
        )


@pytest.fixture
def signer_seed():
    seed, _public = generate_keypair()
    return seed


async def _team(env, writer, origin):
    async def namespace_authority(domain: str) -> DomainAuthority:
        return DomainAuthority(env.namespace_did, origin, "_awid.example.test")

    env.registry_app.dependency_overrides[get_domain_verifier] = lambda: (
        namespace_authority
    )
    name = "follow-" + uuid4().hex[:12]
    await writer.register_team(
        domain="example.test",
        name=name,
        display_name="Feed follower",
        team_did_key=env.team_did,
        visibility="public",
        namespace_controller_signing_key=env.namespace_sk,
    )
    return Registry(env, writer, name)


class _RecordingTransport(httpx.ASGITransport):
    """The real registry app, recording each request path for the test."""

    def __init__(self, app, reads: list[str], on_response=None) -> None:
        super().__init__(app=app)
        self._reads = reads
        self._on_response = on_response

    async def handle_async_request(self, request):
        self._reads.append(
            request.url.path
            + ("?" + request.url.query.decode() if request.url.query else "")
        )
        response = await super().handle_async_request(request)
        if self._on_response is not None:
            await self._on_response(request)
        return response


def _feed_client(
    env, reads: list[str], on_response=None, *, marks=True
) -> RegistryClient:
    """A real registry client reading the feed from the real registry app."""
    transport = _RecordingTransport(env.registry_app, reads, on_response)
    return RegistryClient(
        registry_url=ISSUER, transport=transport if marks else WithoutMarks(transport)
    )


@pytest.mark.asyncio
async def test_follower_anchors_on_a_statement_and_applies_a_real_removal(
    privacy_app, signer_seed
):
    env = privacy_app
    env.registry_app.state.standing_signer = StandingSigner(
        ISSUER, signer_seed, did_key_from_signing_key(signer_seed)
    )
    async with registry_listener(env) as (writer, origin):
        registry = await _team(env, writer, origin)
        certificate_id, member, handle = await registry.member()
        reads: list[str] = []
        async with aclosing(_feed_client(env, reads, marks=False)) as http:
            follower = FeedFollower(
                issuer=ISSUER,
                reader=RegistryFeedReader(http, ISSUER),
                clock=_qualified_now,
            )
            assert await follower.sync_once() is False
            assert follower.view.resume_after() is None, "position 0 is no start"

            raw = _statement(
                signer_seed, cut=await registry.head(), handle=handle, member=member
            )
            statement = verify_statement(
                raw,
                issuer=ISSUER,
                registry_key=follower.registry_key,
                certificate_fingerprint="c" * 64,
                member_did_key=member,
            )
            follower.anchor(statement)
            await follower.sync_once()
            follower.view.admit(
                statement, now=_qualified_now(), generation=follower.view.generation
            )
            assert f"/v1/revocation-feed?after={statement.cut}" in reads

            # The signed revoke commits the handle; until its range is
            # delivered the view still admits, and the committed head moved.
            head_before = await registry.head()
            await registry.remove(certificate_id)
            assert await registry.head() == head_before + 1
            follower.view.admit(
                statement, now=_qualified_now(), generation=follower.view.generation
            )
            await follower.sync_once()
            with pytest.raises(StandingRefusal) as refused:
                follower.view.admit(
                    statement,
                    now=_qualified_now(),
                    generation=follower.view.generation,
                )
            assert refused.value.reason is StandingRefusalReason.DENIED


@pytest.mark.asyncio
async def test_follower_rekeys_keeping_its_prefix_and_refuses_old_receipts(
    privacy_app, signer_seed
):
    env = privacy_app
    env.registry_app.state.standing_signer = StandingSigner(
        ISSUER, signer_seed, did_key_from_signing_key(signer_seed)
    )
    async with registry_listener(env) as (writer, origin):
        registry = await _team(env, writer, origin)
        _certificate_id, member, handle = await registry.member()
        reads: list[str] = []
        async with aclosing(_feed_client(env, reads)) as http:
            follower = FeedFollower(
                issuer=ISSUER,
                reader=RegistryFeedReader(http, ISSUER),
                clock=_qualified_now,
                key_retry=timedelta(0),
            )
            await follower.sync_once()
            old_key, old_generation = follower.view.key_generation()
            raw = _statement(
                signer_seed, cut=await registry.head(), handle=handle, member=member
            )
            statement = verify_statement(
                raw,
                issuer=ISSUER,
                registry_key=old_key,
                certificate_fingerprint="c" * 64,
                member_did_key=member,
            )
            follower.anchor(statement)
            await follower.sync_once()
            applied = follower.view.resume_after()

            new_seed, _ = generate_keypair()
            env.registry_app.state.standing_signer = StandingSigner(
                ISSUER, new_seed, did_key_from_signing_key(new_seed)
            )
            await follower.sync_once()
            assert follower.registry_key != old_key
            assert follower.view.resume_after() == applied
            with pytest.raises(StandingRefusal) as refused:
                follower.view.admit(
                    statement, now=_qualified_now(), generation=old_generation
                )
            assert refused.value.reason is StandingRefusalReason.OTHER_KEY
            await follower.sync_once()
            renewed = verify_statement(
                _statement(new_seed, cut=applied, handle=handle, member=member),
                issuer=ISSUER,
                registry_key=follower.registry_key,
                certificate_fingerprint="c" * 64,
                member_did_key=member,
            )
            follower.view.admit(
                renewed, now=_qualified_now(), generation=follower.view.generation
            )


@pytest.mark.asyncio
async def test_a_cold_follower_learns_a_new_key_when_a_request_signals_it(
    privacy_app, signer_seed
):
    env = privacy_app
    env.registry_app.state.standing_signer = StandingSigner(
        ISSUER, signer_seed, did_key_from_signing_key(signer_seed)
    )
    reads: list[str] = []
    async with aclosing(_feed_client(env, reads, marks=False)) as http:
        follower = FeedFollower(
            issuer=ISSUER,
            reader=RegistryFeedReader(http, ISSUER),
            clock=_qualified_now,
            key_retry=timedelta(0),
        )
        await follower.sync_once()
        old_key = follower.registry_key
        new_seed, _ = generate_keypair()
        env.registry_app.state.standing_signer = StandingSigner(
            ISSUER, new_seed, did_key_from_signing_key(new_seed)
        )
        await follower.sync_once()
        assert follower.registry_key == old_key
        follower.request_key_refresh()
        await follower.sync_once()
        assert follower.registry_key == bytes(SigningKey(new_seed).verify_key)


@pytest.mark.asyncio
async def test_a_pinned_key_is_not_replaced_by_the_registry(privacy_app, signer_seed):
    env = privacy_app
    other_seed, _ = generate_keypair()
    env.registry_app.state.standing_signer = StandingSigner(
        ISSUER, other_seed, did_key_from_signing_key(other_seed)
    )
    pinned = bytes(SigningKey(signer_seed).verify_key)
    reads: list[str] = []
    async with aclosing(_feed_client(env, reads)) as http:
        follower = FeedFollower(
            issuer=ISSUER,
            reader=RegistryFeedReader(http, ISSUER),
            clock=_qualified_now,
            pinned_key=pinned,
        )
        await follower.sync_once()
        assert follower.registry_key == pinned
        assert "/v1/registry/signing-key" not in reads


@pytest.mark.asyncio
async def test_the_native_app_owns_one_set_of_feed_followers(awid, db_infra):
    from aweb.api import create_app
    from aweb.standing_admission import StandingFeeds

    app = create_app(db_infra=db_infra, redis=awid.redis, awid_transport=awid.transport)
    async with app.router.lifespan_context(app):
        assert isinstance(app.state.standing_feeds, StandingFeeds)


def test_member_standing_is_off_until_the_server_wide_control(monkeypatch):
    from aweb.config import require_member_standing

    monkeypatch.delenv("AWEB_MEMBER_STANDING", raising=False)
    assert require_member_standing() is False
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    assert require_member_standing() is True


@pytest.mark.asyncio
async def test_a_key_refresh_signalled_in_cooldown_runs_once_the_cooldown_ends(
    privacy_app, signer_seed
):
    env = privacy_app
    env.registry_app.state.standing_signer = StandingSigner(
        ISSUER, signer_seed, did_key_from_signing_key(signer_seed)
    )
    reads: list[str] = []
    ticks = [1_000.0]
    async with aclosing(_feed_client(env, reads)) as http:
        follower = FeedFollower(
            issuer=ISSUER,
            reader=RegistryFeedReader(http, ISSUER),
            clock=_qualified_now,
            monotonic=lambda: ticks[0],
        )
        await follower.sync_once()
        new_seed, _ = generate_keypair()
        env.registry_app.state.standing_signer = StandingSigner(
            ISSUER, new_seed, did_key_from_signing_key(new_seed)
        )
        ticks[0] += 10.0
        follower.request_key_refresh()
        await follower.sync_once()
        assert reads.count("/v1/registry/signing-key") == 1
        ticks[0] += 51.0
        await follower.sync_once()
        assert reads.count("/v1/registry/signing-key") == 2
        assert follower.registry_key == bytes(SigningKey(new_seed).verify_key)

        pinned = FeedFollower(
            issuer=ISSUER,
            reader=RegistryFeedReader(http, ISSUER),
            clock=_qualified_now,
            pinned_key=bytes(SigningKey(signer_seed).verify_key),
            monotonic=lambda: ticks[0],
        )
        pinned.request_key_refresh()
        ticks[0] += 120.0
        await pinned.sync_once()
        assert reads.count("/v1/registry/signing-key") == 2


@pytest.mark.asyncio
async def test_a_refresh_signalled_during_a_key_read_is_kept_for_the_next_read(
    privacy_app, signer_seed
):
    env = privacy_app
    env.registry_app.state.standing_signer = StandingSigner(
        ISSUER, signer_seed, did_key_from_signing_key(signer_seed)
    )
    reads: list[str] = []
    ticks = [1_000.0]
    seeds = [generate_keypair()[0], generate_keypair()[0]]
    holder: dict = {}

    async def during_key_read(request):
        if request.url.path == "/v1/registry/signing-key" and holder.get("arm"):
            holder["arm"] = False
            env.registry_app.state.standing_signer = StandingSigner(
                ISSUER, seeds[1], did_key_from_signing_key(seeds[1])
            )
            holder["follower"].request_key_refresh()

    client = _feed_client(env, reads, on_response=during_key_read)
    async with aclosing(client) as http:
        follower = FeedFollower(
            issuer=ISSUER,
            reader=RegistryFeedReader(http, ISSUER),
            clock=_qualified_now,
            monotonic=lambda: ticks[0],
        )
        holder["follower"] = follower
        await follower.sync_once()
        env.registry_app.state.standing_signer = StandingSigner(
            ISSUER, seeds[0], did_key_from_signing_key(seeds[0])
        )
        ticks[0] += 61.0
        follower.request_key_refresh()
        holder["arm"] = True
        await follower.sync_once()
        assert reads.count("/v1/registry/signing-key") == 2
        assert follower.registry_key == bytes(SigningKey(seeds[0]).verify_key)
        ticks[0] += 61.0
        await follower.sync_once()
        assert reads.count("/v1/registry/signing-key") == 3
        assert follower.registry_key == bytes(SigningKey(seeds[1]).verify_key)
