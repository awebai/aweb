"""The person's change stream before the member-standing cutover.

The hosted service runs with AWEB_MEMBER_STANDING off. There a current team
person is admitted by the per-request team-certificate check, as their mail
reads are, and the stream decides membership as every signed request does:
from the team's cached revocation list, with no registry read of its own for
a hint (docs/mail-and-chat.md, "Passive participant mail changes"; Juan,
23 Dec 2026).
"""

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import json
from urllib.parse import urlencode

import pytest
import pytest_asyncio

from aweb.resource_startup import start_agent_wakes, stop_agent_wakes
from aweb.routes.mail_changes import _local_reason
from awid import revocation_cache
from awid.identity_observation import IdentityKind
from awid.registry import (
    _TEAM_REVOCATIONS_CACHE_TTL_SECONDS,
    _TEAM_REVOCATIONS_OUTAGE_GRACE_SECONDS,
    CachedRegistryClient,
    RegistryClient,
)
from awid_service.testing import FIXTURE_CLIENT_SECONDS
from messaging_actor_support import admit_privacy_actor, set_messaging_inbound_mode
from test_coordination_state_http import request_as
from test_dashboard_privacy import TEAM, TEAM_NAME
from test_events_http import privacy_app
from test_identity_grants import _grant_headers, _session_keypair
from test_messages_http import _signed_team_headers

__all__ = ["privacy_app"]

_LIMIT = 10
# The stream rechecks membership at its 15-second heartbeat.
_HEARTBEAT_LIMIT = 25


async def _drop_the_cached_list(env):
    """Remove this module's team from the shared Redis cache, by its name."""
    stale = [key async for key in env.redis.scan_iter(match=f"awid:*{TEAM_NAME}*")]
    if stale:
        await env.redis.delete(*stale)


@pytest_asyncio.fixture
async def stream_app(privacy_app, monkeypatch):
    """The privacy stack with the wake hub and the Redis-cached registry
    client, as startup provides them, and member standing off."""
    monkeypatch.delenv("AWEB_MEMBER_STANDING", raising=False)
    env = privacy_app
    plain = env.app.state.awid_registry_client
    cached = CachedRegistryClient(
        registry_url="http://registry.test",
        redis_client=env.redis,
        transport=env.registry.transport,
        service_token=plain.service_token,
        domain_verifier=env.registry.namespace_authority,
        timeout_seconds=FIXTURE_CLIENT_SECONDS,
    )
    await _drop_the_cached_list(env)
    env.app.state.awid_registry_client = cached
    await start_agent_wakes(env.app, env.redis)
    try:
        yield env
    finally:
        await stop_agent_wakes(env.app)
        env.app.state.awid_registry_client = plain
        await cached.aclose()
        await _drop_the_cached_list(env)


def _changes(env, alias, *, seconds=30, quiet=_LIMIT):
    actor = env.actors[alias]
    deadline = (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()
    return env.client.stream(
        "GET",
        "/v1/messages/changes",
        params={"deadline": deadline},
        headers={
            **_signed_team_headers(actor.sk, actor.did, TEAM, actor.certificate),
            "Accept": "text/event-stream",
        },
        timeout=quiet,
    )


async def _next(lines, limit=_LIMIT):
    """The next named frame: (event, data)."""
    event = None
    async with asyncio.timeout(limit):
        async for line in lines:
            if line.startswith("event: "):
                event = line[7:]
            elif line.startswith("data: ") and event is not None:
                return event, json.loads(line[6:])
    raise AssertionError("the change stream ended before the expected frame")


async def _mail_to(env, person, body):
    sent = await request_as(
        env,
        alias="alice",
        method="POST",
        path="/v1/messages",
        payload={"to_stable_id": person.stable_id, "subject": "Plan", "body": body},
    )
    assert sent.status_code == 200, sent.text
    return sent.json()


@pytest.mark.asyncio
async def test_a_person_gets_ready_and_a_hint_with_member_standing_off(stream_app):
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    async with _changes(env, "bob") as response:
        assert response.status_code == 200, await response.aread()
        lines = response.aiter_lines()
        assert (await _next(lines))[0] == "ready"
        assert (await _next(lines))[0] == "reset"
        sent = await _mail_to(env, person, "Tomorrow?")
        while True:
            event, data = await _next(lines)
            if event == "mail_change":
                break
            assert event == "cursor", (event, data)
        assert data["message_id"] == sent["message_id"]
        assert data["conversation_id"] == sent["conversation_id"]


async def _refused(env, alias):
    async with _changes(env, alias) as response:
        body = await response.aread()
        return response.status_code, json.loads(body)["detail"]


@pytest.mark.asyncio
async def test_an_agent_is_refused_with_member_standing_off(stream_app):
    env = stream_app
    await admit_privacy_actor(env, "bob", kind=IdentityKind.AGENT)
    assert await _refused(env, "bob") == (
        403,
        "A current standing team person is required",
    )


async def _mint(env, actor, scopes):
    session_key, session_did = _session_keypair()
    body = json.dumps(
        {"grant_did_key": session_did, "scopes": scopes, "ttl_seconds": 600}
    ).encode()
    minted = await env.client.post(
        "/v1/identity-grants",
        content=body,
        headers={
            **_signed_team_headers(actor.sk, actor.did, TEAM, actor.certificate, body),
            "Content-Type": "application/json",
        },
    )
    assert minted.status_code == 200, minted.text
    return minted.json()["grant_id"], session_key, session_did


def _changes_under_grant(env, grant, *, quiet=_LIMIT):
    grant_id, session_key, session_did = grant
    deadline = (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat()
    path = "/v1/messages/changes?" + urlencode({"deadline": deadline})
    return env.client.stream(
        "GET",
        path,
        headers={
            **_grant_headers(
                signing_key=session_key,
                did_key=session_did,
                grant_id=grant_id,
                method="GET",
                path=path,
                aud=env.app.state.public_origin,
            ),
            "Accept": "text/event-stream",
        },
        timeout=quiet,
    )


@pytest.mark.asyncio
async def test_a_persons_grant_that_reads_mail_gets_the_hints_until_it_is_revoked(
    stream_app,
):
    # docs/identity.md, "A grant held by a service": the hints carry IDs only,
    # and the grant already reads every mail they point at.
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    grant = await _mint(env, person, ["mail.read"])
    async with _changes_under_grant(env, grant) as response:
        lines = await _ready(response)
        sent = await _mail_to(env, person, "Tomorrow?")
        event, data = await _next_after_cursors(lines)
        assert event == "mail_change"
        assert data["message_id"] == sent["message_id"]
        assert data["conversation_id"] == sent["conversation_id"]
        revoked = await request_as(
            env,
            alias="bob",
            method="POST",
            path=f"/v1/identity-grants/{grant[0]}/revoke",
        )
        assert revoked.status_code == 200, revoked.text
        # The stream checks the grant again before it answers the next hint.
        await _mail_to(env, person, "After the revoke.")
        event, _ = await _next_after_cursors(lines)
    assert event == "grant_revoked"


@pytest.mark.asyncio
async def test_a_persons_grant_opens_the_stream_at_the_cutover_too(
    stream_app, monkeypatch
):
    # A grant carries no certificate and no standing statement: its own
    # validity admits it in either mode.
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    grant = await _mint(env, person, ["mail.read"])
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    async with _changes_under_grant(env, grant) as response:
        await _ready(response)


@pytest.mark.asyncio
async def test_a_cutover_change_does_not_end_a_grants_stream(stream_app, monkeypatch):
    # The grant's stream has no evidence of either mode. After the switch it
    # goes on, and it ends with the grant's own word.
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    grant = await _mint(env, person, ["mail.read"])
    async with _changes_under_grant(env, grant, quiet=_HEARTBEAT_LIMIT) as response:
        lines = await _ready(response)
        monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
        # The person revokes with a request of the mode their fixture signs
        # for; the stream sees only the mode that is in force at its checks.
        with monkeypatch.context() as before_cutover:
            before_cutover.delenv("AWEB_MEMBER_STANDING")
            revoked = await request_as(
                env,
                alias="bob",
                method="POST",
                path=f"/v1/identity-grants/{grant[0]}/revoke",
            )
        assert revoked.status_code == 200, revoked.text
        event, _ = await _next_after_cursors(lines, _HEARTBEAT_LIMIT)
    assert event == "grant_revoked"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind,scopes",
    [
        # An agent's grant reads its mail, and it is no person.
        (IdentityKind.AGENT, ["mail.read"]),
        # A person's grant that does not read mail gets no hint of it.
        (IdentityKind.HUMAN, ["events.read", "contacts.read"]),
    ],
)
async def test_a_grant_of_an_agent_or_without_mail_read_is_refused(
    stream_app, kind, scopes
):
    env = stream_app
    actor = await admit_privacy_actor(env, "bob", kind=kind)
    async with _changes_under_grant(env, await _mint(env, actor, scopes)) as response:
        assert response.status_code == 403, await response.aread()


async def _ready(response):
    assert response.status_code == 200, await response.aread()
    lines = response.aiter_lines()
    assert (await _next(lines))[0] == "ready"
    assert (await _next(lines))[0] == "reset"
    return lines


async def _next_after_cursors(lines, limit=_LIMIT):
    while True:
        event, data = await _next(lines, limit)
        if event != "cursor":
            return event, data


async def _revoke_at_the_registry(env, person):
    """Revoke the person's certificate at the registry, as another server or
    the controller's own client does: this server's cached list is untouched."""
    certificate = json.loads(base64.b64decode(person.certificate))
    controller = RegistryClient(
        registry_url="http://registry.test",
        transport=env.registry.transport,
        timeout_seconds=FIXTURE_CLIENT_SECONDS,
    )
    try:
        await controller.revoke_team_certificate(
            "example.test",
            TEAM_NAME,
            team_controller_signing_key=env.team_sk,
            certificate_id=certificate["certificate_id"],
        )
    finally:
        await controller.aclose()


async def _age_the_cached_list(env, seconds):
    """Make this server's cached revocation list of the team that much older,
    through the cache's own publication."""
    registry = env.app.state.awid_registry_client
    key = registry._team_revocations_cache_key(
        "example.test", TEAM_NAME, registry_url="http://registry.test"
    )
    entry = json.loads(await env.redis.get(key))
    aged = {
        "value": entry["value"],
        "fetched_at": entry["fetched_at"] - seconds,
        "fresh_until": entry["fresh_until"] - seconds,
    }
    assert await revocation_cache.publish(
        env.redis,
        key,
        aged,
        retention_seconds=_TEAM_REVOCATIONS_CACHE_TTL_SECONDS
        + _TEAM_REVOCATIONS_OUTAGE_GRACE_SECONDS,
    )


def _registry_reads(env, since=0):
    return [
        f"{call.method} {call.url.path}"
        for call in env.registry.transport.calls[since:]
    ]


@pytest.mark.asyncio
async def test_a_removed_person_stops_receiving_once_the_cached_list_is_refreshed(
    stream_app,
):
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    # The person opened their address. With a person's default, a mail from
    # the team they were removed from is refused by their delivery policy,
    # and this test is about what the stream then does with a stored mail.
    await set_messaging_inbound_mode(env, person.registered, "open")
    async with _changes(env, "bob") as response:
        lines = await _ready(response)
        await _revoke_at_the_registry(env, person)
        # Inside the cache period the removal is not seen: the hint carries
        # no content, and the mail read keeps its own check.
        await _mail_to(env, person, "Inside the period.")
        assert (await _next_after_cursors(lines))[0] == "mail_change"
        # Past the period and its refresh window the list is read again
        # before any answer, and the stream ends.
        await _age_the_cached_list(env, 2 * _TEAM_REVOCATIONS_CACHE_TTL_SECONDS + 1)
        await _mail_to(env, person, "Past the period.")
        event, _ = await _next_after_cursors(lines)
    assert event == "team_membership_not_current"


@pytest.mark.asyncio
async def test_a_burst_of_fifty_hints_reads_the_registry_at_most_once(stream_app):
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    async with _changes(env, "bob") as response:
        lines = await _ready(response)
        before = len(env.registry.transport.calls)
        sent = [await _mail_to(env, person, f"Mail {n}.") for n in range(50)]
        hints = [(await _next_after_cursors(lines))[1] for _ in sent]
    assert [hint["message_id"] for hint in hints] == [
        mail["message_id"] for mail in sent
    ]
    reads = _registry_reads(env, before)
    assert not [read for read in reads if read.endswith("/status")], reads
    assert len([read for read in reads if read.endswith("/revocations")]) <= 1, reads


@pytest.mark.asyncio
async def test_with_the_registry_down_the_last_good_list_serves_then_the_stream_ends(
    stream_app,
):
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    async with _changes(env, "bob", quiet=_HEARTBEAT_LIMIT) as response:
        lines = await _ready(response)
        env.registry.transport.down = True
        try:
            # Too old to serve without a refresh, and the refresh fails: the
            # last good list is used while it is inside the outage grace.
            await _age_the_cached_list(env, 2 * _TEAM_REVOCATIONS_CACHE_TTL_SECONDS + 1)
            await _mail_to(env, person, "Registry down.")
            assert (await _next_after_cursors(lines))[0] == "mail_change"
            # Past the grace there is no evidence left: the stream says to
            # try again, never that the person was removed.
            await _age_the_cached_list(env, _TEAM_REVOCATIONS_OUTAGE_GRACE_SECONDS)
            event, _ = await _next_after_cursors(lines, _HEARTBEAT_LIMIT)
        finally:
            env.registry.transport.down = False
    assert event == "verification_unavailable"


@pytest.mark.asyncio
async def test_a_cutover_change_ends_an_open_stream(stream_app, monkeypatch):
    env = stream_app
    await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    async with _changes(env, "bob", quiet=_HEARTBEAT_LIMIT) as response:
        lines = await _ready(response)
        # The stream's next check, at its heartbeat, is under the other mode.
        monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
        event, _ = await _next_after_cursors(lines, _HEARTBEAT_LIMIT)
    assert event == "team_membership_not_current"
    # The other direction is the same check: a stream admitted by standing
    # ends once the switch is off, before any other evidence is read.
    monkeypatch.delenv("AWEB_MEMBER_STANDING")
    assert await _local_reason(None, None, None, True) == "team_membership_not_current"
