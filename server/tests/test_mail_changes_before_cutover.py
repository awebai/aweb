"""The person's change stream before the member-standing cutover.

The hosted service runs with AWEB_MEMBER_STANDING off. There a current team
person is admitted by the per-request team-certificate check, as their mail
reads are, and every hint keeps its own fresh registry read
(docs/mail-and-chat.md, "Passive participant mail changes").
"""

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace

from fastapi import HTTPException
import pytest
import pytest_asyncio

from aweb.messaging.mail_changes import MailChangeReadBudget
from aweb.resource_startup import start_agent_wakes, stop_agent_wakes
from aweb.routes.mail_changes import _certificate_before_cutover, _local_reason
from awid.identity_observation import IdentityKind
from awid.registry import RegistryClient
from messaging_actor_support import admit_privacy_actor
from test_coordination_state_http import request_as
from test_dashboard_privacy import TEAM, TEAM_NAME
from test_events_http import privacy_app
from test_identity_grants import _grant_headers, _session_keypair
from test_messages_http import _signed_team_headers

__all__ = ["privacy_app"]

_LIMIT = 10


@pytest_asyncio.fixture
async def stream_app(privacy_app, monkeypatch):
    """The privacy stack with the change stream's resources, as startup
    provides them, and member standing off."""
    monkeypatch.delenv("AWEB_MEMBER_STANDING", raising=False)
    env = privacy_app
    budget = MailChangeReadBudget()
    env.app.state.mail_change_authority = budget
    await start_agent_wakes(env.app, env.redis)
    try:
        yield env
    finally:
        await stop_agent_wakes(env.app)
        await budget.close()


def _changes(env, alias, *, seconds=30):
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
        timeout=_LIMIT,
    )


async def _next(lines):
    """The next named frame: (event, data)."""
    event = None
    async with asyncio.timeout(_LIMIT):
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


@pytest.mark.asyncio
async def test_a_persons_grant_is_refused_with_member_standing_off(stream_app):
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    session_key, session_did = _session_keypair()
    body = json.dumps(
        {"grant_did_key": session_did, "scopes": ["mail.read"], "ttl_seconds": 600}
    ).encode()
    minted = await env.client.post(
        "/v1/identity-grants",
        content=body,
        headers={
            **_signed_team_headers(
                person.sk, person.did, TEAM, person.certificate, body
            ),
            "Content-Type": "application/json",
        },
    )
    assert minted.status_code == 200, minted.text
    deadline = (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat()
    refused = await env.client.get(
        "/v1/messages/changes",
        params={"deadline": deadline},
        headers=_grant_headers(
            signing_key=session_key,
            did_key=session_did,
            grant_id=minted.json()["grant_id"],
            method="GET",
            path="/v1/messages/changes",
            aud=env.app.state.public_origin,
        ),
    )
    # A grant's scope gate refuses the route before its own check of the
    # credential, which stays behind it.
    assert refused.status_code == 403, refused.text


def _hold_the_fresh_read(env, monkeypatch):
    """Hold the stream's next fresh status read: (reached, release)."""
    reached, release = asyncio.Event(), asyncio.Event()
    budget = env.app.state.mail_change_authority
    observe = budget.observe

    async def held(key, read):
        reached.set()
        await release.wait()
        return await observe(key, read)

    monkeypatch.setattr(budget, "observe", held)
    return reached, release


@pytest.mark.asyncio
async def test_a_revoked_certificate_is_refused_at_readiness(stream_app, monkeypatch):
    # The certificate is revoked after the per-request check admitted the
    # request and before the stream's own fresh read, which must refuse it.
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    certificate = json.loads(base64.b64decode(person.certificate))
    reached, release = _hold_the_fresh_read(env, monkeypatch)
    async with _changes(env, "bob") as response:
        assert response.status_code == 200, await response.aread()
        await asyncio.wait_for(reached.wait(), _LIMIT)
        controller = RegistryClient(
            registry_url="http://registry.test", transport=env.registry.transport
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
        release.set()
        event, _ = await _next(response.aiter_lines())
    assert event == "team_membership_not_current"


@pytest.mark.asyncio
async def test_a_cutover_change_ends_an_open_stream(stream_app, monkeypatch):
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    async with _changes(env, "bob") as response:
        assert response.status_code == 200, await response.aread()
        lines = response.aiter_lines()
        assert (await _next(lines))[0] == "ready"
        assert (await _next(lines))[0] == "reset"
        # The mail is taken under the mode the stream was admitted in; the
        # stream is held before its hint until the mode has changed.
        reached, release = _hold_the_fresh_read(env, monkeypatch)
        await _mail_to(env, person, "Before the change.")
        await asyncio.wait_for(reached.wait(), _LIMIT)
        monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
        release.set()
        while True:
            event, _ = await _next(lines)
            if event != "cursor":
                break
    assert event == "team_membership_not_current"
    # The other direction is the same check: a stream admitted by standing
    # ends once the switch is off, before any other evidence is read.
    monkeypatch.delenv("AWEB_MEMBER_STANDING")
    assert await _local_reason(None, None, None, True) == "team_membership_not_current"


@pytest.mark.asyncio
async def test_another_certificates_id_is_refused_before_ready(stream_app):
    # The hash in the stream's authority key must be of the certificate the
    # request was admitted with: an identity naming another certificate ID
    # gets no stream.
    env = stream_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    request = SimpleNamespace(
        headers={"X-AWID-Team-Certificate": person.certificate}, app=env.app
    )
    certificate = json.loads(base64.b64decode(person.certificate))

    def identity(certificate_id):
        return SimpleNamespace(
            did_key=person.did,
            verified_team_did_key=env.team_did,
            certificate_id=certificate_id,
        )

    issuer, checked = await _certificate_before_cutover(
        request, identity(certificate["certificate_id"]), "example.test"
    )
    assert issuer == "http://registry.test"
    assert checked.claims["certificate_id"] == certificate["certificate_id"]
    with pytest.raises(HTTPException) as refused:
        await _certificate_before_cutover(
            request, identity("another-certificate"), "example.test"
        )
    assert (refused.value.status_code, refused.value.detail) == (
        403,
        "A current standing team person is required",
    )
