"""Sender membership under member standing reads each sender's certificate status.

aweb-adyx.10.4, Antares 898bfa0a: a question about one sender's certificate is
answered by the exact per-certificate status read (docs/awid-sot.md:113-117),
one bounded lookup per selected certificate, never by the team's revocation or
certificate list. Active, revoked and unavailable stay distinct: an
unavailable read is never shown as active membership.
"""

import json

import httpx
import pytest
from aweb.application_state import application_registry_client
from aweb.messaging.sender_membership import sender_memberships
from starlette.requests import Request
from test_dashboard_privacy import TEAM, registered_privacy_app  # noqa: F401
from test_messages_http import _signed_team_headers
from test_standing_gate_http import _revoke_current_certificate, _standing_setup
from test_request_auth_v2_http import v2_headers

__all__ = ["registered_privacy_app"]


async def _mail_alice(env, alias, subject):
    sender = env.actors[alias]
    wire = json.dumps(
        {"to_did": env.actors["alice"].did, "subject": subject, "body": subject}
    ).encode()
    sent = await env.client.post(
        "/v1/messages",
        content=wire,
        headers={
            **_signed_team_headers(
                sender.sk, sender.did, TEAM, sender.certificate, wire
            ),
            "Content-Type": "application/json",
        },
    )
    assert sent.status_code == 200, sent.text


def _list_reads(calls):
    """Whole-team registry reads among the recorded requests."""
    return [
        call.url.path
        for call in calls
        if call.url.path.endswith(("/revocations", "/certificates"))
    ]


def _status_reads(calls):
    return [call.url.path for call in calls if call.url.path.endswith("/status")]


async def _inbox_as_standing_alice(env, statement):
    response = await env.client.get(
        "/v1/messages/inbox",
        headers=v2_headers(env, "certificate", standing=[statement]),
    )
    assert response.status_code == 200, response.text
    return {
        message["subject"]: message["sender_membership"]["state"]
        for message in response.json()["messages"]
    }


@pytest.mark.asyncio
async def test_inbox_sender_membership_reads_each_sender_certificate_status(
    registered_privacy_app, monkeypatch
):
    env = registered_privacy_app
    await _mail_alice(env, "bob", "from bob")
    await _mail_alice(env, "carol", "from carol")
    await _revoke_current_certificate(env, "carol")
    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)

    transport = env.registry.transport
    transport.calls.clear()
    states = await _inbox_as_standing_alice(env, statement)
    calls = list(transport.calls)

    assert states == {"from bob": "active", "from carol": "inactive"}
    assert _list_reads(calls) == []
    # One exact status read per selected sender certificate.
    assert len(_status_reads(calls)) == 2, _status_reads(calls)


@pytest.mark.asyncio
async def test_inbox_sender_membership_is_unknown_when_its_status_is_unavailable(
    registered_privacy_app, monkeypatch
):
    env = registered_privacy_app
    await _mail_alice(env, "bob", "from bob")
    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)

    def status_unavailable(request, response):
        if request.url.path.endswith("/status"):
            return httpx.Response(503, json={"detail": "unavailable"})
        return None

    transport = env.registry.transport
    transport.calls.clear()
    transport.fault = status_unavailable
    try:
        states = await _inbox_as_standing_alice(env, statement)
    finally:
        transport.fault = None

    assert states == {"from bob": "unknown"}
    assert _list_reads(list(transport.calls)) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("registration_required", ["false", "true"])
async def test_a_missing_sender_certificate_status_is_never_active(
    registered_privacy_app, monkeypatch, registration_required
):
    # The exact status read's 404 "Certificate not found" never gives positive
    # membership, whatever the reason and whatever the old registration flag
    # (Antares f0aab75b). The sender is shown not current.
    env = registered_privacy_app
    await _mail_alice(env, "bob", "from bob")
    bob_certificate = await env.db.fetch_val(
        "SELECT certificate_id FROM {{tables.agents}} WHERE team_id=$1 AND did_key=$2 "
        "AND deleted_at IS NULL",
        TEAM,
        env.actors["bob"].did,
    )
    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)
    monkeypatch.setenv("AWEB_REQUIRE_REGISTERED_CERTIFICATES", registration_required)

    def never_registered(request, response):
        if request.url.path.endswith(f"/certificates/{bob_certificate}/status"):
            return httpx.Response(404, json={"detail": "Certificate not found"})
        return None

    transport = env.registry.transport
    transport.calls.clear()
    transport.fault = never_registered
    try:
        states = await _inbox_as_standing_alice(env, statement)
    finally:
        transport.fault = None

    assert states == {"from bob": "inactive"}
    assert _list_reads(list(transport.calls)) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("registration_required", ["false", "true"])
async def test_a_revoked_sender_stays_inactive_after_its_team_is_deleted(
    registered_privacy_app, monkeypatch, registration_required
):
    # Revocation is one-way and outlives the team (docs/awid-sot.md,
    # revocations). Once the team is deleted the exact status read answers the
    # same 404 as for a certificate it never had; that must not resurrect the
    # revoked sender.
    env = registered_privacy_app
    await _mail_alice(env, "bob", "from bob")
    for alias in ("alice", "bob", "carol"):
        await _revoke_current_certificate(env, alias)
    name, domain = TEAM.split(":", 1)
    await application_registry_client(env.app.state).delete_team(
        domain, name, env.namespace_sk
    )
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    monkeypatch.setenv("AWEB_REQUIRE_REGISTERED_CERTIFICATES", registration_required)

    transport = env.registry.transport
    transport.calls.clear()
    bob = env.actors["bob"]
    projected = await sender_memberships(
        Request({"type": "http", "app": env.app}),
        env.infra,
        [{"team_id": TEAM, "from_agent_id": bob.id}],
    )

    assert projected[(TEAM, str(bob.id))].state == "inactive"
    assert _status_reads(list(transport.calls))
    assert _list_reads(list(transport.calls)) == []
