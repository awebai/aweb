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
@pytest.mark.parametrize(
    ("registration_required", "expected"),
    [("false", "active"), ("true", "inactive")],
)
async def test_an_unregistered_sender_certificate_follows_the_registration_mode(
    registered_privacy_app, monkeypatch, registration_required, expected
):
    # The registry answers a certificate it never registered with 404
    # "Certificate not found". Without required registration that passes, as
    # the list path has always treated it; with it, the sender is inactive.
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

    assert states == {"from bob": expected}
    assert _list_reads(list(transport.calls)) == []
