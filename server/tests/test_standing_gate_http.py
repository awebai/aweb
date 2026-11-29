"""Ordinary member admission by standing, through the real routes (aeal.5.4).

With AWEB_MEMBER_STANDING on, an ordinary team-certificate request is
admitted by its v2 standing statement against the process's applied feed and
the member's live-connect row (docs/team-auth-envelope-v2.md, "Ordinary member
standing"). The old per-request certificate standing check does not run: a
registry revocation the feed has not delivered does not refuse, and the
applied deny does.
"""

from datetime import datetime, timezone

import pytest
from test_dashboard_privacy import TEAM, registered_privacy_app  # noqa: F401
from test_member_standing import Registry
from test_request_auth_v2_http import v2_headers

from aweb.member_standing import FeedFollower
from aweb.standing_admission import StandingFeeds

__all__ = ["registered_privacy_app"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _standing_setup(env, monkeypatch):
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    actor = env.actors["alice"]
    row = await env.db.fetch_one(
        "SELECT certificate_id, standing_certificate_sha256, standing_issuer FROM {{tables.agents}} "
        "WHERE team_id=$1 AND did_key=$2 AND deleted_at IS NULL",
        TEAM,
        actor.did,
    )
    assert row["standing_issuer"], "the fixture's live connect binds the row"
    registry = Registry(issuer=row["standing_issuer"])
    feeds = StandingFeeds(clock=_now)
    follower = FeedFollower(
        issuer=registry.issuer, http=None, clock=_now, pinned_key=registry.verify_key
    )
    observed = _now().replace(microsecond=0)
    follower.view.apply(registry.range(0, observed=observed), now=_now())
    feeds.add(follower)
    env.app.state.standing_feeds = feeds
    handle = registry.new_handle()
    statement = registry.statement(
        cut=0,
        handle=handle,
        observed=observed,
        member_did_key=actor.did,
        fingerprint=row["standing_certificate_sha256"],
    )
    env.standing_certificate_id = row["certificate_id"]
    return registry, follower, handle, statement


async def _roster(env, **payload):
    return await env.client.get(
        "/v1/agents",
        headers=v2_headers(env, "certificate", path="/v1/agents", **payload),
    )


@pytest.mark.asyncio
async def test_standing_admits_and_a_missing_statement_refuses(
    registered_privacy_app, monkeypatch
):
    env = registered_privacy_app
    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)
    admitted = await _roster(env, standing=[statement])
    assert admitted.status_code == 200, admitted.text
    refused = await _roster(env)
    assert refused.status_code == 401, refused.text
    assert refused.json()["detail"]["code"] == "standing_required"


@pytest.mark.asyncio
async def test_the_applied_deny_refuses_and_an_undelivered_revocation_does_not(
    registered_privacy_app, monkeypatch
):
    env = registered_privacy_app
    registry, follower, handle, statement = await _standing_setup(env, monkeypatch)
    await env.registry_db.execute(
        "UPDATE {{tables.team_certificates}} SET revoked_at = now() WHERE certificate_id = $1",
        env.standing_certificate_id,
    )
    still = await _roster(env, standing=[statement])
    assert still.status_code == 200, still.text

    registry.invalidate(handle)
    later = _now().replace(microsecond=0)
    follower.view.apply(registry.range(0, observed=later), now=later)
    denied = await _roster(env, standing=[statement])
    assert denied.status_code == 403, denied.text
    assert denied.json()["detail"]["code"] == "standing_denied"


@pytest.mark.asyncio
async def test_grant_mint_keeps_its_live_lane_without_a_statement(
    registered_privacy_app, monkeypatch
):
    import json

    from test_messages_http import _make_keypair

    env = registered_privacy_app
    await _standing_setup(env, monkeypatch)
    _sk, _pk, grant_did_key = _make_keypair()
    body = json.dumps(
        {"grant_did_key": grant_did_key, "scopes": ["chat.read"], "ttl_seconds": 600}
    ).encode()
    minted = await env.client.post(
        "/v1/identity-grants",
        content=body,
        headers={
            **v2_headers(
                env, "certificate", method="POST", path="/v1/identity-grants", body=body
            ),
            "Content-Type": "application/json",
        },
    )
    assert minted.status_code == 200, minted.text
    ordinary = await _roster(env)
    assert ordinary.json()["detail"]["code"] == "standing_required"
