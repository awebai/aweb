"""Workspace deletion against the real native app, AWID, PostgreSQL and Redis."""

import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urlsplit, urlunsplit
from uuid import uuid4

import httpx
import pytest
from redis.asyncio import Redis

from aweb.api import create_app
from awid.team_ids import parse_team_id
from aweb.config import get_presence_ttl_seconds
from aweb.lifecycle import replay_lifecycle_side_effects
from aweb.outbox_recovery import stop_outbox_recovery
from aweb.presence import clear_workspace_presence
from test_dashboard_privacy import TEAM
from test_dashboard_privacy import privacy_app
from test_dashboard_privacy import legacy_privacy_app
from messaging_actor_support import admit_fixture_member
from test_messages_http import _signed_team_headers
from test_workspace_liveness_http import (
    _connect_registered_member,
    _send_member_request,
    _set_workspace_route_time,
)

__all__ = ["legacy_privacy_app", "privacy_app"]


@pytest.mark.asyncio
async def test_peer_delete_preserves_a_global_identity(privacy_app):
    env = privacy_app
    alice = await _connect_registered_member(
        env, alias="global-member", scope="global", creator_chain=True
    )
    response = await _send_member_request(
        env, alias="bob", method="DELETE", path=f"/v1/workspaces/{alice.workspace}"
    )
    assert response.status_code == 409, response.text
    assert response.json()["detail"]["code"] == "global_identity_not_cleanup_eligible"
    assert (
        await env.db.fetch_value(
            "SELECT deleted_at FROM {{tables.agents}} WHERE agent_id=$1", alice.id
        )
        is None
    )
    assert (
        await env.db.fetch_value(
            "SELECT deleted_at FROM {{tables.workspaces}} WHERE workspace_id=$1",
            alice.workspace,
        )
        is None
    )


@pytest.mark.asyncio
async def test_cross_team_workspace_delete_does_not_touch_foreign_bindings(privacy_app):
    env = privacy_app
    team = "neighbor:example.test"
    await env.app.state.awid_registry_client.register_team(
        domain="example.test",
        name="neighbor",
        display_name="Neighbor",
        team_did_key=env.team_did,
        visibility="public",
        namespace_controller_signing_key=env.namespace_sk,
    )
    member = await _connect_registered_member(
        env, alias="foreign", team_id=team, creator_chain=True
    )
    agent, workspace = member.id, member.workspace
    response = await _send_member_request(
        env, alias="bob", method="DELETE", path=f"/v1/workspaces/{workspace}"
    )
    assert response.status_code == 404, response.text
    assert (
        await env.db.fetch_value(
            "SELECT deleted_at FROM {{tables.workspaces}} WHERE workspace_id=$1",
            workspace,
        )
        is None
    )
    assert (
        await env.db.fetch_value(
            "SELECT deleted_at FROM {{tables.agents}} WHERE agent_id=$1", agent
        )
        is None
    )


@asynccontextmanager
async def _redis_without_command(env, command: str):
    """A temporary Redis client with one forbidden command."""
    username, password = f"cleanup-{uuid4().hex}", uuid4().hex
    await env.redis.execute_command(
        "ACL",
        "SETUSER",
        username,
        "on",
        f">{password}",
        "~*",
        "&*",
        "+@all",
        f"-{command}",
    )
    try:
        parts = urlsplit(os.environ["REDIS_URL"])
        endpoint = urlunsplit(
            parts._replace(
                netloc=f"{quote(username)}:{quote(password)}@{parts.netloc.rsplit('@', 1)[-1]}"
            )
        )
        async with Redis.from_url(endpoint, decode_responses=True) as restricted:
            await restricted.ping()
            yield restricted
    finally:
        await env.redis.execute_command("ACL", "DELUSER", username)


@pytest.mark.asyncio
async def test_post_commit_redis_permission_failure_is_retried_against_real_service(
    legacy_privacy_app, monkeypatch
):
    # Alice's workspace is a raw, never-seen reservation; only bob, who makes
    # the requests, is admitted.
    env = legacy_privacy_app
    alice, bob = env.actors["alice"], env.actors["bob"]
    await admit_fixture_member(env, bob, team_id=TEAM)
    reservation = await env.db.fetch_one(
        "SELECT created_at, last_seen_at FROM {{tables.workspaces}} WHERE workspace_id=$1",
        alice.workspace,
    )
    assert reservation["last_seen_at"] is None
    _set_workspace_route_time(
        monkeypatch,
        reservation["created_at"] + timedelta(seconds=get_presence_ttl_seconds() + 1),
    )
    await clear_workspace_presence(env.redis, [str(alice.workspace)])
    # This host owns replay explicitly; the test drives it after the outage.
    await stop_outbox_recovery(env.app)
    async with _redis_without_command(env, "del") as restricted:
        app = create_app(
            db_infra=env.infra,
            redis=restricted,
            public_origin=str(env.client.base_url).rstrip("/"),
            host_runs_outbox_recovery=True,
        )
        app.state.db, app.state.redis = env.infra, restricted
        app.state.awid_registry_client = env.app.state.awid_registry_client
        app.state.on_mutation = env.app.state.on_mutation
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=str(env.client.base_url)
        ) as client:
            headers = _signed_team_headers(bob.sk, bob.did, TEAM, bob.certificate)
            failed = await client.delete(
                f"/v1/workspaces/{alice.workspace}", headers=headers
            )
            assert failed.status_code == 503, failed.text
            assert failed.json()["detail"]["code"] == "post_commit_cleanup_pending"
            operations = await env.db.fetch_all(
                "SELECT DISTINCT operation_id FROM {{tables.lifecycle_side_effect_outbox}} WHERE team_id=$1 AND delivered_at IS NULL",
                TEAM,
            )
            assert operations
            assert await env.db.fetch_value(
                "SELECT deleted_at IS NOT NULL FROM {{tables.workspaces}} WHERE workspace_id=$1",
                alice.workspace,
            )
            app.state.redis = env.redis
            recovered = await client.delete(
                f"/v1/workspaces/{alice.workspace}",
                headers=_signed_team_headers(bob.sk, bob.did, TEAM, bob.certificate),
            )
            assert recovered.status_code == 200, recovered.text
            assert recovered.json()["identity_deleted"] is True
        for row in operations:
            replay = await replay_lifecycle_side_effects(
                env.db, env.redis, operation_id=str(row["operation_id"])
            )
            assert replay.pending_count == 0
        assert (
            await env.db.fetch_value(
                "SELECT count(*) FROM {{tables.lifecycle_side_effect_outbox}} WHERE team_id=$1 AND delivered_at IS NULL",
                TEAM,
            )
            == 0
        )


async def _revoke_member_certificate(env, member):
    namespace, team_name = parse_team_id(TEAM)
    certificate_id = await env.db.fetch_value(
        "SELECT certificate_id FROM {{tables.agents}} WHERE agent_id=$1", member.id
    )
    await env.app.state.awid_registry_client.revoke_team_certificate(
        namespace,
        team_name,
        team_controller_signing_key=env.team_sk,
        certificate_id=certificate_id,
    )


@pytest.mark.asyncio
async def test_own_delete_retry_after_a_lost_response_returns_the_committed_result(
    privacy_app,
):
    """A member's own delete commits and its response is lost: the retry with
    the same certificate reaches the route's idempotent branch and gets the
    committed result, instead of the member check's 403."""
    env = privacy_app
    member = await _connect_registered_member(env, alias="retiree", creator_chain=True)
    path = f"/v1/workspaces/{member.workspace}"
    committed = await _send_member_request(
        env, alias="retiree", method="DELETE", path=path
    )
    assert committed.status_code == 200, committed.text
    assert committed.json()["identity_deleted"] is True

    retried = await _send_member_request(
        env, alias="retiree", method="DELETE", path=path
    )
    assert retried.status_code == 200, retried.text
    assert retried.json()["workspace_id"] == str(member.workspace)
    assert retried.json()["alias"] == "retiree"
    assert retried.json()["deleted_at"] == committed.json()["deleted_at"]
    assert retried.json()["identity_deleted"] is True


@pytest.mark.asyncio
async def test_own_delete_retry_admits_nothing_else(privacy_app):
    """Only the deleted member's own DELETE of its own soft-deleted workspace is
    admitted: another deleted member, a live workspace and any other request
    each still get 403, a revoked certificate is still refused by the verifier,
    and nothing changes."""
    env = privacy_app
    retiree = await _connect_registered_member(env, alias="retiree", creator_chain=True)
    other = await _connect_registered_member(
        env, alias="other-retiree", creator_chain=True
    )
    live = await _connect_registered_member(env, alias="still-live", creator_chain=True)
    for member in (retiree, other):
        response = await _send_member_request(
            env,
            alias=member.alias,
            method="DELETE",
            path=f"/v1/workspaces/{member.workspace}",
        )
        assert response.status_code == 200, response.text

    # Another deleted member's certificate, on this member's deleted workspace.
    response = await _send_member_request(
        env,
        alias="other-retiree",
        method="DELETE",
        path=f"/v1/workspaces/{retiree.workspace}",
    )
    assert response.status_code == 403, response.text
    # A deleted member, on a workspace that is not deleted.
    response = await _send_member_request(
        env, alias="retiree", method="DELETE", path=f"/v1/workspaces/{live.workspace}"
    )
    assert response.status_code == 403, response.text
    assert (
        await env.db.fetch_value(
            "SELECT deleted_at FROM {{tables.workspaces}} WHERE workspace_id=$1",
            live.workspace,
        )
        is None
    )
    # Any request other than that DELETE.
    response = await _send_member_request(
        env, alias="retiree", method="GET", path="/v1/workspaces/team"
    )
    assert response.status_code == 403, response.text
    # A revoked certificate, on its own deleted workspace: the certificate
    # verifier, which every request passes first, refuses it as it does today.
    await _revoke_member_certificate(env, retiree)
    response = await _send_member_request(
        env,
        alias="retiree",
        method="DELETE",
        path=f"/v1/workspaces/{retiree.workspace}",
    )
    assert response.status_code == 401, response.text
    assert response.json()["detail"]["code"] == "certificate_revoked"


@pytest.mark.asyncio
async def test_own_delete_retry_is_admitted_at_the_standing_cutover(
    privacy_app, monkeypatch
):
    """At the standing cutover ordinary admission needs a live-connect row,
    which a deleted member no longer has. Its own committed delete is still
    retried, verified live; a live member's ordinary DELETE without standing
    and another deleted member's retry are still refused."""
    from aweb.standing_admission import StandingFeeds

    env = privacy_app
    retiree = await _connect_registered_member(env, alias="retiree", creator_chain=True)
    neighbor = await _connect_registered_member(
        env, alias="neighbor", creator_chain=True
    )
    live = await _connect_registered_member(env, alias="still-live", creator_chain=True)
    committed = {}
    for member in (retiree, neighbor):
        response = await _send_member_request(
            env,
            alias=member.alias,
            method="DELETE",
            path=f"/v1/workspaces/{member.workspace}",
        )
        assert response.status_code == 200, response.text
        committed[member.alias] = response.json()

    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    env.app.state.standing_feeds = StandingFeeds(clock=lambda: datetime.now(UTC))

    retried = await _send_member_request(
        env,
        alias="retiree",
        method="DELETE",
        path=f"/v1/workspaces/{retiree.workspace}",
    )
    assert retried.status_code == 200, retried.text
    assert retried.json() == committed["retiree"]

    # A live member's own DELETE, with no standing statement: ordinary
    # admission refuses it as before, and it never takes the retry's live path.
    refused = await _send_member_request(
        env,
        alias="still-live",
        method="DELETE",
        path=f"/v1/workspaces/{live.workspace}",
    )
    assert refused.status_code == 401, refused.text
    assert refused.json()["detail"]["code"] == "standing_required"
    assert (
        await env.db.fetch_value(
            "SELECT deleted_at FROM {{tables.workspaces}} WHERE workspace_id=$1",
            live.workspace,
        )
        is None
    )
    # Another deleted member's certificate, on this member's deleted workspace.
    refused = await _send_member_request(
        env,
        alias="neighbor",
        method="DELETE",
        path=f"/v1/workspaces/{retiree.workspace}",
    )
    assert refused.status_code == 403, refused.text
