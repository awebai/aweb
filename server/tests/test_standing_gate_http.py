"""Ordinary member admission by standing, through the real routes (aeal.5.4).

With AWEB_MEMBER_STANDING on, an ordinary team-certificate request is
admitted by its v2 standing statement against the process's applied feed and
the member's live-connect row (docs/team-auth-envelope-v2.md, "Ordinary member
standing"). The old per-request certificate standing check does not run: a
registry revocation the feed has not delivered does not refuse, and the
applied deny does.
"""

from datetime import datetime, timedelta, timezone

from uuid import uuid4

import pytest
from test_dashboard_privacy import TEAM, privacy_app, registered_privacy_app  # noqa: F401
from test_member_standing import Registry
from test_request_auth_v2_http import v2_headers

from awid.member_standing import FeedFollower
from aweb.standing_admission import StandingFeeds

__all__ = ["privacy_app", "registered_privacy_app"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _exact(moment):
    """An exact time: the test models zero clock uncertainty explicitly."""
    from awid.standing_clock import TimeInterval

    return TimeInterval(moment, moment, "exact test time")


def _qualified():
    return _exact(_now())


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
    feeds = StandingFeeds(clock=_qualified)
    follower = FeedFollower(
        issuer=registry.issuer,
        reader=None,
        clock=_qualified,
        pinned_key=registry.verify_key,
    )
    observed = _now().replace(microsecond=0)
    follower.view.apply(registry.range(0, observed=observed), now=_qualified())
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


async def _revoke_current_certificate(env, alias="alice"):
    from aweb.application_state import application_registry_client

    certificate_id = await env.db.fetch_val(
        "SELECT certificate_id FROM {{tables.agents}} WHERE team_id=$1 AND did_key=$2 "
        "AND deleted_at IS NULL",
        TEAM,
        env.actors[alias].did,
    )
    name, domain = TEAM.split(":", 1)
    await application_registry_client(env.app.state).revoke_team_certificate(
        domain,
        name,
        team_controller_signing_key=env.team_sk,
        certificate_id=certificate_id,
    )


async def _replace_and_reconnect(env, alias="alice"):
    """A same-key replacement credential, bound by a real live connect."""
    import base64
    import json as jsonlib

    from test_messages_http import (
        _encode_certificate,
        _make_certificate,
        _signed_team_headers,
    )

    from aweb.application_state import application_registry_client

    actor = env.actors[alias]
    old = jsonlib.loads(base64.b64decode(actor.certificate))
    await _revoke_current_certificate(env, alias)
    cert = _make_certificate(
        env.team_sk,
        env.team_did,
        actor.did,
        team_id=TEAM,
        alias=old["alias"],
        identity_scope=old["identity_scope"],
        certificate_id="replacement-" + uuid4().hex,
    )
    header = _encode_certificate(cert)
    name, domain = TEAM.split(":", 1)
    await application_registry_client(env.app.state).register_team_certificate(
        domain,
        name,
        team_controller_signing_key=env.team_sk,
        certificate_id=cert["certificate_id"],
        member_did_key=actor.did,
        member_did_aw=old.get("member_did_aw"),
        member_address=old.get("member_address"),
        alias=old["alias"],
        identity_scope=old["identity_scope"],
        certificate=header,
    )
    connected = await env.client.post(
        "/v1/connect",
        content=b"{}",
        headers={
            **_signed_team_headers(actor.sk, actor.did, TEAM, header, b"{}"),
            "Content-Type": "application/json",
        },
    )
    assert connected.status_code == 200, connected.text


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
    await _revoke_current_certificate(env)
    still = await _roster(env, standing=[statement])
    assert still.status_code == 200, still.text

    registry.invalidate(handle)
    later = _now().replace(microsecond=0)
    follower.view.apply(registry.range(0, observed=later), now=_exact(later))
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


async def _admitted_receipt(env, statement):
    from starlette.requests import Request

    from aweb.standing_admission import admit_member_standing

    actor = env.actors["alice"]
    row = await env.db.fetch_one(
        "SELECT agent_id, accepted_team_did_key, standing_certificate_sha256, standing_issuer "
        "FROM {{tables.agents}} WHERE team_id=$1 AND did_key=$2 AND deleted_at IS NULL",
        TEAM,
        actor.did,
    )
    feeds = env.app.state.standing_feeds
    admitted = await admit_member_standing(
        feeds,
        payload={"standing": [statement]},
        cert_header=actor.certificate,
        did_key=actor.did,
        row=dict(row),
    )
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/v1/events/stream",
            "query_string": b"",
            "headers": [],
            "app": env.app,
            "state": {},
        }
    )
    request.state.member_standing = (feeds, admitted)
    return request, row["agent_id"]


@pytest.mark.asyncio
async def test_after_a_wait_the_row_must_still_bind_this_credential(
    registered_privacy_app, monkeypatch
):
    from fastapi import HTTPException

    from aweb.team_auth_deps import recheck_request_standing

    env = registered_privacy_app
    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)
    request, agent_id = await _admitted_receipt(env, statement)
    await recheck_request_standing(request, env.db, agent_id=agent_id)

    # A same-key replacement committed during the wait rebinds the row.
    await _replace_and_reconnect(env)
    with pytest.raises(HTTPException) as refused:
        await recheck_request_standing(request, env.db, agent_id=agent_id)
    assert (refused.value.status_code, refused.value.detail["code"]) == (
        403,
        "standing_denied",
    )


@pytest.mark.asyncio
async def test_a_stream_ends_when_its_row_no_longer_binds_the_credential(
    registered_privacy_app, monkeypatch
):
    from aweb.grant_streams import standing_stream_terminal_reason

    env = registered_privacy_app
    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)
    request, agent_id = await _admitted_receipt(env, statement)
    from starlette.requests import Request

    unreceipted = Request({"type": "http", "state": {}})
    assert (
        await standing_stream_terminal_reason(unreceipted, env.db, agent_id=agent_id)
        == "team_membership_not_current"
    )
    assert (
        await standing_stream_terminal_reason(request, env.db, agent_id=agent_id)
        is None
    )
    feeds = env.app.state.standing_feeds
    current = feeds.clock
    feeds.clock = lambda: _exact(_now() + timedelta(seconds=31))
    assert (
        await standing_stream_terminal_reason(request, env.db, agent_id=agent_id)
        == "team_membership_not_current"
    )
    feeds.clock = current
    await _replace_and_reconnect(env)
    assert (
        await standing_stream_terminal_reason(request, env.db, agent_id=agent_id)
        == "team_membership_not_current"
    )


@pytest.mark.asyncio
async def test_room_window_keeps_the_opening_receipt_and_rechecks_standing_each_call(
    registered_privacy_app, monkeypatch
):
    from fastapi import HTTPException

    from aweb.auth_context import TeamIdentity
    from aweb.messaging.room_notices import RoomAuthorityWindow

    env = registered_privacy_app
    registry, follower, handle, statement = await _standing_setup(env, monkeypatch)
    request, agent_id = await _admitted_receipt(env, statement)
    actor = env.actors["alice"]
    row = await env.db.fetch_one(
        "SELECT alias, certificate_id, accepted_team_did_key FROM {{tables.agents}} WHERE agent_id=$1",
        agent_id,
    )
    identity = TeamIdentity(
        team_id=TEAM,
        alias=row["alias"],
        did_key=actor.did,
        did_aw="",
        address="",
        agent_id=str(agent_id),
        identity_scope="local",
        certificate_id=row["certificate_id"],
        verified_team_did_key=row["accepted_team_did_key"],
        certificate_verified=True,
    )
    window = RoomAuthorityWindow()
    await window.ensure(request, env.infra, identity)
    assert window.fresh()

    registry.invalidate(handle)
    later = _now().replace(microsecond=0)
    follower.view.apply(registry.range(0, observed=later), now=_exact(later))
    with pytest.raises(HTTPException) as refused:
        await window.ensure(request, env.infra, identity)
    assert refused.value.status_code == 403


class _NoRegistry:
    """Fails any registry use, proving the ordinary request made none."""

    def __getattr__(self, name):
        raise AssertionError(f"ordinary standing admission used the registry: {name}")


def _actor_v2_headers(env, actor, *, method, path, body=b"", **overrides):
    import base64
    import hashlib

    from awid.signing import canonical_json_bytes, sign_message

    timestamp = _now().isoformat()
    payload = {
        "v": 2,
        "aud": str(env.client.base_url).rstrip("/"),
        "method": method,
        "path": path,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "timestamp": timestamp,
        "team_id": TEAM,
        **overrides,
    }
    canonical = canonical_json_bytes(payload)
    return {
        "Authorization": f"DIDKey {actor.did} {sign_message(actor.sk, canonical)}",
        "X-AWEB-Timestamp": timestamp,
        "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(canonical)
        .rstrip(b"=")
        .decode(),
        "X-AWID-Team-Certificate": actor.certificate,
        "User-Agent": "aw/1.36.44 (test/test)",
    }


@pytest.mark.asyncio
async def test_a_global_member_is_admitted_on_its_connect_snapshot_with_no_registry_read(
    privacy_app, monkeypatch
):
    from test_current_member_selector_surfaces import _admit

    env = privacy_app
    actor = await _admit(env, "gina", global_identity=True)
    row = await env.db.fetch_one(
        "SELECT standing_certificate_sha256, standing_issuer, standing_did_aw, "
        "standing_address, standing_identity_issuer, standing_id_chain_result "
        "FROM {{tables.agents}} WHERE agent_id=$1",
        actor.id,
    )
    assert row["standing_did_aw"] == actor.stable
    assert row["standing_address"] == actor.address
    assert row["standing_identity_issuer"] == row["standing_issuer"]
    assert row["standing_id_chain_result"] is not None

    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    registry = Registry(issuer=row["standing_issuer"])
    feeds = StandingFeeds(clock=_qualified)
    follower = FeedFollower(
        issuer=registry.issuer,
        reader=None,
        clock=_qualified,
        pinned_key=registry.verify_key,
    )
    observed = _now().replace(microsecond=0)
    follower.view.apply(registry.range(0, observed=observed), now=_qualified())
    feeds.add(follower)
    env.app.state.standing_feeds = feeds
    statement = registry.statement(
        cut=0,
        handle=registry.new_handle(),
        observed=observed,
        member_did_key=actor.did,
        fingerprint=row["standing_certificate_sha256"],
    )
    monkeypatch.setattr(env.app.state, "awid_registry_client", _NoRegistry())
    response = await env.client.get(
        "/v1/team",
        headers=_actor_v2_headers(
            env, actor, method="GET", path="/v1/team", standing=[statement]
        ),
    )
    assert response.status_code == 200, response.text


@pytest.mark.asyncio
async def test_a_room_stream_ends_at_delivery_once_the_deny_applies(
    registered_privacy_app, monkeypatch
):
    import asyncio
    import json as jsonlib
    from urllib.parse import urlencode

    from test_team_room import metadata, post_payload

    env = registered_privacy_app
    room = await metadata(env)
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    statements = {}
    issuer = None
    for alias in ("alice", "bob"):
        row = await env.db.fetch_one(
            "SELECT standing_certificate_sha256, standing_issuer FROM {{tables.agents}} "
            "WHERE team_id=$1 AND did_key=$2 AND deleted_at IS NULL",
            TEAM,
            env.actors[alias].did,
        )
        issuer = row["standing_issuer"]
        statements[alias] = row["standing_certificate_sha256"]
    registry = Registry(issuer=issuer)
    feeds = StandingFeeds(clock=_qualified)
    follower = FeedFollower(
        issuer=registry.issuer,
        reader=None,
        clock=_qualified,
        pinned_key=registry.verify_key,
    )
    observed = _now().replace(microsecond=0)
    follower.view.apply(registry.range(0, observed=observed), now=_qualified())
    feeds.add(follower)
    env.app.state.standing_feeds = feeds
    handles = {alias: registry.new_handle() for alias in statements}
    standing = {
        alias: registry.statement(
            cut=0,
            handle=handles[alias],
            observed=observed,
            member_did_key=env.actors[alias].did,
            fingerprint=fingerprint,
        )
        for alias, fingerprint in statements.items()
    }

    async def renew():
        while True:
            await asyncio.sleep(5)
            moment = _now().replace(microsecond=0)
            follower.view.apply(
                registry.range(registry.head, observed=moment), now=_qualified()
            )

    async def post_room(text):
        payload = post_payload(env, room, actor="alice", text=text)
        body = jsonlib.dumps(payload).encode()
        response = await env.client.post(
            "/v1/room/messages",
            content=body,
            headers={
                **_actor_v2_headers(
                    env,
                    env.actors["alice"],
                    method="POST",
                    path="/v1/room/messages",
                    body=body,
                    standing=[standing["alice"]],
                ),
                "Content-Type": "application/json",
            },
        )
        assert response.status_code == 200, response.text

    renewing = asyncio.create_task(renew())
    try:
        await post_room("first")
        deadline = (_now() + timedelta(seconds=40)).isoformat()
        path = "/v1/events/stream?" + urlencode({"deadline": deadline})
        stream_request = env.client.build_request(
            "GET",
            path,
            timeout=60.0,
            headers=_actor_v2_headers(
                env,
                env.actors["bob"],
                method="GET",
                path=path,
                standing=[standing["bob"]],
            ),
        )
        response = await env.client.send(stream_request, stream=True)
        assert response.status_code == 200
        seen = []
        lines = response.aiter_lines()

        async def next_data():
            async with asyncio.timeout(30):
                async for line in lines:
                    if line.startswith("data: "):
                        return jsonlib.loads(line[6:])
            raise AssertionError("stream ended")

        while True:
            event = await next_data()
            seen.append(event.get("type"))
            if event.get("type") == "actionable_room_post":
                break
        # Force the order: the snapshot selects the second post under valid
        # standing, then the deny applies before that batch is delivered.
        import aweb.messaging.room_notices as room_notices

        selected = room_notices.pending_room_notices

        async def select_then_deny(*args, **kwargs):
            result = await selected(*args, **kwargs)
            if result["notices"] and not registry.handles:
                registry.invalidate(handles["bob"])
                moment = _now().replace(microsecond=0)
                follower.view.apply(
                    registry.range(0, observed=moment), now=_qualified()
                )
            return result

        monkeypatch.setattr(room_notices, "pending_room_notices", select_then_deny)
        await post_room("second")
        while True:
            event = await next_data()
            if event.get("type") == "actionable_room_post":
                raise AssertionError("room content delivered after the deny applied")
            if event.get("type") == "team_membership_not_current":
                break
        await response.aclose()
    finally:
        renewing.cancel()


async def _room_post_while_the_room_is_held(env, monkeypatch, *, deny: bool):
    import asyncio
    import json as jsonlib

    from test_team_room import metadata, post_payload

    room = await metadata(env)
    registry, follower, handle, statement = await _standing_setup(env, monkeypatch)
    payload = post_payload(env, room, actor="alice", text="held")
    message_id = jsonlib.loads(payload["signed_payload"])["message_id"]
    body = jsonlib.dumps(payload).encode()

    async def post():
        return await env.client.post(
            "/v1/room/messages",
            content=body,
            headers={
                **_actor_v2_headers(
                    env,
                    env.actors["alice"],
                    method="POST",
                    path="/v1/room/messages",
                    body=body,
                    standing=[statement],
                ),
                "Content-Type": "application/json",
            },
        )

    async with env.db.transaction() as holder:
        await holder.fetch_one(
            "SELECT 1 FROM {{tables.team_rooms}} WHERE room_id=$1 FOR UPDATE",
            room["room_id"],
        )
        waiting = asyncio.create_task(post())
        await asyncio.sleep(0.5)
        assert not waiting.done(), "the post must be waiting on the held room"
        if deny:
            registry.invalidate(handle)
            moment = _now().replace(microsecond=0)
            follower.view.apply(registry.range(0, observed=moment), now=_qualified())
    response = await waiting
    stored = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.room_messages}} WHERE message_id=$1",
        message_id,
    )
    return response, stored


@pytest.mark.asyncio
async def test_a_deny_applied_while_a_room_post_waits_refuses_with_no_insert(
    registered_privacy_app, monkeypatch
):
    response, stored = await _room_post_while_the_room_is_held(
        registered_privacy_app, monkeypatch, deny=True
    )
    assert response.status_code == 403, response.text
    assert stored == 0


@pytest.mark.asyncio
async def test_a_room_post_that_waited_with_standing_unchanged_commits(
    registered_privacy_app, monkeypatch
):
    response, stored = await _room_post_while_the_room_is_held(
        registered_privacy_app, monkeypatch, deny=False
    )
    assert response.status_code == 200, response.text
    assert stored == 1


async def _mcp_room_post(env, actor, statement, signed_post):
    import json as jsonlib

    body = jsonlib.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "room_post", "arguments": {"signed_post": signed_post}},
        }
    ).encode()
    response = await env.client.post(
        "/mcp/",
        content=body,
        headers={
            **_actor_v2_headers(
                env, actor, method="POST", path="/mcp/", body=body, standing=[statement]
            ),
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


async def _wait_until_blocked_on_a_lock(env):
    import asyncio

    for _ in range(200):
        waiting = await env.db.fetch_val(
            "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
            "AND datname = current_database()"
        )
        if waiting:
            return
        await asyncio.sleep(0.025)
    raise AssertionError("the writer never waited on the held lock")


@pytest.mark.asyncio
async def test_the_certificate_mcp_room_tool_uses_local_membership_then_refuses_on_a_held_deny(
    registered_privacy_app, monkeypatch
):
    import asyncio
    import json as jsonlib

    import aweb.mcp.tools.room as mcp_room
    from aweb.application_state import application_registry_client
    from mcp_runtime_fixtures import mounted_mcp
    from test_team_room import metadata, post_payload

    env = registered_privacy_app
    room = await metadata(env)
    registry, follower, handle, statement = await _standing_setup(env, monkeypatch)
    actor = env.actors["alice"]

    async def no_registry_membership(*args, **kwargs):
        raise AssertionError("the certificate MCP lane read registry membership")

    monkeypatch.setattr(mcp_room, "current_membership", no_registry_membership)
    async with mounted_mcp(
        env.app,
        db_infra=env.infra,
        redis=env.redis,
        registry_client=application_registry_client(env.app.state),
    ):
        first = await _mcp_room_post(
            env,
            actor,
            statement,
            post_payload(env, room, actor="alice", text="mcp one"),
        )
        assert not first["result"].get("isError"), first

        held = post_payload(env, room, actor="alice", text="mcp held")
        message_id = jsonlib.loads(held["signed_payload"])["message_id"]
        async with env.db.transaction() as holder:
            await holder.fetch_one(
                "SELECT 1 FROM {{tables.team_rooms}} WHERE room_id=$1 FOR UPDATE",
                room["room_id"],
            )
            waiting = asyncio.create_task(_mcp_room_post(env, actor, statement, held))
            await _wait_until_blocked_on_a_lock(env)
            registry.invalidate(handle)
            moment = _now().replace(microsecond=0)
            follower.view.apply(registry.range(0, observed=moment), now=_qualified())
        refused = await waiting
        assert refused["result"].get("isError"), refused
        stored = await env.db.fetch_val(
            "SELECT count(*) FROM {{tables.room_messages}} WHERE message_id=$1",
            message_id,
        )
        assert stored == 0


@pytest.mark.asyncio
async def test_the_mcp_room_tool_keeps_a_stale_feed_distinct_from_a_deny(
    registered_privacy_app, monkeypatch
):
    import aweb.mcp.tools.room as mcp_room
    from aweb.application_state import application_registry_client
    from mcp_runtime_fixtures import mounted_mcp
    from test_team_room import metadata, post_payload

    env = registered_privacy_app
    room = await metadata(env)
    registry, follower, handle, statement = await _standing_setup(env, monkeypatch)
    actor = env.actors["alice"]
    feeds = env.app.state.standing_feeds
    current = feeds.clock
    read_projection = mcp_room.read_member_projection
    change = {}

    async def projection_then_change(*args, **kwargs):
        # Admission has passed; the change lands before the tool's own check.
        row = await read_projection(*args, **kwargs)
        if change.get("stale"):
            feeds.clock = lambda: _exact(_now() + timedelta(seconds=31))
        if change.get("deny"):
            registry.invalidate(handle)
            moment = _now().replace(microsecond=0)
            follower.view.apply(registry.range(0, observed=moment), now=_qualified())
        change.clear()
        return row

    monkeypatch.setattr(mcp_room, "read_member_projection", projection_then_change)
    async with mounted_mcp(
        env.app,
        db_infra=env.infra,
        redis=env.redis,
        registry_client=application_registry_client(env.app.state),
    ):
        change["stale"] = True
        stale = await _mcp_room_post(
            env, actor, statement, post_payload(env, room, actor="alice", text="stale")
        )
        feeds.clock = current
        assert stale["result"].get("isError"), stale
        assert "standing_unavailable" in stale["result"]["content"][0]["text"], stale

        change["deny"] = True
        denied = await _mcp_room_post(
            env, actor, statement, post_payload(env, room, actor="alice", text="denied")
        )
        assert denied["result"].get("isError"), denied
        assert "standing_denied" in denied["result"]["content"][0]["text"], denied


async def _live_write(env, method, path, payload):
    import json as jsonlib

    body = jsonlib.dumps(payload).encode()
    return await env.client.request(
        method,
        path,
        content=body,
        headers={
            **_actor_v2_headers(
                env, env.actors["alice"], method=method, path=path, body=body
            ),
            "Content-Type": "application/json",
        },
    )


@pytest.mark.asyncio
async def test_identity_wide_writes_keep_their_live_owner_check_without_a_statement(
    registered_privacy_app, monkeypatch
):
    from test_agents_suggest_alias_http import _assertion

    env = registered_privacy_app
    await _standing_setup(env, monkeypatch)
    # The live lane reaches the route: a local agent's inbound mode is its
    # existing 409, not a standing refusal.
    mode = await _live_write(
        env, "PATCH", "/v1/agents/me/inbound-mode", {"inbound_mode": "contacts_only"}
    )
    assert mode.status_code == 409, mode.text
    published = await _live_write(
        env, "PUT", "/v1/agents/me/encryption-key", _assertion(env.actors["alice"])
    )
    assert published.status_code == 200, published.text
    ordinary = await _roster(env)
    assert ordinary.json()["detail"]["code"] == "standing_required"


async def _contact_bind_while_the_row_is_held(env, monkeypatch, *, deny: bool):
    import asyncio
    import json as jsonlib
    from datetime import datetime as dt

    from awid.signing import canonical_json_bytes, sign_message
    from test_cli_never_grants import registry_listener
    from test_id_tree_contact_replacement import _VECTORS

    from aweb.federation.activation import build_federation_authority_activation
    from aweb.messaging.contacts import add_contact

    registry_view, follower, handle, statement = await _standing_setup(env, monkeypatch)
    owner = env.actors["alice"]
    domain, name = "standing-contact.test", "responsible-human"
    address = f"{domain}/{name}"
    root = _VECTORS["keys"]["root"]
    root_seed = bytes.fromhex(root["seed_hex"])
    old, new = _VECTORS["keys"]["alice"], _VECTORS["keys"]["replacement_human"]
    async with registry_listener(env) as (registry, registry_origin):
        for identity in (old, new):
            await registry.register_did(
                identity["did_key"], bytes.fromhex(identity["seed_hex"])
            )
        await env.registry.ensure_namespace(domain=domain, controller=root_seed)
        await registry.update_namespace_delivery_origin(
            domain, root_seed, "https://recipient.example.test"
        )
        await registry.register_address(
            domain, name, old["did_aw"], root_seed, current_did_key=old["did_key"]
        )
        contact = await add_contact(
            env.infra,
            owner_did=owner.did,
            contact_address=address,
            contact_did_aw=old["did_aw"],
            binding_controller_did=root["did_key"],
            label="Standing contact",
        )
        monkeypatch.setenv("APP_ENV", "development")
        monkeypatch.setenv("AWEB_FEDERATION_TEST", "1")
        monkeypatch.setenv("AWEB_FEDERATION_TEST_DEFAULT_REGISTRY", "1")
        monkeypatch.setenv("AWID_REGISTRY_URL", registry_origin)
        env.app.state.federation_authority = build_federation_authority_activation(
            env.infra, public_origin=str(env.client.base_url).rstrip("/")
        )
        await registry.reassign_address(domain, name, new["did_aw"], root_seed)
        timestamp = dt.now(timezone.utc).replace(microsecond=0).isoformat()
        announcement = canonical_json_bytes(
            {
                "address": address,
                "controller_did": root["did_key"],
                "old_did": old["did_aw"],
                "new_did": new["did_aw"],
                "timestamp": timestamp,
            }
        )
        body = jsonlib.dumps(
            {
                "address": address,
                "expected_old_did_aw": old["did_aw"],
                "new_did_aw": new["did_aw"],
                "controller_did": root["did_key"],
                "timestamp": timestamp,
                "signature": sign_message(root_seed, announcement),
                "accept_reassignment": True,
            }
        ).encode()
        path = f"/v1/contacts/{contact['contact_id']}/bind"

        async def bind():
            return await env.client.post(
                path,
                content=body,
                headers={
                    **_actor_v2_headers(
                        env,
                        owner,
                        method="POST",
                        path=path,
                        body=body,
                        standing=[statement],
                    ),
                    "Content-Type": "application/json",
                },
            )

        async with env.db.transaction() as holder:
            await holder.fetch_one(
                "SELECT 1 FROM {{tables.contacts}} WHERE contact_id=$1::uuid FOR UPDATE",
                contact["contact_id"],
            )
            waiting = asyncio.create_task(bind())
            await _wait_until_blocked_on_a_lock(env)
            if deny:
                registry_view.invalidate(handle)
                moment = _now().replace(microsecond=0)
                follower.view.apply(
                    registry_view.range(0, observed=moment), now=_qualified()
                )
        response = await waiting
        bound = await env.db.fetch_val(
            "SELECT contact_did_aw FROM {{tables.contacts}} WHERE contact_id=$1::uuid",
            contact["contact_id"],
        )
        env.app.state.federation_authority = None
    return response, bound, old["did_aw"], new["did_aw"]


@pytest.mark.asyncio
async def test_a_deny_applied_while_a_contact_bind_waits_refuses_with_no_write(
    registered_privacy_app, monkeypatch
):
    response, bound, old, _new = await _contact_bind_while_the_row_is_held(
        registered_privacy_app, monkeypatch, deny=True
    )
    assert response.status_code == 403, response.text
    assert bound == old


@pytest.mark.asyncio
async def test_a_contact_bind_that_waited_with_standing_unchanged_commits(
    registered_privacy_app, monkeypatch
):
    response, bound, _old, new = await _contact_bind_while_the_row_is_held(
        registered_privacy_app, monkeypatch, deny=False
    )
    assert response.status_code == 200, response.text
    assert bound == new


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "status", "marker"),
    [
        # Past authentication, the missing request is its existing 404.
        ("/v1/apps/requests/00000000-0000-4000-8000-000000000000/decline", 404, ""),
        # Past authentication, a non-admin member is refused by install-admin policy.
        ("/v1/apps/no-such-app/reverify", 403, "admin_required"),
        ("/v1/apps/no-such-app/uninstall", 403, "admin_required"),
    ],
)
async def test_install_admin_acts_keep_their_live_lane_without_a_statement(
    registered_privacy_app, monkeypatch, path, status, marker
):
    env = registered_privacy_app
    await _standing_setup(env, monkeypatch)
    response = await _live_write(env, "POST", path, {"expected_generation": 1})
    assert response.status_code == status, response.text
    assert marker in response.text, response.text
    ordinary = await _roster(env)
    assert ordinary.json()["detail"]["code"] == "standing_required"


_TEAM_LIST_READS = frozenset(
    {
        "get_team_revocations",
        "get_team_revocations_fresh",
        "get_team_revocations_for_certificates",
        "list_team_certificates",
        "refresh_team_certificates_after_miss",
    }
)


def _record_registry_reads(monkeypatch, client, *, status_failure=None) -> list[str]:
    """Record the registry client's exact status reads; refuse team-list reads.

    The client is a frozen dataclass, so its class methods are wrapped for the
    test's duration; each wrapper still runs the real read.
    """
    calls: list[str] = []
    cls = type(client)

    def refuse(name):
        async def read(self, *args, **kwargs):
            raise AssertionError(f"a live act read a whole-team list: {name}")

        return read

    for name in _TEAM_LIST_READS:
        monkeypatch.setattr(cls, name, refuse(name), raising=False)
    exact = cls.get_team_certificate_status_fresh

    async def exact_status(self, *args, **kwargs):
        calls.append("get_team_certificate_status_fresh")
        if status_failure is not None:
            raise status_failure
        return await exact(self, *args, **kwargs)

    monkeypatch.setattr(cls, "get_team_certificate_status_fresh", exact_status)
    kept = cls.team_certificate_standing

    async def kept_standing(self, *args, **kwargs):
        calls.append("team_certificate_standing")
        return await kept(self, *args, **kwargs)

    monkeypatch.setattr(cls, "team_certificate_standing", kept_standing)
    return calls


async def _live_key_publish(env, monkeypatch, *, status_failure=None):
    from test_agents_suggest_alias_http import _assertion

    from aweb.application_state import application_registry_client

    await _standing_setup(env, monkeypatch)
    calls = _record_registry_reads(
        monkeypatch,
        application_registry_client(env.app.state),
        status_failure=status_failure,
    )
    response = await _live_write(
        env, "PUT", "/v1/agents/me/encryption-key", _assertion(env.actors["alice"])
    )
    return response, calls


@pytest.mark.asyncio
async def test_a_live_act_reads_the_exact_certificate_status_not_the_team_list(
    registered_privacy_app, monkeypatch
):
    response, recording = await _live_key_publish(registered_privacy_app, monkeypatch)
    assert response.status_code == 200, response.text
    assert "get_team_certificate_status_fresh" in recording


@pytest.mark.asyncio
async def test_a_live_act_with_a_revoked_certificate_is_refused_by_its_exact_status(
    registered_privacy_app, monkeypatch
):
    env = registered_privacy_app
    await _revoke_current_certificate(env)
    response, recording = await _live_key_publish(env, monkeypatch)
    assert response.status_code == 401, response.text
    assert "revoked" in response.text
    assert "get_team_certificate_status_fresh" in recording


@pytest.mark.asyncio
async def test_a_live_act_under_a_superseded_team_key_is_refused(
    registered_privacy_app, monkeypatch
):
    from awid.did import did_key_from_signing_key

    from aweb.application_state import application_registry_client

    env = registered_privacy_app
    name, domain = TEAM.split(":", 1)
    await application_registry_client(env.app.state).rotate_team_key(
        domain,
        name,
        expected_team_did_key=did_key_from_signing_key(env.team_sk),
        new_team_did_key=did_key_from_signing_key(bytes([77]) * 32),
        namespace_controller_signing_key=env.namespace_sk,
    )
    response, recording = await _live_key_publish(env, monkeypatch)
    assert response.status_code == 401, response.text
    assert response.json()["detail"]["code"] == "team_key_not_current"


@pytest.mark.asyncio
async def test_a_live_act_is_unavailable_when_its_exact_status_cannot_be_read(
    registered_privacy_app, monkeypatch
):
    from awid.registry import RegistryError

    response, _recording = await _live_key_publish(
        registered_privacy_app,
        monkeypatch,
        status_failure=RegistryError("registry down", status_code=503),
    )
    assert response.status_code == 503, response.text


@pytest.mark.asyncio
async def test_a_replacement_credential_connects_on_its_exact_status_not_the_team_list(
    registered_privacy_app, monkeypatch
):
    from aweb.application_state import application_registry_client

    env = registered_privacy_app
    await _standing_setup(env, monkeypatch)
    calls = _record_registry_reads(
        monkeypatch, application_registry_client(env.app.state)
    )
    # The helper asserts the live connect's 200 and binds the replacement row.
    await _replace_and_reconnect(env)
    assert "get_team_certificate_status_fresh" in calls


async def _chat_to_bob(env, monkeypatch, *, status_failure=None):
    import json as jsonlib

    from test_chat_http import _signed_local_chat_payload

    from aweb.application_state import application_registry_client

    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)
    calls = _record_registry_reads(
        monkeypatch,
        application_registry_client(env.app.state),
        status_failure=status_failure,
    )
    alice = env.actors["alice"]
    timestamp = _now().replace(microsecond=0).isoformat().replace("+00:00", "Z")
    message_id, payload = _signed_local_chat_payload(
        alice.sk, alice.did, timestamp=timestamp
    )
    body = jsonlib.dumps(payload).encode()
    response = await env.client.post(
        "/v1/chat/sessions",
        content=body,
        headers={
            **_actor_v2_headers(
                env,
                alice,
                method="POST",
                path="/v1/chat/sessions",
                body=body,
                standing=[statement],
            ),
            "Content-Type": "application/json",
        },
    )
    stored = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.chat_messages}} WHERE message_id=$1::uuid",
        message_id,
    )
    return response, stored, calls


@pytest.mark.asyncio
async def test_a_participant_is_checked_by_its_kept_exact_status_not_the_team_list(
    registered_privacy_app, monkeypatch
):
    response, stored, calls = await _chat_to_bob(registered_privacy_app, monkeypatch)
    assert response.status_code == 200, response.text
    assert stored == 1
    assert "team_certificate_standing" in calls


@pytest.mark.asyncio
async def test_a_revoked_participant_loses_its_team_context_by_its_exact_status(
    registered_privacy_app, monkeypatch
):
    env = registered_privacy_app
    await _revoke_current_certificate(env, "bob")
    response, stored, calls = await _chat_to_bob(env, monkeypatch)
    assert response.status_code != 200, response.text
    assert stored == 0
    assert "team_certificate_standing" in calls


@pytest.mark.asyncio
async def test_a_participant_whose_status_cannot_be_read_is_unavailable(
    registered_privacy_app, monkeypatch
):
    from awid.registry import RegistryError

    # The shared owner's read goes through the fresh read on this client: fail it.
    response, stored, _calls = await _chat_to_bob(
        registered_privacy_app,
        monkeypatch,
        status_failure=RegistryError("registry down", status_code=503),
    )
    assert response.status_code == 503, response.text
    assert stored == 0


@pytest.mark.asyncio
async def test_mail_delivery_checks_shared_teams_by_exact_status_not_the_team_list(
    registered_privacy_app, monkeypatch
):
    import json as jsonlib

    from test_mail_retry_after_lost_completion import RetryPath, signed_mail

    from aweb.application_state import application_registry_client

    env = registered_privacy_app
    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)
    calls = _record_registry_reads(
        monkeypatch, application_registry_client(env.app.state)
    )
    payload = signed_mail(
        env,
        path=RetryPath.NAMED_RECIPIENT,
        recipient_stable_id=env.actors["bob"].stable_id,
    )
    body = jsonlib.dumps(payload).encode()
    response = await env.client.post(
        "/v1/messages",
        content=body,
        headers={
            **_actor_v2_headers(
                env,
                env.actors["alice"],
                method="POST",
                path="/v1/messages",
                body=body,
                standing=[statement],
            ),
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200, response.text
    assert "team_certificate_standing" in calls


async def _mail_send_while_the_recipient_is_held(
    env, monkeypatch, *, deny: bool, continuation: bool = False
):
    import asyncio
    import json as jsonlib

    from test_mail_retry_after_lost_completion import RetryPath, signed_mail

    registry_view, follower, handle, statement = await _standing_setup(env, monkeypatch)
    bob = env.actors["bob"]

    async def send(body):
        return await env.client.post(
            "/v1/messages",
            content=body,
            headers={
                **_actor_v2_headers(
                    env,
                    env.actors["alice"],
                    method="POST",
                    path="/v1/messages",
                    body=body,
                    standing=[statement],
                ),
                "Content-Type": "application/json",
            },
        )

    payload = signed_mail(
        env, path=RetryPath.NAMED_RECIPIENT, recipient_stable_id=bob.stable_id
    )
    if continuation:
        opened = await send(jsonlib.dumps(payload).encode())
        assert opened.status_code == 200, opened.text
        payload = signed_mail(
            env,
            path=RetryPath.STORED_CONVERSATION,
            recipient_stable_id=bob.stable_id,
            conversation_id=opened.json()["conversation_id"],
        )
    body = jsonlib.dumps(payload).encode()

    async with env.db.transaction() as holder:
        # A new thread reads the recipient FOR SHARE; a continuation updates
        # its stored conversation row.
        if continuation:
            await holder.fetch_one(
                "SELECT 1 FROM {{tables.conversations}} "
                "WHERE conversation_id=$1::uuid FOR UPDATE",
                payload["conversation_id"],
            )
        else:
            await holder.fetch_one(
                "SELECT 1 FROM {{tables.agents}} WHERE agent_id=$1 FOR UPDATE", bob.id
            )
        waiting = asyncio.create_task(send(body))
        await _wait_until_blocked_on_a_lock(env)
        if deny:
            registry_view.invalidate(handle)
            moment = _now().replace(microsecond=0)
            follower.view.apply(
                registry_view.range(0, observed=moment), now=_qualified()
            )
    response = await waiting
    stored = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.messages}} WHERE message_id=$1::uuid",
        payload["message_id"],
    )
    return response, stored


@pytest.mark.asyncio
@pytest.mark.parametrize("continuation", [False, True], ids=["new", "continuation"])
async def test_a_deny_applied_while_a_mail_send_waits_refuses_with_no_message(
    registered_privacy_app, monkeypatch, continuation
):
    response, stored = await _mail_send_while_the_recipient_is_held(
        registered_privacy_app, monkeypatch, deny=True, continuation=continuation
    )
    assert response.status_code == 403, response.text
    assert response.json()["detail"]["code"] == "standing_denied"
    assert stored == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("continuation", [False, True], ids=["new", "continuation"])
async def test_a_mail_send_that_waited_with_standing_unchanged_commits(
    registered_privacy_app, monkeypatch, continuation
):
    response, stored = await _mail_send_while_the_recipient_is_held(
        registered_privacy_app, monkeypatch, deny=False, continuation=continuation
    )
    assert response.status_code == 200, response.text
    assert stored == 1


async def _chat_send_while_the_recipient_is_held(env, monkeypatch, *, deny: bool):
    import asyncio
    import json as jsonlib

    from test_chat_http import _signed_local_chat_payload

    registry_view, follower, handle, statement = await _standing_setup(env, monkeypatch)
    alice, bob = env.actors["alice"], env.actors["bob"]
    timestamp = _now().replace(microsecond=0).isoformat().replace("+00:00", "Z")
    message_id, payload = _signed_local_chat_payload(
        alice.sk, alice.did, timestamp=timestamp
    )
    body = jsonlib.dumps(payload).encode()

    async def send():
        return await env.client.post(
            "/v1/chat/sessions",
            content=body,
            headers={
                **_actor_v2_headers(
                    env,
                    alice,
                    method="POST",
                    path="/v1/chat/sessions",
                    body=body,
                    standing=[statement],
                ),
                "Content-Type": "application/json",
            },
        )

    async with env.db.transaction() as holder:
        await holder.fetch_one(
            "SELECT 1 FROM {{tables.agents}} WHERE agent_id=$1 FOR UPDATE", bob.id
        )
        waiting = asyncio.create_task(send())
        await _wait_until_blocked_on_a_lock(env)
        if deny:
            registry_view.invalidate(handle)
            moment = _now().replace(microsecond=0)
            follower.view.apply(
                registry_view.range(0, observed=moment), now=_qualified()
            )
    response = await waiting
    stored = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.chat_messages}} WHERE message_id=$1::uuid",
        message_id,
    )
    sessions = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.chat_sessions}} WHERE session_id=$1::uuid",
        payload["session_id"],
    )
    return response, stored, sessions


@pytest.mark.asyncio
async def test_a_deny_applied_while_a_chat_send_waits_refuses_with_no_session_or_message(
    registered_privacy_app, monkeypatch
):
    response, stored, sessions = await _chat_send_while_the_recipient_is_held(
        registered_privacy_app, monkeypatch, deny=True
    )
    assert response.status_code == 403, response.text
    assert response.json()["detail"]["code"] == "standing_denied"
    assert (stored, sessions) == (0, 0)


@pytest.mark.asyncio
async def test_a_chat_send_that_waited_with_standing_unchanged_commits(
    registered_privacy_app, monkeypatch
):
    response, stored, sessions = await _chat_send_while_the_recipient_is_held(
        registered_privacy_app, monkeypatch, deny=False
    )
    assert response.status_code == 200, response.text
    assert (stored, sessions) == (1, 1)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "revoke_opening_certificate", [False, True], ids=["unchanged", "deny-not-applied"]
)
async def test_shared_team_policy_uses_the_opening_statement_until_its_deny_applies(
    registered_privacy_app, monkeypatch, revoke_opening_certificate
):
    """The sender's own opening credential is decided by its row, statement and
    feed; only other credentials go to the exact-status owner (Antares fb22c1a0;
    protocol coordination's review probe 8628b987)."""
    import json as jsonlib

    from test_mail_retry_after_lost_completion import RetryPath, signed_mail

    from aweb.application_state import application_registry_client

    env = registered_privacy_app
    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)
    if revoke_opening_certificate:
        # Revoked at the registry; the consumer has not applied the deny.
        await _revoke_current_certificate(env)
    admitted = await _roster(env, standing=[statement])
    assert admitted.status_code == 200, admitted.text
    client = application_registry_client(env.app.state)
    _record_registry_reads(monkeypatch, client)
    cls = type(client)
    original = cls.team_certificate_standing
    certificate_reads = []

    async def observed(self, domain, name, certificate_id, *args, **kwargs):
        certificate_reads.append(certificate_id)
        return await original(self, domain, name, certificate_id, *args, **kwargs)

    monkeypatch.setattr(cls, "team_certificate_standing", observed)
    payload = signed_mail(
        env,
        path=RetryPath.NAMED_RECIPIENT,
        recipient_stable_id=env.actors["bob"].stable_id,
    )
    body = jsonlib.dumps(payload).encode()
    response = await env.client.post(
        "/v1/messages",
        content=body,
        headers={
            **_actor_v2_headers(
                env,
                env.actors["alice"],
                method="POST",
                path="/v1/messages",
                body=body,
                standing=[statement],
            ),
            "Content-Type": "application/json",
        },
    )
    stored = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.messages}} WHERE message_id=$1::uuid",
        payload["message_id"],
    )
    assert response.status_code == 200, (response.text, certificate_reads)
    assert stored == 1
    # The opening credential is never sent to the exact-status owner; the
    # recipient's certificate is.
    assert env.standing_certificate_id not in certificate_reads
    assert certificate_reads


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "revoke_opening_certificate", [False, True], ids=["unchanged", "deny-not-applied"]
)
async def test_participant_policy_keeps_the_ordinary_opening_standing(
    registered_privacy_app, monkeypatch, revoke_opening_certificate
):
    """Participant discovery's shared-team policy decides the caller's own
    credential by its statement (review probe 296a8c27)."""
    from aweb.application_state import application_registry_client

    env = registered_privacy_app
    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)
    if revoke_opening_certificate:
        await _revoke_current_certificate(env)
    admitted = await _roster(env, standing=[statement])
    assert admitted.status_code == 200, admitted.text
    client = application_registry_client(env.app.state)
    _record_registry_reads(monkeypatch, client)
    cls = type(client)
    original = cls.team_certificate_standing
    certificate_reads = []

    async def observed(self, domain, name, certificate_id, *args, **kwargs):
        certificate_reads.append(certificate_id)
        return await original(self, domain, name, certificate_id, *args, **kwargs)

    monkeypatch.setattr(cls, "team_certificate_standing", observed)
    path = "/v1/messaging/participants/bob"
    response = await env.client.get(
        path,
        headers=_actor_v2_headers(
            env,
            env.actors["alice"],
            method="GET",
            path=path,
            body=b"",
            standing=[statement],
        ),
    )
    assert response.status_code == 200, (response.text, certificate_reads)
    assert response.json()["alias"] == "bob"
    assert env.standing_certificate_id not in certificate_reads
    assert certificate_reads


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "deny_in_wait", [False, True], ids=["unchanged", "deny-after-policy"]
)
async def test_native_accept_rechecks_its_own_receipt_after_the_message_lock(
    registered_privacy_app, monkeypatch, deny_in_wait
):
    """Native acceptance re-decides the ingress's own receipt before its unit of
    work commits (review witness ffe70c9a)."""
    import asyncio
    import json
    from uuid import UUID

    from fastapi import HTTPException
    from test_human_channels_native_send import HostAuthority, dto
    from test_mail_retry_after_lost_completion import RetryPath, signed_mail

    from aweb.application_state import application_registry_client
    from aweb.human_channels.contract import ContractError
    from aweb.human_channels.native import NativeMessagingService

    env = registered_privacy_app
    issuer, follower, handle, statement = await _standing_setup(env, monkeypatch)
    await env.db.execute(
        "CREATE TABLE public.host_authority (actor_id UUID PRIMARY KEY,principal TEXT,"
        "signing_key TEXT,custody TEXT,active BOOLEAN,revision INTEGER,"
        "encryption_assertion JSONB)"
    )
    for alias in ("alice", "bob"):
        row = await env.db.fetch_one(
            "SELECT agent_id,did_key,did_aw FROM {{tables.agents}} WHERE agent_id=$1",
            env.actors[alias].id,
        )
        await env.db.execute(
            "INSERT INTO public.host_authority(actor_id,principal,signing_key,custody,"
            "active,revision) VALUES ($1,$2,$3,'self_custodial',true,1)",
            row["agent_id"],
            row["did_aw"] or row["did_key"],
            row["did_key"],
        )
    binding = dto(
        "ServiceBinding",
        dict(
            service="did:aw:service",
            signing_key_id=env.actors["alice"].did,
            audience=str(env.client.base_url).rstrip("/"),
        ),
    )

    class ObservedNative(NativeMessagingService):
        async def resolve(self, auth, request):
            self.observed_auth = auth
            return await super().resolve(auth, request)

        async def prepare(self, auth, request, **kwargs):
            self.observed_auth = auth
            self.observed_standing = kwargs.get("opening_standing")
            return await super().prepare(auth, request, **kwargs)

    service = ObservedNative(
        env.infra,
        authority=HostAuthority(env.db, binding),
        service=binding,
        registry_client=application_registry_client(env.app.state),
    )
    env.app.state.human_channels_service = service

    async def post(path, payload):
        body = json.dumps(payload).encode()
        return await env.client.post(
            path,
            content=body,
            headers={
                **_actor_v2_headers(
                    env,
                    env.actors["alice"],
                    method="POST",
                    path=path,
                    body=body,
                    standing=[statement],
                ),
                "Content-Type": "application/json",
            },
        )

    resolved = await post(
        "/v1/messaging/resolve",
        dict(version="aweb-human-resolve-v1", team_id=TEAM, selector="bob"),
    )
    assert resolved.status_code == 200, resolved.text
    payload = signed_mail(
        env,
        path=RetryPath.STORED_CONVERSATION,
        recipient_stable_id=env.actors["bob"].stable_id,
        conversation_id=str(uuid4()),
    )
    principal = service.observed_auth.did_aw or service.observed_auth.did_key
    request = dict(
        version="aweb-human-prepare-v1",
        kind="mail",
        message_id=payload["message_id"],
        conversation_id=payload["conversation_id"],
        author=dict(kind="native", did=principal),
        format="native_plaintext",
        envelope=json.dumps({k: payload[k] for k in ("signed_payload", "signature")}),
        target=resolved.json(),
    )
    prepared_response = await post("/v1/messaging/prepare", request)
    assert prepared_response.status_code == 200, prepared_response.text
    prepared = dto("PreparedSend", prepared_response.json())
    assert service.observed_standing is not None
    # The unit of work gets this ingress's own receipt, not prepare's.
    fresh_request, _ = await _admitted_receipt(env, statement)
    opening = fresh_request.state.member_standing
    assert opening is not service.observed_standing
    key = dto(
        "IngressKey",
        dict(
            issuer=principal,
            namespace="review",
            key="native-1",
            input_hash="sha256:" + "11" * 32,
        ),
    )

    async def accept():
        try:
            async with service.unit_of_work(
                service.observed_auth, opening_standing=opening
            ) as uow:
                assert await uow.claim_ingress(key) is None
                accepted = await uow.accept(prepared)
                result = dto(
                    "IngressResult",
                    dict(
                        version="aweb-ingress-result-v1",
                        key=key.value,
                        accepted=accepted.value,
                        result={},
                    ),
                )
                await uow.finish_ingress(result)
                return accepted
        except (HTTPException, ContractError) as refused:
            return refused

    waiting = None
    try:
        async with env.db.transaction() as holder:
            await holder.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                "native-message:" + payload["message_id"],
            )
            waiting = asyncio.create_task(accept())
            await _wait_until_blocked_on_a_lock(env)
            if deny_in_wait:
                issuer.invalidate(handle)
                follower.view.apply(
                    issuer.range(0, observed=_now().replace(microsecond=0)),
                    now=_qualified(),
                )
        result = await asyncio.wait_for(waiting, 10)
    finally:
        if waiting is not None and not waiting.done():
            waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)
    stored = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.messages}} WHERE message_id=$1",
        UUID(payload["message_id"]),
    )
    if deny_in_wait:
        assert isinstance(result, (HTTPException, ContractError)), (result, stored)
        assert stored == 0
    else:
        assert not isinstance(result, (HTTPException, ContractError)), str(result)
        assert stored == 1


def _deny_when_registry_reads(registry_app, path, deny):
    """Apply ``deny`` when the request under test reads ``path`` from the registry."""
    stack = registry_app.middleware_stack or registry_app.build_middleware_stack()

    async def hook(scope, receive, send):
        if scope.get("type") == "http" and scope.get("path") == path:
            deny()
        await stack(scope, receive, send)

    registry_app.middleware_stack = hook


async def _contact_add_with_deny_at_resolution(env, monkeypatch, *, deny: bool):
    import json as jsonlib

    from test_cli_never_grants import registry_listener
    from test_id_tree_contact_replacement import _VECTORS

    from aweb.federation.activation import build_federation_authority_activation

    registry_view, follower, handle, statement = await _standing_setup(env, monkeypatch)
    domain, name = "standing-add.test", "someone"
    address = f"{domain}/{name}"
    root_seed = bytes.fromhex(_VECTORS["keys"]["root"]["seed_hex"])
    someone = _VECTORS["keys"]["alice"]
    applied = []

    def apply_deny():
        applied.append(True)
        registry_view.invalidate(handle)
        moment = _now().replace(microsecond=0)
        follower.view.apply(registry_view.range(0, observed=moment), now=_qualified())

    if deny:
        _deny_when_registry_reads(
            env.registry_app, f"/v1/namespaces/{domain}/addresses/{name}", apply_deny
        )
    async with registry_listener(env) as (registry, registry_origin):
        await registry.register_did(
            someone["did_key"], bytes.fromhex(someone["seed_hex"])
        )
        await env.registry.ensure_namespace(domain=domain, controller=root_seed)
        await registry.update_namespace_delivery_origin(
            domain, root_seed, "https://recipient.example.test"
        )
        await registry.register_address(
            domain,
            name,
            someone["did_aw"],
            root_seed,
            current_did_key=someone["did_key"],
        )
        monkeypatch.setenv("APP_ENV", "development")
        monkeypatch.setenv("AWEB_FEDERATION_TEST", "1")
        monkeypatch.setenv("AWEB_FEDERATION_TEST_DEFAULT_REGISTRY", "1")
        monkeypatch.setenv("AWID_REGISTRY_URL", registry_origin)
        env.app.state.federation_authority = build_federation_authority_activation(
            env.infra, public_origin=str(env.client.base_url).rstrip("/")
        )
        body = jsonlib.dumps({"contact_address": address, "label": "added"}).encode()
        response = await env.client.post(
            "/v1/contacts",
            content=body,
            headers={
                **_actor_v2_headers(
                    env,
                    env.actors["alice"],
                    method="POST",
                    path="/v1/contacts",
                    body=body,
                    standing=[statement],
                ),
                "Content-Type": "application/json",
            },
        )
        env.app.state.federation_authority = None
    stored = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.contacts}} WHERE owner_did=$1 AND contact_address=$2",
        env.actors["alice"].did,
        address,
    )
    assert bool(applied) == deny, "the deny applies while the add resolves its target"
    return response, stored


@pytest.mark.asyncio
async def test_a_deny_applied_while_a_contact_add_resolves_writes_nothing(
    registered_privacy_app, monkeypatch
):
    response, stored = await _contact_add_with_deny_at_resolution(
        registered_privacy_app, monkeypatch, deny=True
    )
    assert response.status_code == 403, response.text
    assert response.json()["detail"]["code"] == "standing_denied"
    assert stored == 0


@pytest.mark.asyncio
async def test_a_contact_add_with_standing_unchanged_is_stored(
    registered_privacy_app, monkeypatch
):
    response, stored = await _contact_add_with_deny_at_resolution(
        registered_privacy_app, monkeypatch, deny=False
    )
    assert response.status_code == 200, response.text
    assert stored == 1


async def _contact_remove_while_the_row_is_held(env, monkeypatch, *, deny: bool):
    import asyncio

    from aweb.messaging.contacts import add_contact

    owner = env.actors["alice"]
    contact = await add_contact(
        env.infra,
        owner_did=owner.did,
        contact_address="standing-remove.test/someone",
        label="to remove",
    )
    registry_view, follower, handle, statement = await _standing_setup(env, monkeypatch)
    path = f"/v1/contacts/{contact['contact_id']}"

    async def remove():
        return await env.client.request(
            "DELETE",
            path,
            headers=_actor_v2_headers(
                env, owner, method="DELETE", path=path, standing=[statement]
            ),
        )

    async with env.db.transaction() as holder:
        await holder.fetch_one(
            "SELECT 1 FROM {{tables.contacts}} WHERE contact_id=$1::uuid FOR UPDATE",
            contact["contact_id"],
        )
        waiting = asyncio.create_task(remove())
        await _wait_until_blocked_on_a_lock(env)
        if deny:
            registry_view.invalidate(handle)
            moment = _now().replace(microsecond=0)
            follower.view.apply(
                registry_view.range(0, observed=moment), now=_qualified()
            )
    response = await waiting
    remaining = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.contacts}} WHERE contact_id=$1::uuid",
        contact["contact_id"],
    )
    return response, remaining


@pytest.mark.asyncio
async def test_a_deny_applied_while_a_contact_remove_waits_keeps_it(
    registered_privacy_app, monkeypatch
):
    response, remaining = await _contact_remove_while_the_row_is_held(
        registered_privacy_app, monkeypatch, deny=True
    )
    assert response.status_code == 403, response.text
    assert response.json()["detail"]["code"] == "standing_denied"
    assert remaining == 1


@pytest.mark.asyncio
async def test_a_contact_remove_that_waited_with_standing_unchanged_removes_it(
    registered_privacy_app, monkeypatch
):
    response, remaining = await _contact_remove_while_the_row_is_held(
        registered_privacy_app, monkeypatch, deny=False
    )
    assert response.status_code == 200, response.text
    assert remaining == 0


async def _agent_write_while_held(env, monkeypatch, *, deny, hold, send):
    """Run an ordinary agent write while ``hold`` holds the row it waits on."""
    import asyncio

    registry_view, follower, handle, statement = await _standing_setup(env, monkeypatch)
    async with env.db.transaction() as holder:
        await hold(holder)
        waiting = asyncio.create_task(send(statement))
        await _wait_until_blocked_on_a_lock(env)
        if deny:
            registry_view.invalidate(handle)
            moment = _now().replace(microsecond=0)
            follower.view.apply(
                registry_view.range(0, observed=moment), now=_qualified()
            )
    return await waiting


async def _alice_workspace(env):
    return await env.db.fetch_one(
        "SELECT workspace_id, last_seen_at, hostname FROM {{tables.workspaces}} "
        "WHERE agent_id=$1 AND deleted_at IS NULL",
        env.actors["alice"].id,
    )


async def _post_as_alice(env, path, payload, statement, method="POST"):
    import json as jsonlib

    body = jsonlib.dumps(payload).encode()
    return await env.client.request(
        method,
        path,
        content=body,
        headers={
            **_actor_v2_headers(
                env,
                env.actors["alice"],
                method=method,
                path=path,
                body=body,
                standing=[statement],
            ),
            "Content-Type": "application/json",
        },
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("deny", [True, False], ids=["deny", "unchanged"])
async def test_heartbeat_rechecks_standing_after_its_workspace_wait(
    registered_privacy_app, monkeypatch, deny
):
    env = registered_privacy_app
    before = await _alice_workspace(env)
    response = await _agent_write_while_held(
        env,
        monkeypatch,
        deny=deny,
        hold=lambda holder: holder.fetch_one(
            "SELECT 1 FROM {{tables.workspaces}} WHERE workspace_id=$1 FOR UPDATE",
            before["workspace_id"],
        ),
        send=lambda statement: _post_as_alice(
            env, "/v1/agents/heartbeat", {}, statement
        ),
    )
    after = await _alice_workspace(env)
    if deny:
        assert response.status_code == 403, response.text
        assert response.json()["detail"]["code"] == "standing_denied"
        assert after["last_seen_at"] == before["last_seen_at"]
    else:
        assert response.status_code == 200, response.text
        assert after["last_seen_at"] != before["last_seen_at"]


@pytest.mark.asyncio
@pytest.mark.parametrize("deny", [True, False], ids=["deny", "unchanged"])
async def test_workspace_patch_rechecks_standing_after_its_workspace_wait(
    registered_privacy_app, monkeypatch, deny
):
    env = registered_privacy_app
    before = await _alice_workspace(env)
    origin = "https://github.com/example/standing-patch-" + uuid4().hex[:8]
    response = await _agent_write_while_held(
        env,
        monkeypatch,
        deny=deny,
        hold=lambda holder: holder.fetch_one(
            "SELECT 1 FROM {{tables.workspaces}} WHERE workspace_id=$1 FOR UPDATE",
            before["workspace_id"],
        ),
        send=lambda statement: _post_as_alice(
            env,
            "/v1/agents/me",
            {"hostname": "patched-host", "repo_origin": origin},
            statement,
            method="PATCH",
        ),
    )
    after = await _alice_workspace(env)
    repos = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.repos}} WHERE origin_url=$1 OR canonical_origin LIKE $2",
        origin,
        "%" + origin.rsplit("/", 1)[-1] + "%",
    )
    if deny:
        assert response.status_code == 403, response.text
        assert response.json()["detail"]["code"] == "standing_denied"
        assert after["hostname"] == before["hostname"]
        # The repo it would have created rolls back with the update.
        assert repos == 0
    else:
        assert response.status_code == 200, response.text
        assert after["hostname"] == "patched-host"
        assert repos == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("deny", [True, False], ids=["deny", "unchanged"])
async def test_control_signal_rechecks_standing_after_its_target_wait(
    registered_privacy_app, monkeypatch, deny
):
    env = registered_privacy_app
    bob = env.actors["bob"]
    response = await _agent_write_while_held(
        env,
        monkeypatch,
        deny=deny,
        # The signal's foreign key to its target waits on this row.
        hold=lambda holder: holder.fetch_one(
            "SELECT 1 FROM {{tables.agents}} WHERE agent_id=$1 FOR UPDATE", bob.id
        ),
        send=lambda statement: _post_as_alice(
            env, "/v1/agents/bob/control", {"signal": "pause"}, statement
        ),
    )
    signals = await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.control_signals}} WHERE target_agent_id=$1",
        bob.id,
    )
    if deny:
        assert response.status_code == 403, response.text
        assert response.json()["detail"]["code"] == "standing_denied"
        assert signals == 0
    else:
        assert response.status_code == 200, response.text
        assert signals == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("deny", [True, False], ids=["deny", "unchanged"])
async def test_event_subscription_rechecks_standing_after_its_row_wait(
    registered_privacy_app, monkeypatch, deny
):
    from installation_fixtures import install_fixture_app

    from aweb.app_registry import AppEmitKey, AppEventType

    env = registered_privacy_app
    alice = env.actors["alice"]
    await install_fixture_app(
        env.db,
        team_id=TEAM,
        app_id="folio",
        origin="https://folio.aweb.ai",
        app_version="1.x",
        manifest_version=1,
        digest="sha256:" + "ab" * 32,
        granted_scopes=["folio:read"],
        installed_by_agent_id=str(alice.id),
        event_types=[AppEventType(type="doc.changed", default_delivery_intent="wake")],
        emit_keys=[AppEmitKey(kid="emit-1", did_key=alice.did)],
    )
    first = await env.client.post(
        "/v1/events/subscriptions",
        json={"type": "folio/doc.changed", "resource_ref": "pitch"},
        headers=_actor_v2_headers(
            env,
            alice,
            method="POST",
            path="/v1/events/subscriptions",
            body=b'{"type":"folio/doc.changed","resource_ref":"pitch"}',
        ),
    )
    assert first.status_code == 200, first.text
    subscription_id = first.json()["subscription_id"]
    response = await _agent_write_while_held(
        env,
        monkeypatch,
        deny=deny,
        hold=lambda holder: holder.fetch_one(
            "SELECT 1 FROM {{tables.app_event_subscriptions}} "
            "WHERE subscription_id=$1::uuid FOR UPDATE",
            subscription_id,
        ),
        send=lambda statement: _post_as_alice(
            env,
            "/v1/events/subscriptions",
            {
                "type": "folio/doc.changed",
                "resource_ref": "pitch",
                "delivery_intent": "ambient",
            },
            statement,
        ),
    )
    intent = await env.db.fetch_val(
        "SELECT delivery_intent FROM {{tables.app_event_subscriptions}} "
        "WHERE subscription_id=$1::uuid",
        subscription_id,
    )
    if deny:
        assert response.status_code == 403, response.text
        assert response.json()["detail"]["code"] == "standing_denied"
        assert intent == "wake"
    else:
        assert response.status_code == 200, response.text
        assert intent == "ambient"
