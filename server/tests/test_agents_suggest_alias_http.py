"""Agent HTTP consumers use the serving app, registry, PostgreSQL and Redis."""

import asyncio
import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio

import aweb
from nacl.public import PrivateKey

from aweb.alias_allocator import candidate_name_prefixes
from aweb.alias_prefix_backfill import backfill_alias_prefixes, unkeyed_batch_sql
from aweb.embedding import OutboxRecoveryOwnership
from aweb.routes.agents import _FREE_TEAM_NAME_PREFIXES
from awid.e2ee_keys import (
    build_encryption_key_assertion,
    canonical_encryption_assertion,
)
from awid.signing import sign_message
from identity_binding_support import register_global_identity
from test_coordination_state_http import request_as
from test_dashboard_privacy import TEAM, privacy_stack
from test_messages_http import _encode_certificate, _make_certificate, _make_keypair


@pytest_asyncio.fixture
async def privacy_app(shared_test_pool, monkeypatch):
    async with privacy_stack(
        shared_test_pool, monkeypatch, outbox_recovery=OutboxRecoveryOwnership.HOST
    ) as env:
        # The stack seeds its members in SQL; key them with the one Python owner.
        await backfill_alias_prefixes(env.db, apply=True)
        yield env


async def _only_alice(env):
    # Supported inactive fixture rows are excluded by alias discovery.
    await env.db.execute(
        "UPDATE {{tables.workspaces}} SET deleted_at=NOW() WHERE team_id=$1 AND alias<>'alice'",
        TEAM,
    )
    await env.db.execute(
        "UPDATE {{tables.agents}} SET deleted_at=NOW() WHERE team_id=$1 AND alias<>'alice'",
        TEAM,
    )


async def _global_actor(env, alias="alice", *, address=""):
    actor = env.actors[alias]
    stable = await register_global_identity(env, actor, address)
    actor.certificate = _encode_certificate(
        _make_certificate(
            env.team_sk,
            env.team_did,
            actor.did,
            team_id=TEAM,
            alias=alias,
            identity_scope="global",
            member_did_aw=stable,
            member_address=address,
            certificate_id=f"global-{uuid4()}",
        )
    )
    response = await request_as(
        env,
        alias=alias,
        method="POST",
        path="/v1/connect",
        payload={"hostname": "test", "workspace_path": f"/global/{alias}"},
    )
    assert response.status_code == 200, response.text
    actor.workspace = UUID(response.json()["workspace_id"])
    assert response.json()["agent_id"] == str(actor.id)
    return stable


async def _suggest(env, payload=None):
    return await request_as(
        env,
        alias="alice",
        method="POST",
        path="/v1/agents/suggest-alias-prefix",
        payload=payload,
    )


@pytest.mark.asyncio
async def test_suggest_alias_prefix_returns_next_available_name(privacy_app):
    env = privacy_app
    response = await _suggest(env, {})
    assert response.status_code == 200, response.text
    assert response.json() == {
        "team_id": TEAM,
        "name_prefix": "charlie",
        "names": [{"name": "charlie"}],
    }


@pytest.mark.asyncio
async def test_suggest_alias_prefix_no_body_keeps_legacy_response_shape(privacy_app):
    env = privacy_app
    await _only_alice(env)
    response = await _suggest(env)
    assert response.status_code == 200, response.text
    assert response.json() == {"team_id": TEAM, "name_prefix": "bob"}


@pytest.mark.asyncio
async def test_suggest_alias_prefix_uses_agent_aliases_without_workspace_rows(
    privacy_app,
):
    env = privacy_app
    await _only_alice(env)
    await env.db.execute("DELETE FROM {{tables.workspaces}} WHERE team_id=$1", TEAM)
    response = await _suggest(env, {})
    assert response.status_code == 200, response.text
    assert response.json() == {
        "team_id": TEAM,
        "name_prefix": "bob",
        "names": [{"name": "bob"}],
    }


@pytest.mark.asyncio
async def test_suggest_alias_prefix_count_and_exclude_are_ordered(privacy_app):
    env = privacy_app
    response = await _suggest(env, {"exclude": ["charlie"], "count": 3})
    assert response.status_code == 200, response.text
    assert response.json() == {
        "team_id": TEAM,
        "name_prefix": "dave",
        "names": [{"name": "dave"}, {"name": "eve"}, {"name": "frank"}],
    }


@pytest.mark.asyncio
async def test_suggest_alias_prefix_global_uses_namespace_names_and_user_prefix(
    privacy_app,
):
    env = privacy_app
    await _global_actor(env, address="example.test/maria")
    registry = env.app.state.awid_registry_client
    # The names are published with independent namespace custody, not a list override.
    for domain, name in (
        ("example.test", "maria-alice"),
        ("example.test", "maria-bob"),
        ("example.test", "other-alice"),
        ("other.test", "maria-charlie"),
    ):
        sk, _, did = _make_keypair()
        stable = (await registry.register_did(did, sk)).did_aw
        controller = await env.registry.ensure_namespace(domain=domain)
        await registry.register_address(
            domain, name, stable, bytes(controller), current_did_key=did
        )
    response = await _suggest(
        env, {"scope": "global", "exclude": ["maria-charlie"], "count": 2}
    )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "team_id": TEAM,
        "name_prefix": "maria-dave",
        "names": [{"name": "maria-dave"}, {"name": "maria-eve"}],
    }


async def _publish_names(env, domain, names):
    """Register each name in domain through the registry, one identity each."""
    registry = env.app.state.awid_registry_client
    controller = await env.registry.ensure_namespace(domain=domain)
    for name in names:
        sk, _, did = _make_keypair()
        stable = (await registry.register_did(did, sk)).did_aw
        await registry.register_address(
            domain, name, stable, bytes(controller), current_did_key=did
        )


async def _registry_traffic(env, payload):
    """One suggestion's address reads, and the bytes they sent and received.

    Authentication's own team and revocation reads are not the suggestion's.
    """
    transport = env.registry.transport
    received = []

    def is_address_read(request):
        return "/addresses" in request.url.path

    def observe(request, response):
        if is_address_read(request):
            received.append(len(response.content))

    transport.calls.clear()
    transport.fault = observe
    try:
        response = await _suggest(env, payload)
    finally:
        transport.fault = None
    calls = [call for call in transport.calls if is_address_read(call)]
    return response, {
        "requests": len(calls),
        "sent": sum(len(call.content) for call in calls),
        "received": sum(received),
    }


@pytest.mark.asyncio
async def test_suggest_alias_prefix_global_keeps_normalized_registry_names_held(
    privacy_app,
):
    env = privacy_app
    await _global_actor(env, address="example.test/maria")
    await _publish_names(env, "example.test", ["Maria-Alice", "  maria-bob\t"])

    response = await _suggest(env, {"scope": "global", "count": 1})

    assert response.status_code == 200, response.text
    assert response.json()["names"] == [{"name": "maria-charlie"}]


@pytest.mark.asyncio
async def test_suggest_alias_prefix_global_registry_cost_does_not_grow_with_the_namespace(
    privacy_app,
):
    env = privacy_app
    await _global_actor(env, address="example.test/maria")
    payload = {"scope": "global", "count": 2}
    published = 0
    traffic = {}
    for size in (SMALL_NAMESPACE, LARGE_NAMESPACE):
        await _publish_names(
            env,
            "example.test",
            [f"other-{number:04d}" for number in range(published, size)],
        )
        published = size
        response, traffic[size] = await _registry_traffic(env, payload)
        assert response.status_code == 200, response.text
        assert response.json()["names"] == [
            {"name": "maria-alice"},
            {"name": "maria-bob"},
        ]

    print(json.dumps(traffic))
    assert traffic[SMALL_NAMESPACE]["requests"] == 1, traffic
    assert traffic[LARGE_NAMESPACE] == traffic[SMALL_NAMESPACE], traffic


@pytest.mark.asyncio
async def test_suggest_alias_prefix_global_dense_held_candidates_take_one_request_per_batch(
    privacy_app,
):
    env = privacy_app
    await _global_actor(env, address="example.test/maria")
    candidates = list(candidate_name_prefixes())
    held = OCCUPANCY_BATCH + 50
    await _publish_names(
        env, "example.test", [f"maria-{name}" for name in candidates[:held]]
    )

    started = time.perf_counter()
    response, traffic = await _registry_traffic(env, {"scope": "global", "count": 1})
    traffic["seconds"] = round(time.perf_counter() - started, 3)

    print(json.dumps(traffic))
    assert response.status_code == 200, response.text
    assert response.json()["names"] == [{"name": f"maria-{candidates[held]}"}]
    assert traffic["requests"] == 2, traffic


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        (404, {"detail": "Namespace not found"}),
        (200, {"occupied": []}),
        (200, {"occupied": ["yes"]}),
        (200, {}),
    ],
    ids=["unknown-namespace", "short-batch", "not-boolean", "no-answer"],
)
async def test_suggest_alias_prefix_global_never_reads_an_unanswered_batch_as_free(
    privacy_app, answer
):
    env = privacy_app
    await _global_actor(env, address="example.test/maria")
    status, body = answer

    def replace_occupancy(request, response):
        if request.url.path.endswith("/addresses/occupancy"):
            return httpx.Response(status, json=body)
        return None

    env.registry.transport.fault = replace_occupancy
    try:
        response = await _suggest(env, {"scope": "global", "count": 1})
    finally:
        env.registry.transport.fault = None

    assert response.status_code == 503, response.text
    assert response.json()["detail"] == "awid_registry_unavailable"


# The cost of a suggestion must not depend on how many names exist. The size
# test builds its world through the product at two sizes and requires the rows
# the suggestion statement visits to stay small and not grow.
SMALL_WORLD = 20
LARGE_WORLD = 2_000
# A namespace under one address-list page, and one past two pages.
SMALL_NAMESPACE = 20
LARGE_NAMESPACE = 450
OCCUPANCY_BATCH = 100


async def _connect_members(env, aliases):
    """Join each alias to the team through /v1/connect, as an installed client does."""
    for alias in aliases:
        sk, _, did = _make_keypair()
        env.actors[alias] = SimpleNamespace(
            sk=sk,
            did=did,
            certificate=_encode_certificate(
                _make_certificate(
                    env.team_sk,
                    env.team_did,
                    did,
                    team_id=TEAM,
                    alias=alias,
                    identity_scope="local",
                    certificate_id=f"member-{alias}",
                )
            ),
        )
        response = await request_as(
            env,
            alias=alias,
            method="POST",
            path="/v1/connect",
            payload={"hostname": "test", "workspace_path": f"/members/{alias}"},
        )
        assert response.status_code == 200, response.text


def _visited_rows(plan, relations=("agents", "workspaces")):
    """Rows a plan read from the named tables, kept or filtered, over all loops."""
    total = 0
    stack = [plan[0]["Plan"]]
    while stack:
        node = stack.pop()
        if node.get("Relation Name") in relations:
            per_loop = (
                node.get("Actual Rows", 0)
                + node.get("Rows Removed by Filter", 0)
                + node.get("Rows Removed by Index Recheck", 0)
            )
            total += per_loop * node.get("Actual Loops", 1)
        stack.extend(node.get("Plans", []))
    return total


async def _suggestion_plan_rows(env, *, generic, count=2):
    """Rows the suggestion statement visits under a custom or a generic plan."""
    query = env.db.prepare_query(_FREE_TEAM_NAME_PREFIXES)
    mode = "force_generic_plan" if generic else "force_custom_plan"
    candidates = list(candidate_name_prefixes())
    async with env.db.acquire() as conn:
        await conn.execute(f"SET plan_cache_mode = {mode}")
        await conn.execute(f"PREPARE suggestion_probe(text, text[], int) AS {query}")
        try:
            # EXPLAIN EXECUTE takes no bind parameters; these are fixed ASCII.
            team = "'" + TEAM.replace("'", "''") + "'"
            names = "ARRAY[" + ",".join(f"'{c}'" for c in candidates) + "]::text[]"
            plan = await conn.fetchval(
                "EXPLAIN (ANALYZE, FORMAT JSON) "
                f"EXECUTE suggestion_probe({team}, {names}, {int(count)})"
            )
        finally:
            await conn.execute("DEALLOCATE suggestion_probe")
            await conn.execute("RESET plan_cache_mode")
    return _visited_rows(json.loads(plan) if isinstance(plan, str) else plan)


@pytest.mark.asyncio
async def test_suggest_alias_prefix_keeps_the_admitted_alias_normalization(
    privacy_app,
):
    env = privacy_app
    await _only_alice(env)
    # Signed connect admits any non-empty alias and stores it verbatim; the
    # prefix rule strips and lowercases it in Python, as extract_name_prefix does.
    await _connect_members(env, ["  Bob-dev", "\u212aate-dev"])

    response = await _suggest(env, {"count": 3})

    assert response.status_code == 200, response.text
    # "  Bob-dev" holds bob; the Kelvin sign lowers to "k", so it holds kate.
    assert response.json()["names"] == [
        {"name": "charlie"},
        {"name": "dave"},
        {"name": "eve"},
    ]
    response = await _suggest(env, {"count": 9, "exclude": ["charlie"]})
    assert response.status_code == 200, response.text
    assert "kate" not in [n["name"] for n in response.json()["names"]]


@pytest.mark.asyncio
async def test_suggest_alias_prefix_visits_a_fixed_number_of_rows_past_numbered_aliases(
    privacy_app,
):
    env = privacy_app
    await _only_alice(env)
    # bob-<n> aliases hold the numbered prefixes bob-<n>, never bob itself,
    # so the free candidate bob must not cost a visit per numbered alias.
    await _connect_members(env, [f"bob-{n}" for n in range(SMALL_WORLD)])
    await env.db.execute("ANALYZE {{tables.agents}}")
    await env.db.execute("ANALYZE {{tables.workspaces}}")
    small = [await _suggestion_plan_rows(env, generic=g) for g in (False, True)]
    small_names = (await _suggest(env, {"count": 2})).json()["names"]

    await _connect_members(env, [f"bob-{n}" for n in range(SMALL_WORLD, LARGE_WORLD)])
    await env.db.execute("ANALYZE {{tables.agents}}")
    await env.db.execute("ANALYZE {{tables.workspaces}}")
    large = [await _suggestion_plan_rows(env, generic=g) for g in (False, True)]
    large_names = (await _suggest(env, {"count": 2})).json()["names"]

    assert small_names == large_names == [{"name": "bob"}, {"name": "charlie"}]
    # Under custom and generic plans, rows visited stay bounded and do not grow
    # with the team (a tiny table may be scanned outright; a large one never).
    assert all(big <= little for big, little in zip(large, small)), (small, large)
    assert max(small + large) < 100, (small, large)


async def _plan_rows_by_mode(env, counts=(2, 100)):
    await env.db.execute("ANALYZE {{tables.agents}}")
    await env.db.execute("ANALYZE {{tables.workspaces}}")
    return [
        await _suggestion_plan_rows(env, generic=generic, count=count)
        for count in counts
        for generic in (False, True)
    ]


@pytest.mark.asyncio
async def test_suggest_alias_prefix_visits_a_fixed_number_of_rows_past_one_held_prefix(
    privacy_app,
):
    env = privacy_app
    await _only_alice(env)
    # bob-dev-<n> all hold bob: many rows share one occupied prefix, so the
    # probe for bob must stop at its first match whatever the plan mode.
    await _connect_members(env, [f"bob-dev-{n}" for n in range(SMALL_WORLD)])
    small = await _plan_rows_by_mode(env)
    await _connect_members(
        env, [f"bob-dev-{n}" for n in range(SMALL_WORLD, LARGE_WORLD)]
    )
    large = await _plan_rows_by_mode(env)

    names = (await _suggest(env, {"count": 2})).json()["names"]
    assert names == [{"name": "charlie"}, {"name": "dave"}]
    # count 2 and 100, custom and generic: bounded and not growing.
    assert all(big <= little for big, little in zip(large, small)), (small, large)
    assert max(small + large) < 1_000, (small, large)


async def _held_prefix_plan_rows(conn, rows):
    """Rows the exact suggestion statement visits over one heavily held prefix.

    Disposable relations with the agents name-prefix column and indexes, holding
    `rows` live aliases that all hold bob. A plan control, not a product
    write: only the distribution matters, and a world this size cannot be
    built through connect inside a test.
    """
    for table in ("ctl_agents", "ctl_workspaces"):
        await conn.execute(f"DROP TABLE IF EXISTS {table}")
        await conn.execute(
            f"CREATE TEMP TABLE {table} (team_id TEXT NOT NULL,"
            ' name_prefix TEXT COLLATE "C", deleted_at TIMESTAMPTZ)'
        )
        await conn.execute(
            f"CREATE INDEX ON {table} (team_id, name_prefix) WHERE deleted_at IS NULL"
        )
        await conn.execute(
            f"CREATE INDEX ON {table} (team_id)"
            " WHERE name_prefix IS NULL AND deleted_at IS NULL"
        )
    await conn.execute(
        "INSERT INTO ctl_agents (team_id, name_prefix)"
        " SELECT 'ctl', 'bob' FROM generate_series(1, $1::int)",
        rows,
    )
    await conn.execute(
        "INSERT INTO ctl_workspaces (team_id, name_prefix)"
        " SELECT 'ctl', 'bob' FROM generate_series(1, $1::int)",
        rows,
    )
    await conn.execute("ANALYZE ctl_agents")
    await conn.execute("ANALYZE ctl_workspaces")
    query = _FREE_TEAM_NAME_PREFIXES.replace("{{tables.agents}}", "ctl_agents").replace(
        "{{tables.workspaces}}", "ctl_workspaces"
    )
    names = (
        "ARRAY[" + ",".join(f"'{c}'" for c in candidate_name_prefixes()) + "]::text[]"
    )
    visited = []
    for count in (2, 100):
        for mode in ("force_custom_plan", "force_generic_plan"):
            await conn.execute(f"SET plan_cache_mode = {mode}")
            await conn.execute(f"PREPARE held_probe(text, text[], int) AS {query}")
            try:
                plan = await conn.fetchval(
                    "EXPLAIN (ANALYZE, FORMAT JSON) "
                    f"EXECUTE held_probe('ctl', {names}, {count})"
                )
            finally:
                await conn.execute("DEALLOCATE held_probe")
                await conn.execute("RESET plan_cache_mode")
            parsed = json.loads(plan) if isinstance(plan, str) else plan
            visited.append(_visited_rows(parsed, ("ctl_agents", "ctl_workspaces")))
    return visited


@pytest.mark.asyncio
async def test_suggestion_plan_stops_at_the_first_match_of_a_held_prefix(
    privacy_app,
):
    env = privacy_app
    async with env.db.acquire() as conn:
        small = await _held_prefix_plan_rows(conn, 2_000)
        large = await _held_prefix_plan_rows(conn, 20_000)
    # count 2 and 100, custom and generic: bounded and not growing.
    assert all(big <= little for big, little in zip(large, small)), (small, large)
    assert max(small + large) < 1_000, (small, large)


def _unkeyed_index_sql(table, key):
    """The agents name-prefix indexes, built on a disposable table."""
    del key  # The indexes name their own columns.
    migration = Path(aweb.__file__).parent / "migrations" / "aweb" / "001_initial.sql"
    statements = re.findall(
        r"CREATE INDEX idx_agents_(?:active|unkeyed)_name_prefix(?:_rows)?\s+ON \{\{tables\.agents\}\}[^;]+;",
        migration.read_text(),
    )
    assert len(statements) == 3, statements
    return [
        re.sub(
            r"CREATE INDEX \w+\s+ON \{\{tables\.agents\}\}",
            f"CREATE INDEX ON {table}",
            s,
        )
        for s in statements
    ]


def _plan_buffers(plan):
    """Buffer pages the whole plan touched, shared and local, hit or read."""
    top = plan[0]["Plan"]
    return sum(
        top.get(field, 0)
        for field in (
            "Shared Hit Blocks",
            "Shared Read Blocks",
            "Local Hit Blocks",
            "Local Read Blocks",
        )
    )


async def _late_batch_buffers(conn, processed, *, unkeyed=5):
    """Buffer work of the backfill's next batch read after `processed` rows.

    A disposable relation shaped like agents with its name-prefix indexes.
    Every row starts unkeyed, as rows written before 063 do; the first
    `processed` are then keyed and committed, as earlier batches leave them,
    with no vacuum. Their old entries stay in the unkeyed index until vacuum,
    so a read that starts from the beginning of it touches every one.
    """
    await conn.execute("DROP TABLE IF EXISTS ctl_backfill")
    await conn.execute(
        "CREATE TEMP TABLE ctl_backfill (agent_id UUID PRIMARY KEY,"
        ' team_id TEXT NOT NULL, alias TEXT NOT NULL, name_prefix TEXT COLLATE "C",'
        " deleted_at TIMESTAMPTZ)"
    )
    for statement in _unkeyed_index_sql("ctl_backfill", "agent_id"):
        await conn.execute(statement)  # nonliteral-call: migration DDL, temp table
    await conn.execute(
        "INSERT INTO ctl_backfill (agent_id, team_id, alias, deleted_at)"
        " SELECT ('00000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid,"
        " 't', 'm-' || n, CASE WHEN n % 7 = 0 THEN NOW() END"
        " FROM generate_series(1, $1::int) n",
        processed + unkeyed,
    )
    await conn.execute(
        "UPDATE ctl_backfill SET name_prefix = 'm' WHERE agent_id <="
        " ('00000000-0000-4000-8000-' || lpad($1::int::text, 12, '0'))::uuid",
        processed,
    )
    await conn.execute("ANALYZE ctl_backfill")
    last_processed = f"00000000-0000-4000-8000-{processed:012d}"
    query = (
        unkeyed_batch_sql("agents", "agent_id", after=True)
        .replace("{{tables.agents}}", "ctl_backfill")
        .replace("$1", "500")
        .replace("$2", f"'{last_processed}'::uuid")
    )
    explain = "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + query
    plan = await conn.fetchval(explain)  # nonliteral-call: batch read, temp table
    parsed = json.loads(plan) if isinstance(plan, str) else plan
    return parsed[0]["Plan"]["Actual Rows"], _plan_buffers(parsed)


@pytest.mark.asyncio
async def test_alias_prefix_backfill_late_batch_work_does_not_grow_before_vacuum(
    privacy_app,
):
    env = privacy_app
    async with env.db.acquire() as conn:
        small = await _late_batch_buffers(conn, 2_000)
        large = await _late_batch_buffers(conn, 20_000)
    # The batch after 2,000 or 20,000 processed rows returns the five still
    # unkeyed, deleted ones included, and touches a few pages either way.
    assert small[0] == large[0] == 5, (small, large)
    assert large[1] <= small[1] + 2, (small, large)
    assert large[1] < 20, (small, large)


@pytest.mark.asyncio
async def test_patch_agent_workspace_omission_preserves_concurrent_repo_binding(
    privacy_app, monkeypatch
):
    env = privacy_app
    await env.db.execute(
        "UPDATE {{tables.workspaces}} SET workspace_type='manual' WHERE workspace_id=$1",
        env.actors["alice"].workspace,
    )
    reached, resume = asyncio.Event(), asyncio.Event()
    real_fetch = env.db.fetch_one
    first = True

    async def hold_read(query, *args, **kwargs):
        nonlocal first
        row = await real_fetch(query, *args, **kwargs)
        if first and "SELECT w.workspace_id, w.hostname" in query:
            first = False
            reached.set()
            await asyncio.wait_for(resume.wait(), 5)
        return row

    # Pause only scheduling after the actual SQL read; every result/write stays real.
    monkeypatch.setattr(env.db, "fetch_one", hold_read)
    hostname_request = asyncio.create_task(
        request_as(
            env,
            alias="alice",
            method="PATCH",
            path="/v1/agents/me",
            payload={"hostname": "reviewer-host"},
        )
    )
    try:
        await asyncio.wait_for(reached.wait(), 5)
        repair = await request_as(
            env,
            alias="alice",
            method="PATCH",
            path="/v1/agents/me",
            payload={"repo_origin": "https://github.com/acme/backend.git"},
        )
        assert repair.status_code == 200, repair.text
    finally:
        resume.set()
        renamed = await asyncio.wait_for(hostname_request, 5)
    assert renamed.status_code == 200, renamed.text
    row = await env.db.fetch_one(
        "SELECT w.hostname,w.repo_id,w.workspace_type,r.canonical_origin "
        "FROM {{tables.workspaces}} w LEFT JOIN {{tables.repos}} r ON r.id=w.repo_id "
        "WHERE w.workspace_id=$1",
        env.actors["alice"].workspace,
    )
    assert row["hostname"] == "reviewer-host"
    assert str(row["repo_id"]) == repair.json()["repo_id"]
    assert row["workspace_type"] == "agent"
    assert row["canonical_origin"] == "github.com/acme/backend"


@pytest.mark.asyncio
async def test_patch_agent_workspace_repairs_ssh_over_443_repo_binding(privacy_app):
    env = privacy_app
    body = {"repo_origin": "ssh://git@ssh.github.com:443/acme/backend.git"}
    first = await request_as(
        env, alias="alice", method="PATCH", path="/v1/agents/me", payload=body
    )
    second = await request_as(
        env, alias="alice", method="PATCH", path="/v1/agents/me", payload=body
    )
    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert first.json()["canonical_origin"] == "github.com/acme/backend"
    assert second.json()["repo_id"] == first.json()["repo_id"]
    row = await env.db.fetch_one(
        "SELECT w.repo_id,w.workspace_type,r.canonical_origin FROM {{tables.workspaces}} w "
        "JOIN {{tables.repos}} r ON r.id=w.repo_id WHERE w.workspace_id=$1",
        env.actors["alice"].workspace,
    )
    assert str(row["repo_id"]) == first.json()["repo_id"]
    assert row["canonical_origin"] == "github.com/acme/backend"
    assert row["workspace_type"] == "agent"


@pytest.mark.asyncio
async def test_get_my_inbound_mode_returns_current_global_agent_policy(privacy_app):
    env = privacy_app
    await _global_actor(env)
    changed = await request_as(
        env,
        alias="alice",
        method="PATCH",
        path="/v1/agents/me/inbound-mode",
        payload={"inbound_mode": "contacts_only"},
    )
    assert changed.status_code == 200, changed.text
    response = await request_as(
        env, alias="alice", method="GET", path="/v1/agents/me/inbound-mode"
    )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "agent_id": str(env.actors["alice"].id),
        "team_id": TEAM,
        "alias": "alice",
        "identity_scope": "global",
        "inbound_mode": "contacts_only",
        "configurable": True,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["team_and_contacts", "contacts_only", "open"])
async def test_patch_my_inbound_mode_updates_global_agent_policy(privacy_app, mode):
    env = privacy_app
    await _global_actor(env)
    response = await request_as(
        env,
        alias="alice",
        method="PATCH",
        path="/v1/agents/me/inbound-mode",
        payload={"inbound_mode": mode},
    )
    assert response.status_code == 200, response.text
    assert response.json()["inbound_mode"] == mode
    stored = await env.db.fetch_value(
        "SELECT inbound_mode FROM {{tables.agents}} WHERE agent_id=$1",
        env.actors["alice"].id,
    )
    assert stored == mode


@pytest.mark.asyncio
async def test_patch_my_inbound_mode_rejects_local_agent(privacy_app):
    response = await request_as(
        privacy_app,
        alias="alice",
        method="PATCH",
        path="/v1/agents/me/inbound-mode",
        payload={"inbound_mode": "contacts_only"},
    )
    assert response.status_code == 409, response.text
    assert "global" in response.text


def _assertion(actor, *, stable=None, now=None):
    return build_encryption_key_assertion(
        signing_key=actor.sk,
        identity_did=actor.did,
        identity_stable_id=stable,
        encryption_public_key=bytes(PrivateKey.generate().public_key),
        now=now,
    )


async def _publish(env, assertion):
    return await request_as(
        env,
        alias="alice",
        method="PUT",
        path="/v1/agents/me/encryption-key",
        payload=assertion,
    )


async def _listed_alice(env):
    response = await request_as(env, alias="alice", method="GET", path="/v1/agents")
    assert response.status_code == 200, response.text
    return next(
        row
        for row in response.json()["agents"]
        if row["agent_id"] == str(env.actors["alice"].id)
    )


@pytest.mark.asyncio
async def test_publish_my_encryption_key_for_local_agent_and_list_returns_verified_key(
    privacy_app,
):
    env = privacy_app
    assertion = _assertion(env.actors["alice"])
    publish = await _publish(env, assertion)
    assert publish.status_code == 200, publish.text
    assert (
        publish.json()["encryption_key"]["encryption_key_id"]
        == assertion["encryption_key_id"]
    )
    assert "identity_stable_id" not in publish.json()["encryption_key"]
    agent = await _listed_alice(env)
    assert agent["agent_id"] == str(env.actors["alice"].id)
    assert agent["repo"] is None
    assert (
        agent["encryption_key"]["encryption_key_id"] == assertion["encryption_key_id"]
    )
    assert "identity_stable_id" not in agent["encryption_key"]


@pytest.mark.asyncio
async def test_publish_my_encryption_key_preserves_signed_custody(privacy_app):
    env = privacy_app
    publish = await _publish(env, _assertion(env.actors["alice"]))
    assert publish.status_code == 200, publish.text
    assert publish.json()["encryption_key"]["custody"] == "self"
    agent = await _listed_alice(env)
    assert agent["agent_id"] == str(env.actors["alice"].id)
    assert agent["encryption_key"]["custody"] == "self"


@pytest.mark.asyncio
async def test_publish_my_encryption_key_rejects_unsigned_custody_mutation(privacy_app):
    env = privacy_app
    actor = env.actors["alice"]
    assertion = _assertion(actor)
    del assertion["custody"]
    assertion["signature"] = sign_message(
        actor.sk, canonical_encryption_assertion(assertion)
    )
    assertion["custody"] = "self"
    response = await _publish(env, assertion)
    assert response.status_code == 422, response.text
    assert "invalid signature" in response.json()["detail"]["message"]


@pytest.mark.asyncio
async def test_replayed_older_local_encryption_key_does_not_roll_back_listed_key(
    privacy_app,
):
    env = privacy_app
    now = datetime.now(timezone.utc)
    older = _assertion(env.actors["alice"], now=now - timedelta(minutes=2))
    newer = _assertion(env.actors["alice"], now=now - timedelta(minutes=1))
    for assertion in (older, newer, older):
        response = await _publish(env, assertion)
        assert response.status_code == 200, response.text
    agent = await _listed_alice(env)
    assert agent["encryption_key"]["encryption_key_id"] == newer["encryption_key_id"]


@pytest.mark.asyncio
async def test_publish_my_encryption_key_rejects_team_controller_substitution(
    privacy_app,
):
    env = privacy_app
    assertion = _assertion(env.actors["alice"])
    assertion["signature"] = sign_message(
        env.team_sk, canonical_encryption_assertion(assertion)
    )
    response = await _publish(env, assertion)
    assert response.status_code == 422, response.text
    assert response.json()["detail"]["code"] == "invalid_encryption_key_assertion"
    assert "invalid signature" in response.json()["detail"]["message"]


@pytest.mark.asyncio
async def test_publish_my_encryption_key_rejects_empty_local_stable_id_field(
    privacy_app,
):
    env = privacy_app
    assertion = _assertion(env.actors["alice"])
    assertion["identity_stable_id"] = ""
    assertion["signature"] = sign_message(
        env.actors["alice"].sk, canonical_encryption_assertion(assertion)
    )
    response = await _publish(env, assertion)
    assert response.status_code == 422, response.text
    assert "omit identity_stable_id" in response.json()["detail"]["message"]


@pytest.mark.asyncio
async def test_publish_my_encryption_key_requires_global_stable_id(privacy_app):
    env = privacy_app
    stable = await _global_actor(env)
    missing = await _publish(env, _assertion(env.actors["alice"]))
    assert missing.status_code == 422, missing.text
    assert "identity_stable_id" in missing.json()["detail"]["message"]
    response = await _publish(env, _assertion(env.actors["alice"], stable=stable))
    assert response.status_code == 200, response.text
    assert response.json()["encryption_key"]["identity_stable_id"] == stable
