"""One member by key, and the roster as a cursor page (aweb-aegq.4.9).

The lookups read one keyed row, whatever the team's size; the paged roster
reads at most ``limit`` rows a page; the complete list stays what released
callers read.
"""

import json
from datetime import UTC, datetime
from uuid import uuid4

from request_signing import team_auth
import pytest
import pytest_asyncio
from pgdbm import AsyncDatabaseManager

from awid.identity_observation import IdentityBinding, IdentityKind

from aweb.embedding import OutboxRecoveryOwnership
from aweb.identity_binding import refresh_projection_binding
from aweb.lifecycle_agent import AgentDisposition, apply_agent_disposition_on
from aweb.routes.agents import _member_rows_sql
from messaging_actor_support import admit_privacy_actor
from team_member_http import admit_team_member
from test_dashboard_privacy import TEAM, privacy_stack


@pytest_asyncio.fixture
async def lookup_stack(shared_test_pool, monkeypatch, request):
    """alice, bob and carol admitted; with a team size as the param, the
    shared builder makes the team that size, the rest as members with no
    certificate (current members that need no registry read). Only the
    team's size matters to the bound."""
    members = getattr(request, "param", 3)
    fillers = tuple(f"filler-{n:06d}" for n in range(members - 3))
    async with privacy_stack(
        shared_test_pool,
        monkeypatch,
        aliases=("alice", "bob", "carol", *fillers),
        outbox_recovery=OutboxRecoveryOwnership.HOST,
    ) as env:
        for alias in ("alice", "bob", "carol"):
            await admit_team_member(env, alias=alias)
        yield env


async def _get(env, path, *, params=None, alias="alice"):
    actor = env.actors[alias]
    return await env.client.get(
        path,
        params=params,
        auth=team_auth(actor.sk, actor.did, TEAM, actor.certificate),
    )


async def _everybody_has_a_state(env):
    """Each member has a computer of its own, a state it reported and a run."""
    for statement in (
        """INSERT INTO {{tables.machines}}
               (machine_id, did_key, person_id, checked_at, made_at, heard_at,
                next_within)
           SELECT 'did:aw:' || agent_id, did_key, 'did:aw:person', now(), now(),
                  now(), 60 FROM {{tables.agents}}""",
        """INSERT INTO {{tables.agent_states}} (subject, machine_id, state, state_at)
           SELECT did_key, 'did:aw:' || agent_id, 'working', now() FROM {{tables.agents}}""",
        """INSERT INTO {{tables.identity_session_grants}}
               (team_id, subject_agent_id, grant_did_key, scopes,
                issued_by_certificate_id, issued_at, expires_at, machine_id)
           SELECT team_id, agent_id, did_key, ARRAY['mail'], 'unread', now(),
                  now() + interval '1 hour', 'did:aw:' || agent_id
           FROM {{tables.agents}}""",
    ):
        await env.db.execute(statement)


async def _analyze(env):
    for table in ("agents", "agent_states", "machines", "identity_session_grants"):
        await env.db.execute(f"ANALYZE {{{{tables.{table}}}}}")


def _count_statements(env, monkeypatch):
    statements = []

    def observe(original):
        async def observed(manager, sql, *args, **kwargs):
            if manager is env.db:
                statements.append((sql, args))
            return await original(manager, sql, *args, **kwargs)

        return observed

    for name in ("fetch_all", "fetch_one", "fetch_value", "execute"):
        monkeypatch.setattr(
            AsyncDatabaseManager, name, observe(getattr(AsyncDatabaseManager, name))
        )
    return statements


async def _plan(env, sql, *args):
    [result] = await env.db.fetch_all(f"EXPLAIN (ANALYZE, FORMAT JSON) {sql}", *args)
    raw = result["QUERY PLAN"]
    return (json.loads(raw) if isinstance(raw, str) else raw)[0]["Plan"]


def _nodes(plan):
    yield plan
    for child in plan.get("Plans", []):
        yield from _nodes(child)


@pytest.mark.asyncio
async def test_a_member_by_alias_and_by_did_is_its_roster_entry_with_standing(
    lookup_stack,
):
    env = lookup_stack
    roster = await _get(env, "/v1/agents")
    assert roster.status_code == 200, roster.text
    [entry] = [a for a in roster.json()["agents"] if a["alias"] == "bob"]

    for path in (
        "/v1/agents/by-alias/bob",
        f"/v1/agents/by-did/{env.actors['bob'].did}",
    ):
        found = await _get(env, path)
        assert found.status_code == 200, found.text
        assert found.headers["cache-control"] == "no-store"
        assert found.json() == {**entry, "team_id": TEAM, "standing": "active"}


@pytest.mark.asyncio
async def test_no_current_member_is_one_member_not_found(lookup_stack):
    env = lookup_stack
    async with env.db.transaction() as tx:
        assert (
            await apply_agent_disposition_on(
                tx,
                agent_ids=[env.actors["carol"].id],
                team_id=TEAM,
                disposition=AgentDisposition.DELETED,
                deleted_at=datetime.now(UTC),
            )
            == 1
        )
    answers = [
        await _get(env, path)
        for path in (
            "/v1/agents/by-alias/nobody",
            "/v1/agents/by-alias/carol",
            f"/v1/agents/by-did/{env.actors['carol'].did}",
            "/v1/agents/by-did/did:key:z6MkNotAMemberOfThisTeam",
            "/v1/agents/by-did/did:aw:NotAMember",
        )
    ]
    assert {a.status_code for a in answers} == {404}
    assert {a.content for a in answers} == {b'{"detail":{"code":"member_not_found"}}'}
    assert {a.headers["cache-control"] for a in answers} == {"no-store"}
    malformed = await _get(env, "/v1/agents/by-did/alice")
    assert malformed.status_code == 422, malformed.text


@pytest.mark.asyncio
async def test_a_lookup_finds_a_verified_person_and_the_roster_lists_none(
    lookup_stack,
):
    """A sender tells that its recipient is a person from the keyed lookup.
    The roster lists agents only."""
    env = lookup_stack
    # dana connects with a verified human ID, as the product connects a person.
    dana = await admit_privacy_actor(
        env,
        "bob",
        member_alias="dana",
        address="example.test/dana",
        kind=IdentityKind.HUMAN,
        new_identity=True,
    )
    roster = await _get(env, "/v1/agents")
    assert roster.status_code == 200, roster.text
    assert "dana" not in {a["alias"] for a in roster.json()["agents"]}
    for path in ("/v1/agents/by-alias/dana", f"/v1/agents/by-did/{dana.did}"):
        found = await _get(env, path)
        assert found.status_code == 200, found.text
        assert (found.json()["alias"], found.json()["agent_type"]) == ("dana", "human")
        assert found.json()["standing"] == "active"


@pytest.mark.asyncio
async def test_a_did_aw_answers_only_while_the_projection_confirms_it(lookup_stack):
    """A stored did:aw answers a lookup only while the verified projection
    gives it: the product clears a row's verified key when the same did:aw is
    verified on another key, and from then on the row keeps its did_aw column
    but no longer answers by it."""
    env = lookup_stack
    bob, did_aw = env.actors["bob"], "did:aw:z6MkLookupProjectionCheck"
    await refresh_projection_binding(
        env.db,
        agent_id=bob.id,
        did_key=bob.did,
        binding=IdentityBinding(did_aw=did_aw, fresh_observation=True),
    )
    confirmed = await _get(env, f"/v1/agents/by-did/{did_aw}")
    assert confirmed.status_code == 200, confirmed.text
    assert (confirmed.json()["alias"], confirmed.json()["did_aw"]) == ("bob", did_aw)

    await refresh_projection_binding(
        env.db,
        agent_id=uuid4(),
        did_key="did:key:z6MkTheSameIdentityOnAnotherKey",
        binding=IdentityBinding(did_aw=did_aw, fresh_observation=True),
    )
    stored = await env.db.fetch_value(
        "SELECT did_aw FROM {{tables.agents}} WHERE agent_id = $1", bob.id
    )
    assert stored == did_aw
    unconfirmed = await _get(env, f"/v1/agents/by-did/{did_aw}")
    assert unconfirmed.status_code == 404
    assert unconfirmed.content == b'{"detail":{"code":"member_not_found"}}'
    assert unconfirmed.headers["cache-control"] == "no-store"
    by_key = await _get(env, f"/v1/agents/by-did/{bob.did}")
    assert by_key.status_code == 200, by_key.text
    assert (by_key.json()["alias"], by_key.json()["did_aw"]) == ("bob", None)


@pytest.mark.asyncio
async def test_a_revoked_member_is_found_with_standing_inactive(lookup_stack):
    env = lookup_stack
    certificate = json.loads(
        __import__("base64").b64decode(env.actors["bob"].certificate)
    )
    name, domain = TEAM.split(":", 1)
    await env.app.state.awid_registry_client.revoke_team_certificate(
        domain,
        name,
        team_controller_signing_key=env.team_sk,
        certificate_id=certificate["certificate_id"],
    )
    found = await _get(env, "/v1/agents/by-alias/bob")
    assert found.status_code == 200, found.text
    assert found.json()["standing"] == "inactive"
    roster = await _get(env, "/v1/agents")
    assert all(a["alias"] != "bob" for a in roster.json()["agents"])


@pytest.mark.asyncio
async def test_the_complete_list_is_unchanged_for_released_callers(lookup_stack):
    env = lookup_stack
    roster = await _get(env, "/v1/agents")
    assert roster.status_code == 200, roster.text
    assert set(roster.json()) == {"team_id", "agents"}
    assert [a["alias"] for a in roster.json()["agents"]] == ["alice", "bob", "carol"]
    refused = await _get(env, "/v1/agents", params={"cursor": "abc"})
    assert refused.status_code == 422, refused.text


@pytest.mark.asyncio
@pytest.mark.parametrize("lookup_stack", [10, 1_000, 10_000], indirect=True)
async def test_a_lookup_costs_the_same_at_any_team_size(lookup_stack, monkeypatch):
    env = lookup_stack
    members = len(env.actors)
    await _everybody_has_a_state(env)
    await _analyze(env)
    await _get(env, "/v1/agents/by-alias/bob")  # warm caches
    statements = _count_statements(env, monkeypatch)
    for path in (
        "/v1/agents/by-alias/bob",
        f"/v1/agents/by-did/{env.actors['bob'].did}",
    ):
        statements.clear()
        found = await _get(env, path)
        assert found.status_code == 200, found.text
        print(
            f"LOOKUP_COST members={members} path={path[:20]} statements={len(statements)}"
        )
        # The caller's own authenticated row, the member row, its workspaces,
        # then its state: never a roster, and the same count at every size.
        assert len(statements) == 4, statements
        assert (
            sum(
                "FROM {{tables.agents}} a\n        CROSS JOIN LATERAL" in q
                for q, _ in statements
            )
            == 1
        )

    for key_sql, key in (
        ("AND a.alias = $2", "bob"),
        ("AND a.did_key = $2", env.actors["bob"].did),
    ):
        lookup_sql = _member_rows_sql(key_sql, "LIMIT 2")
        plan = await _plan(env, lookup_sql, TEAM, key)
        scans = [n for n in _nodes(plan) if n.get("Relation Name") == "agents"]
        assert scans and all(n["Node Type"] != "Seq Scan" for n in scans), plan
        assert max(n.get("Actual Rows", 0) for n in scans) <= 1, plan

    [(state_sql, key)] = [(q, args) for q, args in statements if "agent_states" in q]
    plan = await _plan(env, state_sql, *key)
    scans = [n for n in _nodes(plan) if "Relation Name" in n]
    assert len(scans) == 4, plan
    # PostgreSQL reads a table of ten rows whole; a larger one it reads by key.
    if members > 10:
        assert all(n["Node Type"] != "Seq Scan" for n in scans), plan
        assert max(n["Actual Rows"] for n in scans) <= 1, plan


@pytest.mark.asyncio
@pytest.mark.parametrize("lookup_stack", [10_000], indirect=True)
async def test_the_paged_roster_visits_each_member_once(lookup_stack):
    env = lookup_stack
    members = len(env.actors)
    seen, cursor, pages = [], None, 0
    while True:
        params = {"limit": 200, **({"cursor": cursor} if cursor else {})}
        page = await _get(env, "/v1/agents", params=params)
        assert page.status_code == 200, page.text
        body = page.json()
        assert len(body["agents"]) <= 200
        seen.extend(a["alias"] for a in body["agents"])
        pages += 1
        if not body["has_more"]:
            assert body["next_cursor"] is None
            break
        cursor = body["next_cursor"]
    assert pages == members // 200
    assert len(seen) == len(set(seen)) == members
    assert seen == sorted(seen)
