"""The leave path's and grant liveness's selective reads stay index-led as the
world grows.

The world is built through the product at two sizes: members, each with a
workspace, a chat it started with alice and is waiting on, and a grant's
liveness row. At each size an agent that has also started a wait leaves (the
lifecycle cascade), and the roster and the workspace activity read run. Each
selective statement is explained as the product issues it, in its own
transaction and against the state at that moment, in custom and generic plan
mode: a read with ANALYZE, the wait-clearing write only planned. At the
second size each must reach its table through an index condition on the
filtered column, never a sequential scan; a read must not read more of the
table than at the first size; the leaver's live workspace and the listed liveness are found; and the real leave
clears the wait the leaver started.
"""

import json
import re
from contextvars import ContextVar
from uuid import UUID, uuid4

import pytest
from pgdbm import AsyncDatabaseManager, TransactionManager

from aweb.application_state import application_registry_client
from aweb.grant_liveness import (
    GrantLivenessFailurePolicy,
    valid_grant_liveness_by_workspace,
)
from messaging_actor_support import (
    admit_messaging_actor,
    archive_messaging_actor,
    messaging_actor_headers,
)
from test_agent_roster_activity_budget import roster
from test_dashboard_privacy import TEAM, privacy_stack
from test_identity_grants import _grant_headers, _session_keypair
from test_workspace_liveness_http import GrantHeartbeatRoute
from awid.identity_observation import IdentityKind

SIZES = (20, 400)
SAMPLE = 10


def _flat(sql: str) -> str:
    return re.sub(r"\s+", "", sql)


# Each selective statement, recognised in its whitespace-free source text, with
# the table it filters, the column an index condition must name, whether its
# rows are counted per statement or per listed workspace, and how it is
# explained (executed, or a write only planned) with what it must find.
STATEMENTS = {
    "leave: an agent's workspaces": (
        lambda q: (
            "FROM{{tables.workspaces}}w" in q
            and "WHEREw.agent_id=$1" in q
            and "w.deleted_atISNULL" in q
        ),
        "workspaces",
        "agent_id",
        "statement",
        ("analyze", "returns rows"),
    ),
    "leave: removed workspaces holding claims": (
        lambda q: (
            "FROM{{tables.workspaces}}w" in q
            and "w.agent_id=ANY($1::uuid[])ANDw.deleted_atISNOTNULL" in q
        ),
        "workspaces",
        "agent_id",
        "statement",
        ("analyze", "may be empty"),
    ),
    "leave: workspace presence": (
        lambda q: q.startswith(
            "SELECTworkspace_idFROM{{tables.workspaces}}WHEREagent_id=ANY($1::uuid[])"
        ),
        "workspaces",
        "agent_id",
        "statement",
        ("analyze", "returns rows"),
    ),
    "leave: chat waits the agent started": (
        lambda q: (
            q.startswith("UPDATE{{tables.chat_sessions}}")
            and "WHEREwait_started_by=ANY($1::uuid[])" in q
        ),
        "chat_sessions",
        "wait_started_by",
        "statement",
        # A write: planned only, never executed by the test.
        ("plan", "clears the leaver's wait"),
    ),
    "roster: grant liveness per workspace": (
        lambda q: (
            "FROM{{tables.workspaces}}w" in q and "l.workspace_id=w.workspace_id" in q
        ),
        "identity_grant_liveness",
        "workspace_id",
        "workspace",
        ("analyze", "returns rows"),
    ),
    "activity: grant liveness of listed workspaces": (
        lambda q: (
            "FROM{{tables.identity_grant_liveness}}l" in q
            and "WHEREl.workspace_id=ANY($1::uuid[])" in q
        ),
        "identity_grant_liveness",
        "workspace_id",
        "statement",
        ("analyze", "returns rows"),
    ),
}


INDEX_ACCESS = {"Index Scan", "Index Only Scan", "Bitmap Heap Scan"}
# The one disclosed exception: the removed-claims read may drive from
# task_claims (empty in this world) and reach workspaces by primary key.
ALTERNATE_ACCESS = {"leave: removed workspaces holding claims"}


def _reached(name: str, measured: dict) -> bool:
    """An index condition on the filtered column, never a sequential scan."""
    if measured["seq_scan"]:
        return False
    return measured["indexed"] or (name in ALTERNATE_ACCESS and measured["by_index"])


def test_a_team_wide_index_walk_does_not_count_as_reaching_the_column():
    # The wait UPDATE's generic plan with only a team index: the column is a
    # filter, so every open wait in the team is walked.
    plan = {
        "Node Type": "ModifyTable",
        "Relation Name": "chat_sessions",
        "Plans": [
            {
                "Node Type": "Index Scan",
                "Relation Name": "chat_sessions",
                "Index Name": "idx_chat_sessions_team",
                "Index Cond": "(team_id = $2)",
                "Filter": "(wait_started_by = ANY ($1))",
            }
        ],
    }
    measured = _work(
        plan,
        table="chat_sessions",
        indexes={"idx_chat_sessions_team"},
        column="wait_started_by",
        per="statement",
    )
    assert not _reached("leave: chat waits the agent started", measured)
    plan["Plans"][0]["Index Cond"] = "(wait_started_by = ANY ($1))"
    measured = _work(
        plan,
        table="chat_sessions",
        indexes={"idx_chat_sessions_team"},
        column="wait_started_by",
        per="statement",
    )
    assert _reached("leave: chat waits the agent started", measured)


def _nodes(plan):
    yield plan
    for child in plan.get("Plans", []):
        yield from _nodes(child)


def _work(plan, *, table: str, indexes: set[str], column: str, per: str) -> dict:
    """Rows the plan reads from the table, and how it gets them.

    A node's rows read are those it returned plus those its filter or recheck
    removed, over all its loops. Per "statement" they are the whole
    statement's; per "workspace" they are divided by the loops of the
    table's node, for a join that runs once for each workspace it lists.
    """
    condition = re.compile(rf"\b{column} = ")
    rows, executions, seq_scan, indexed, by_index = 0.0, 0, False, False, False
    for node in _nodes(plan):
        on_table = node.get("Relation Name") == table
        if on_table:
            loops = node.get("Actual Loops", 0)
            read = (
                node.get("Actual Rows", 0)
                + node.get("Rows Removed by Filter", 0)
                + node.get("Rows Removed by Index Recheck", 0)
            )
            rows += read * loops
            executions = max(executions, loops)
            seq_scan = seq_scan or node["Node Type"] == "Seq Scan"
            by_index = by_index or node["Node Type"] in INDEX_ACCESS
        if (on_table or node.get("Index Name") in indexes) and condition.search(
            node.get("Index Cond", "")
        ):
            indexed = True
    analyzed = "Actual Rows" in plan
    return {
        "analyzed": analyzed,
        "returned": plan.get("Actual Rows"),
        "rows": rows / executions if per == "workspace" and executions else rows,
        "seq_scan": seq_scan,
        "indexed": indexed,
        "by_index": by_index,
        "nodes": [
            [
                node["Node Type"],
                node.get("Relation Name") or node.get("Index Name"),
                node.get("Index Cond", ""),
                node.get("Actual Rows"),
                node.get("Actual Loops"),
                node.get("Plan Rows"),
                node.get("Total Cost"),
                node.get("Filter", ""),
            ]
            for node in _nodes(plan)
        ],
    }


async def _table_indexes(db, table: str) -> set[str]:
    rows = await db.fetch_all(
        "SELECT t.relname AS table_name, c.relname "
        "FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
        "JOIN pg_class t ON t.oid = i.indrelid "
        "WHERE i.indrelid IN (to_regclass('{{tables.workspaces}}'), "
        "to_regclass('{{tables.chat_sessions}}'), "
        "to_regclass('{{tables.identity_grant_liveness}}'))"
    )
    return {row["relname"] for row in rows if row["table_name"] == table}


# Set while the test explains a statement, so its own calls are not observed.
_explaining: ContextVar[bool] = ContextVar("explaining", default=False)


async def _plans_now(tx, query: str, args: tuple, *, analyze: bool) -> dict:
    """The statement's custom and generic plans, in the transaction and state
    the product runs it in. A read is executed (ANALYZE); a write is only
    planned. The transaction's own settings are restored after."""
    options = "ANALYZE, BUFFERS, FORMAT JSON" if analyze else "FORMAT JSON"
    saved = await tx.fetch_one(
        "SELECT current_setting('random_page_cost') AS cost, "
        "current_setting('plan_cache_mode') AS mode"
    )
    plans = {}
    try:
        await tx.execute("SELECT set_config('random_page_cost', '1', true)")
        await tx.execute(
            "SELECT set_config('plan_cache_mode', 'force_custom_plan', true)"
        )
        custom = (
            await tx.fetch_value(  # nonliteral-call: EXPLAIN of an observed statement
                f"EXPLAIN ({options}) " + query, *args
            )
        )
        plans["custom"] = json.loads(custom)[0]["Plan"]
        await tx.execute(
            "SELECT set_config('plan_cache_mode', 'force_generic_plan', true)"
        )
        # Named once per call: a prepared statement outlives its transaction.
        name = f"leave_plan_{uuid4().hex}"
        await tx.execute(  # nonliteral-call: PREPARE of an observed statement
            f"PREPARE {name} AS " + query
        )
        types = await tx.fetch_value(
            "SELECT parameter_types::text[] FROM pg_prepared_statements "
            "WHERE name = $1",
            name,
        )
        literals = []
        for value, type_name in zip(args, types, strict=True):
            literal = await tx.fetch_value(
                f"SELECT quote_literal(($1::{type_name})::text)", value
            )
            literals.append(f"{literal}::{type_name}")
        generic = await tx.fetch_value(
            f"EXPLAIN ({options}) EXECUTE {name}({', '.join(literals)})"
        )
        plans["generic"] = json.loads(generic)[0]["Plan"]
        await tx.execute(f"DEALLOCATE {name}")
    finally:
        await tx.execute(
            "SELECT set_config('random_page_cost', $1, true), "
            "set_config('plan_cache_mode', $2, true)",
            saved["cost"],
            saved["mode"],
        )
    return plans


async def _start_wait(env, actor, number) -> str:
    """The actor opens a chat with alice and waits for her answer."""
    body = json.dumps(
        {
            "to_dids": [env.actors["alice"].did],
            "message": f"waiting {number}",
            "wait_seconds": 600,
        }
    ).encode()
    response = await env.client.post(
        "/v1/chat/sessions",
        content=body,
        headers=messaging_actor_headers(actor, body=body),
    )
    assert response.status_code == 200, response.text
    return response.json()["session_id"]


async def _add_member(env, number: int) -> str:
    """One member as the product makes it: admitted with a workspace, waiting on
    a chat it started with alice, and live through an identity grant's
    heartbeat."""
    alias = f"member-{number}"
    member = await admit_messaging_actor(
        env, alias=alias, team_id=TEAM, kind=IdentityKind.AGENT
    )
    await _start_wait(env, member, number)
    session_key, session_did = _session_keypair()
    body = json.dumps(
        {"grant_did_key": session_did, "scopes": ["presence.write"], "ttl_seconds": 600}
    ).encode()
    minted = await env.client.post(
        "/v1/identity-grants",
        content=body,
        headers=messaging_actor_headers(member, body=body),
    )
    assert minted.status_code == 200, minted.text
    path = GrantHeartbeatRoute.WORKSPACE
    beat = json.dumps({"workspace_id": member.workspace_id, "alias": alias}).encode()
    response = await env.client.post(
        path,
        content=beat,
        headers=_grant_headers(
            signing_key=session_key,
            did_key=session_did,
            grant_id=minted.json()["grant_id"],
            method="POST",
            path=path,
            body=beat,
            aud=str(env.client.base_url).rstrip("/"),
        ),
    )
    assert response.status_code == 200, response.text
    return member.workspace_id


async def _measure_leave(env, monkeypatch, *, leaver, sample: list[str]) -> dict:
    """Each selective statement's plans, taken as the product issues it, in its
    transaction and against the state at that moment."""
    plans: dict[str, dict] = {}

    async def explain(manager, name: str, query: str, args: tuple) -> None:
        how = STATEMENTS[name][4][0]
        token = _explaining.set(True)
        try:
            if isinstance(manager, TransactionManager):
                plans[name] = await _plans_now(
                    manager, query, args, analyze=how == "analyze"
                )
            else:
                async with env.db.transaction() as tx:
                    plans[name] = await _plans_now(
                        tx, query, args, analyze=how == "analyze"
                    )
        finally:
            _explaining.reset(token)

    def observe(original):
        async def call(manager, query, *args, **kwargs):
            if not _explaining.get():
                flat = _flat(query)
                for name, (matches, *_) in STATEMENTS.items():
                    if name not in plans and matches(flat):
                        await explain(manager, name, query, args)
            return await original(manager, query, *args, **kwargs)

        return call

    registry = application_registry_client(env.app.state)
    with monkeypatch.context() as watch:
        for manager in (AsyncDatabaseManager, TransactionManager):
            for method in ("fetch_all", "fetch_one", "fetch_value", "execute"):
                watch.setattr(manager, method, observe(getattr(manager, method)))
        await roster(env)
        await valid_grant_liveness_by_workspace(
            env.db,
            sample,
            registry_client=registry,
            failure_policy=GrantLivenessFailurePolicy.REQUIRE_KNOWN,
        )
        await archive_messaging_actor(
            env.db,
            env.redis,
            team_id=TEAM,
            agent_id=leaver.agent_id,
            registry_client=registry,
        )
    assert set(plans) == set(STATEMENTS), (
        f"Not observed: {sorted(set(STATEMENTS) - set(plans))}"
    )
    return plans


@pytest.mark.asyncio
async def test_leave_roster_and_activity_reads_do_not_grow_with_the_world(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, admit_members=True) as env:
        db = env.db
        work: dict[str, dict] = {}
        # The first members' workspaces, the same at both sizes: the activity
        # read lists live workspaces, and returns the same rows at each size.
        sample: list[str] = []
        added = 0
        for size in SIZES:
            while added < size:
                workspace_id = await _add_member(env, added)
                if len(sample) < SAMPLE:
                    sample.append(workspace_id)
                added += 1
            leaver = await admit_messaging_actor(
                env,
                alias=f"leaver-{size}",
                team_id=TEAM,
                kind=IdentityKind.AGENT,
            )
            waiting = UUID(await _start_wait(env, leaver, f"leaver-{size}"))
            started_by = await db.fetch_value(
                "SELECT wait_started_by FROM {{tables.chat_sessions}} "
                "WHERE session_id = $1",
                waiting,
            )
            assert str(started_by) == leaver.agent_id
            # Every table the statements join, as autovacuum keeps them in a
            # running deployment: stale agent counts mislead the planner.
            await db.execute(
                "ANALYZE {{tables.workspaces}}, {{tables.chat_sessions}}, "
                "{{tables.chat_participants}}, {{tables.identity_grant_liveness}}, "
                "{{tables.identity_session_grants}}, {{tables.agents}}, "
                "{{tables.teams}}, {{tables.repos}}, {{tables.task_claims}}"
            )
            plans = await _measure_leave(env, monkeypatch, leaver=leaver, sample=sample)
            # The real leave cleared the wait the leaver started.
            assert (
                await db.fetch_value(
                    "SELECT wait_started_by FROM {{tables.chat_sessions}} "
                    "WHERE session_id = $1",
                    waiting,
                )
                is None
            )
            for name, by_mode in plans.items():
                _, table, column, per, _ = STATEMENTS[name]
                indexes = await _table_indexes(db, table)
                for mode, plan in by_mode.items():
                    work.setdefault(f"{name} ({mode})", {})[size] = _work(
                        plan, table=table, indexes=indexes, column=column, per=per
                    )
        print(json.dumps(work, indent=1))
        small, large = SIZES
        problems = []
        for key, by_size in work.items():
            _, table, column, _, (_, expect) = STATEMENTS[key.rsplit(" (", 1)[0]]
            large_plan = by_size[large]
            if not _reached(key.rsplit(" (", 1)[0], large_plan):
                problems.append(f"{key}: {table} not reached through {column}")
            for size, measured in by_size.items():
                if expect == "returns rows" and not measured["returned"]:
                    problems.append(f"{key}: found nothing at {size} members")
            if not large_plan["analyzed"]:
                # A planned write: its plan shape is the evidence.
                continue
            before = by_size[small]["rows"]
            after = by_size[large]["rows"]
            if after > before:
                problems.append(
                    f"{key}: rows read from {table} grew {before} -> {after}"
                )
        assert not problems, "\n".join(problems)
