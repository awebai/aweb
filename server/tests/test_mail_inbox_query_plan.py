"""Inbox and unread-count mail reads stay bounded by the reader's own mail.

Load model r3 (aweb-aebs.13): the messages table grows from 100k to 1M rows,
almost all of them in other agents' mail, while one reader holds about 1k
received messages and another about 33k. Every product read that selects a
reader's incoming mail must reach it through an index in both the custom and
the generic plan, and its buffers per call must not grow with the table.
"""

import json
from uuid import uuid4

import pytest

from aweb.mcp.server import create_mcp_app
from messaging_actor_support import admit_messaging_actor, messaging_actor_headers
from test_dashboard_privacy import TEAM, privacy_stack

SIZES = (100_000, 1_000_000)
LIGHT_DIRECT, LIGHT_THREADS, LIGHT_THREAD_MAIL = 900, 20, 5
HEAVY_DIRECT = 33_000
# Bodies are narrow: the plans under test read the reader's rows, and width
# changes only what a scan of every row costs.
BODY = "m" * 64
# Seed in bounded commands, within the serving database's per-command deadline.
CHUNK = 5_000
UNREAD_EVERY = 10
# Index pages of a deeper tree and per-call planning noise.
BUFFER_FLOOR = 256


def _nodes(plan):
    yield plan
    for child in plan.get("Plans", []):
        yield from _nodes(child)


def _outline(plan, depth=0):
    """One line per plan node, enough to see which path reads messages."""
    line = "  " * depth + plan["Node Type"]
    if "Relation Name" in plan:
        line += f" on {plan['Relation Name']}"
    if "Index Name" in plan:
        line += f" using {plan['Index Name']}"
    line += f" rows={plan.get('Actual Rows')} buffers={_buffers(plan)}"
    return "\n".join(
        [line, *(_outline(child, depth + 1) for child in plan.get("Plans", []))]
    )


def _buffers(plan):
    return plan.get("Shared Hit Blocks", 0) + plan.get("Shared Read Blocks", 0)


async def _seed_direct(db, *, to_did, from_did, first, count):
    for start in range(first, first + count, CHUNK):
        end = min(start + CHUNK, first + count) - 1
        await db.execute(
            """
            INSERT INTO {{tables.messages}} (from_did, to_did, body, read_at, created_at)
            SELECT $1, $2, $3,
                   CASE WHEN n % $4 = 0 THEN NULL ELSE NOW() END,
                   NOW() - n * INTERVAL '1 second'
            FROM generate_series($5::integer, $6::integer) n
            """,
            from_did,
            to_did,
            BODY,
            UNREAD_EVERY,
            start,
            end,
        )


async def _seed_others(db, *, first, count):
    """Mail among other agents: about three messages per recipient."""
    recipients = max(count // 3, 1)
    for start in range(first, first + count, CHUNK):
        end = min(start + CHUNK, first + count) - 1
        await db.execute(
            """
            INSERT INTO {{tables.messages}} (from_did, to_did, body, read_at, created_at)
            SELECT 'did:aw:sender-' || (n % 997), 'did:aw:other-' || (n % $1),
                   $2, CASE WHEN n % $3 = 0 THEN NULL ELSE NOW() END,
                   NOW() - n * INTERVAL '1 second'
            FROM generate_series($4::integer, $5::integer) n
            """,
            recipients + first,
            BODY,
            UNREAD_EVERY,
            start,
            end,
        )


async def _seed_threads(db, *, reader, sender):
    """Conversation mail addressed to the reader's thread-local key."""
    thread_key = f"did:key:thread-{uuid4().hex}"
    for _ in range(LIGHT_THREADS):
        conversation_id = uuid4()
        await db.execute(
            """INSERT INTO {{tables.conversations}}
               (conversation_id, conversation_type, created_by_did)
               VALUES ($1, 'mail', $2)""",
            conversation_id,
            sender,
        )
        await db.execute(
            """INSERT INTO {{tables.conversation_participants}}
               (conversation_id, did, alias, transport_hint, current_did_key)
               VALUES ($1, $2, 'reader', 'local', $3), ($1, $4, 'sender', 'local', NULL)""",
            conversation_id,
            reader,
            thread_key,
            sender,
        )
        await db.execute(
            """
            INSERT INTO {{tables.messages}}
                (from_did, to_did, body, read_at, created_at, conversation_id)
            SELECT $1, $2, $3, NULL, NOW() - n * INTERVAL '1 second', $4
            FROM generate_series(1, $5::integer) n
            """,
            sender,
            thread_key,
            BODY,
            conversation_id,
            LIGHT_THREAD_MAIL,
        )


def _record(observe, db, calls):
    # fetch_val delegates to fetch_value, so recording fetch_value covers both.
    for method in ("fetch_all", "fetch_one", "fetch_value"):
        original = getattr(db, method)

        def recorder(original):
            async def record(query, *args, **options):
                if "{{tables.messages}} m" in query:
                    calls.append((query, args))
                return await original(query, *args, **options)

            return record

        observe.setattr(db, method, recorder(original))


async def _literal(db, value):
    if value is None:
        return "NULL"
    if isinstance(value, list):
        return await db.fetch_value("SELECT quote_literal($1::text[])", value)
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int):
        return str(value)
    return await db.fetch_value("SELECT quote_literal($1::text)", str(value))


async def _plans(db, query, args):
    async with db.transaction() as tx:
        # Use the same SSD page costs for both plan modes.
        await tx.execute("SET LOCAL random_page_cost = 1")
        await tx.execute("SET LOCAL plan_cache_mode = force_custom_plan")
        custom = (
            await tx.fetch_one(  # nonliteral-call: EXPLAIN of an observed inbox SELECT
                "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + query, *args
            )
        )
        await tx.execute("SET LOCAL plan_cache_mode = force_generic_plan")
        await tx.execute(  # nonliteral-call: PREPARE an observed inbox SELECT
            "PREPARE inbox_plan AS " + query
        )
        try:
            literals = [await _literal(tx, arg) for arg in args]
            generic = (
                await tx.fetch_one(  # nonliteral-call: EXPLAIN EXECUTE of inbox_plan
                    "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE inbox_plan"
                    + (f"({', '.join(literals)})" if literals else "")
                )
            )
        finally:
            await tx.execute("DEALLOCATE inbox_plan")
    return {
        mode: json.loads(row["QUERY PLAN"])[0]["Plan"]
        if isinstance(row["QUERY PLAN"], str)
        else row["QUERY PLAN"][0]["Plan"]
        for mode, row in (("custom", custom), ("generic", generic))
    }


async def _observe_reads(env, mcp_mount, reader, sender):
    """Run each product read for one reader and return its observed SELECTs."""
    observed = {}
    requests = {
        "unread_count": ("GET", "/v1/messages/unread-count", None),
        "inbox": ("GET", "/v1/messages/inbox?limit=50", None),
        "inbox_unread": ("GET", "/v1/messages/inbox?limit=50&unread_only=true", None),
        "conversation_unread": (
            "GET",
            f"/v1/conversations/unread-counts?participant_did={sender.stable_id}",
            None,
        ),
        "conversation_index": ("GET", "/v1/conversations?limit=50", None),
        "mcp_pending_count": (
            "POST",
            mcp_mount + "/",
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "whoami", "arguments": {}},
                }
            ).encode(),
        ),
    }
    for name, (method, path, body) in requests.items():
        calls = []
        headers = messaging_actor_headers(reader, body=body or b"")
        if body is not None:
            headers = {
                **headers,
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            }
        with pytest.MonkeyPatch.context() as observe:
            _record(observe, env.db, calls)
            response = await env.client.request(
                method, path, content=body, headers=headers, timeout=120
            )
        assert response.status_code == 200, (name, response.text)
        assert calls, f"{name} issued no messages SELECT"
        observed[name] = calls
    return observed


@pytest.mark.asyncio
async def test_inbox_reads_use_reader_indexes_and_flat_buffers(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        light = await admit_messaging_actor(env, alias="light", team_id=TEAM)
        heavy = await admit_messaging_actor(env, alias="heavy", team_id=TEAM)
        sender = await admit_messaging_actor(env, alias="sender", team_id=TEAM)
        db = env.db
        await _seed_direct(
            db,
            to_did=light.stable_id,
            from_did=sender.stable_id,
            first=1,
            count=LIGHT_DIRECT,
        )
        await _seed_threads(db, reader=light.stable_id, sender=sender.stable_id)
        await _seed_direct(
            db,
            to_did=heavy.stable_id,
            from_did=sender.stable_id,
            first=1,
            count=HEAVY_DIRECT,
        )
        readers = {"light": light, "heavy": heavy}
        expected_unread = {
            "light": LIGHT_DIRECT // UNREAD_EVERY + LIGHT_THREADS * LIGHT_THREAD_MAIL,
            "heavy": HEAVY_DIRECT // UNREAD_EVERY,
        }

        mcp = create_mcp_app(
            db_infra=env.infra,
            redis=env.redis,
            registry_client=env.app.state.awid_registry_client,
            public_origin=env.app.state.public_origin,
        )
        mcp_mount = f"/inbox-plan-mcp-{uuid4().hex[:8]}"
        env.app.mount(mcp_mount, mcp)
        await mcp.startup()
        try:
            seeded = LIGHT_DIRECT + LIGHT_THREADS * LIGHT_THREAD_MAIL + HEAVY_DIRECT
            buffers = {}
            problems = []
            for size in SIZES:
                await _seed_others(db, first=seeded + 1, count=size - seeded)
                seeded = size
                await db.execute("ANALYZE {{tables.messages}}")
                await db.execute("ANALYZE {{tables.conversation_participants}}")
                assert (
                    await db.fetch_value("SELECT COUNT(*) FROM {{tables.messages}}")
                    == size
                )
                for reader_name, reader in readers.items():
                    response = await env.client.get(
                        "/v1/messages/unread-count",
                        headers=messaging_actor_headers(reader),
                        timeout=120,
                    )
                    assert response.status_code == 200, response.text
                    assert response.json() == {
                        "unread_count": expected_unread[reader_name]
                    }
                    observed = await _observe_reads(env, mcp_mount, reader, sender)
                    for read, calls in observed.items():
                        for index, (query, args) in enumerate(calls):
                            plans = await _plans(db, query, args)
                            for mode, plan in plans.items():
                                key = (reader_name, read, index, mode)
                                buffers.setdefault(key, {})[size] = _buffers(plan)
                                if any(
                                    node["Node Type"] == "Seq Scan"
                                    and node.get("Relation Name") == "messages"
                                    for node in _nodes(plan)
                                ):
                                    problems.append(
                                        f"{size}: {key} seq-scans messages\n"
                                        + _outline(plan)
                                    )
        finally:
            await mcp.shutdown()

        small, large = SIZES
        for key, by_size in sorted(buffers.items()):
            growth = by_size[large] - by_size[small]
            print(key, by_size)
            if growth > max(BUFFER_FLOOR, by_size[small] // 10):
                problems.append(
                    f"{key} buffers grow {by_size[small]} -> {by_size[large]}"
                )
        assert not problems, "\n".join(problems)
