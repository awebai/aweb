"""Inbox and unread-count mail reads select a reader's mail by recipient.

aweb-aebs.13, load model r3: at 1M messages every read that selected a
reader's incoming mail either scanned messages or read pages in proportion to
the table (measured at 70e40e94d0 and 09ef6a4934). Here a product-built team
fills messages with other agents' mail, and each read must reach the reader's
mail through a recipient index in both the custom and the generic plan.
"""

import json
from uuid import uuid4

import pytest

from aweb.mcp.server import create_mcp_app
from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_headers,
    send_messaging_mail,
)
from test_dashboard_privacy import TEAM, privacy_stack
from test_mcp_mail_conversation_parity import mail_server  # noqa: F401
from test_messages_http import _signed_identity_headers
from test_participant_identity_migration import seed_thread

__all__ = ["mail_server"]

NEIGHBORS = 24
NEIGHBOR_MAIL = 8
READER_MAIL = 12
# Threads outside the reader's scope whose literal participant is still the
# reader's older key; their mail is addressed to that key.
OUTSIDE_THREADS = (20, 200)
# The reader's own recorded threads, each keeping its key as thread evidence.
RECORDED_THREADS = (20, 200)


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


def _messages_nodes(plan):
    """The plan's reads of messages: heap scans and their bitmap index scans."""
    return [
        node
        for node in _nodes(plan)
        if node.get("Relation Name") == "messages"
        or node.get("Index Name", "").startswith("idx_messages_")
        or node.get("Index Name") == "messages_pkey"
    ]


def _scanned_rows(plan):
    """Rows each messages scan produced or discarded, summed over its loops."""
    return sum(
        (
            node.get("Actual Rows", 0)
            + node.get("Rows Removed by Filter", 0)
            + node.get("Rows Removed by Index Recheck", 0)
        )
        * node.get("Actual Loops", 1)
        for node in _nodes(plan)
        if node.get("Relation Name") == "messages"
    )


def _buffers(plan):
    return plan.get("Shared Hit Blocks", 0) + plan.get("Shared Read Blocks", 0)


def _record(observe, db, calls):
    # fetch_val delegates to fetch_value, so recording fetch_value covers both.
    for method in ("fetch_all", "fetch_one", "fetch_value"):
        original = getattr(db, method)

        def recorder(original):
            async def record(query, *args, **options):
                if (
                    "{{tables.messages}} m" in query
                    or "{{tables.mail_unread_totals}}" in query
                ):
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


async def _plans(db, query, args, *, index_paths_only=False, full=False):
    async with db.transaction() as tx:
        # Use the same SSD page costs for both plan modes.
        await tx.execute("SET LOCAL random_page_cost = 1")
        if index_paths_only:
            await tx.execute("SET LOCAL enable_seqscan = off")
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
    explanations = {
        mode: (json.loads(encoded) if isinstance(encoded, str) else encoded)[0]
        for mode, encoded in (
            ("custom", custom["QUERY PLAN"]),
            ("generic", generic["QUERY PLAN"]),
        )
    }
    return (
        explanations
        if full
        else {mode: plan["Plan"] for mode, plan in explanations.items()}
    )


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
        assert calls, f"{name} issued no mail SELECT"
        observed[name] = calls
    return observed


@pytest.mark.asyncio
async def test_inbox_reads_select_reader_mail_by_recipient(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        reader = await admit_messaging_actor(env, alias="reader", team_id=TEAM)
        sender = await admit_messaging_actor(env, alias="sender", team_id=TEAM)
        neighbors = [
            await admit_messaging_actor(
                env, alias=f"neighbor-{number}", team_id=TEAM, local=True
            )
            for number in range(NEIGHBORS)
        ]
        for number in range(READER_MAIL):
            await send_messaging_mail(
                env,
                sender,
                payload={"to_alias": "reader", "subject": f"s{number}", "body": "hi"},
            )
        # The reader's own sent mail is readable but not incoming.
        await send_messaging_mail(
            env, reader, payload={"to_alias": "sender", "subject": "out", "body": "hi"}
        )
        for number, neighbor in enumerate(neighbors):
            to_alias = f"neighbor-{(number + 1) % NEIGHBORS}"
            for mail in range(NEIGHBOR_MAIL):
                await send_messaging_mail(
                    env,
                    neighbor,
                    payload={"to_alias": to_alias, "subject": f"n{mail}", "body": "hi"},
                )
        db = env.db
        assert await db.fetch_value("SELECT COUNT(*) FROM {{tables.messages}}") == (
            READER_MAIL + 1 + NEIGHBORS * NEIGHBOR_MAIL
        )
        await db.execute("ANALYZE {{tables.messages}}")
        await db.execute("ANALYZE {{tables.conversation_participants}}")

        response = await env.client.get(
            "/v1/messages/unread-count", headers=messaging_actor_headers(reader)
        )
        assert response.status_code == 200, response.text
        assert response.json() == {"unread_count": READER_MAIL}
        response = await env.client.get(
            "/v1/messages/inbox?limit=50", headers=messaging_actor_headers(reader)
        )
        assert response.status_code == 200, response.text
        assert len(response.json()["messages"]) == READER_MAIL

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
            observed = await _observe_reads(env, mcp_mount, reader, sender)
        finally:
            await mcp.shutdown()

        problems = []
        for read, calls in observed.items():
            # The conversation index selects threads by participant, not by
            # recipient; it is held to the no-scan rule only.
            uses_total = read in {"unread_count", "mcp_pending_count"}
            by_recipient = read in {"inbox", "inbox_unread"}
            for index, (query, args) in enumerate(calls):
                for mode, plan in (await _plans(db, query, args)).items():
                    scans = _messages_nodes(plan)
                    if uses_total:
                        if scans or not any(
                            node.get("Relation Name") == "mail_unread_totals"
                            for node in _nodes(plan)
                        ):
                            problems.append(
                                f"{read} {index} {mode} did not use the maintained total\n"
                                + _outline(plan)
                            )
                        continue
                    if any(node["Node Type"] == "Seq Scan" for node in scans) or (
                        by_recipient
                        and not any(
                            "to_did" in node.get("Index Cond", "") for node in scans
                        )
                    ):
                        problems.append(
                            f"{read} {index} {mode} misses the recipient index\n"
                            + _outline(plan)
                        )
        assert not problems, "\n".join(problems)


@pytest.mark.asyncio
async def test_thread_keys_read_only_their_recorded_threads(mail_server, monkeypatch):
    env, db = mail_server, mail_server.db
    _, [incoming] = await seed_thread(env, "mail")
    # Other agents' mail, so recipient statistics are not all the reader's key.
    neighbors = [
        await admit_messaging_actor(
            env.fixture, alias=f"neighbor-{number}", team_id="ops:acme.com", local=True
        )
        for number in range(NEIGHBORS)
    ]
    for number, neighbor in enumerate(neighbors):
        for mail in range(NEIGHBOR_MAIL):
            await send_messaging_mail(
                env.fixture,
                neighbor,
                payload={
                    "to_alias": f"neighbor-{(number + 1) % NEIGHBORS}",
                    "subject": f"n{mail}",
                    "body": "hi",
                },
            )
    headers = _signed_identity_headers(
        env.pilot_key, env.pilot_did, env.pilot_stable, b""
    )
    reads = {
        "unread_count": "/v1/messages/unread-count",
        "inbox": "/v1/messages/inbox?limit=50",
        "inbox_unread": "/v1/messages/inbox?limit=50&unread_only=true",
        "conversation_unread": (
            f"/v1/conversations/unread-counts?participant_did={env.human_stable}"
        ),
    }
    scanned = {}
    outside = 0
    for target in OUTSIDE_THREADS:
        while outside < target:
            await seed_thread(env, "mail", recorded=False)
            outside += 1
        await db.execute("ANALYZE {{tables.messages}}")
        await db.execute("ANALYZE {{tables.conversation_participants}}")
        for read, path in reads.items():
            calls = []
            with monkeypatch.context() as observe:
                _record(observe, db, calls)
                response = await env.client.get(path, headers=headers)
            assert response.status_code == 200, (read, response.text)
            body = response.json()
            if read == "unread_count":
                assert body == {"unread_count": 1}
            elif read.startswith("inbox"):
                assert [m["message_id"] for m in body["messages"]] == [str(incoming)]
            else:
                assert body["counts"] == [
                    {"participant_did": env.human_stable, "unread_count": 1}
                ]
            assert calls, f"{read} issued no mail SELECT"
            for index, (query, args) in enumerate(calls):
                # A table this small is cheapest to scan whole; index paths
                # only, so the rows counted are what the recipient probes read.
                plans = await _plans(db, query, args, index_paths_only=True)
                for mode, plan in plans.items():
                    scanned.setdefault((read, index, mode), {})[target] = (
                        _scanned_rows(plan),
                        _outline(plan),
                    )

    few, many = OUTSIDE_THREADS
    problems = [
        f"{key} scans {by[few][0]} -> {by[many][0]} messages rows\n{by[many][1]}"
        for key, by in sorted(scanned.items())
        if by[many][0] - by[few][0] >= (many - few) // 2
    ]
    assert not problems, "\n".join(problems)


@pytest.mark.asyncio
async def test_exact_message_read_stays_one_probe_as_recorded_threads_grow(
    mail_server, monkeypatch, record_property
):
    env, db = mail_server, mail_server.db
    # The message is addressed to the reader's key in its own recorded thread,
    # so the exact read must still attribute it through that thread's key.
    _, [incoming] = await seed_thread(env, "mail")
    headers = _signed_identity_headers(
        env.pilot_key, env.pilot_did, env.pilot_stable, b""
    )
    path = f"/v1/messages/inbox?message_id={incoming}"
    measured = {}
    recorded = 1
    for target in RECORDED_THREADS:
        while recorded < target:
            await seed_thread(env, "mail")
            recorded += 1
        assert (
            await db.fetch_value(
                "SELECT count(*) FROM {{tables.conversation_participants}}"
                " WHERE did = $1 AND current_did_key = $2",
                env.pilot_stable,
                env.pilot_did,
            )
            == target
        )
        await db.execute("ANALYZE {{tables.messages}}")
        await db.execute("ANALYZE {{tables.conversation_participants}}")
        calls = []
        with monkeypatch.context() as observe:
            _record(observe, db, calls)
            response = await env.client.get(path, headers=headers)
        assert response.status_code == 200, response.text
        assert [m["message_id"] for m in response.json()["messages"]] == [str(incoming)]
        [(query, args)] = calls
        for mode, plan in (await _plans(db, query, args)).items():
            measured.setdefault(mode, {})[target] = (_buffers(plan), _outline(plan))

    few, many = RECORDED_THREADS
    for mode, by in measured.items():
        record_property(mode, json.dumps({size: by[size][0] for size in by}))
    problems = [
        f"{mode} buffers {by[few][0]} -> {by[many][0]}\n{by[many][1]}"
        for mode, by in sorted(measured.items())
        if by[many][0] - by[few][0] >= many - few
    ]
    assert not problems, "\n".join(problems)
