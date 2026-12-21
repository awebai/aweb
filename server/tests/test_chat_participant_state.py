"""Chat state per participant, maintained on write (aweb-aegq.4.10, redesign 1).

Reason 3 (does not scale), Juan's yes of 20 December, audit rows P14, P15,
P20 and P21. Pending, the session list and the unread-only history read what
the send and read transactions maintain, so their cost grows with the page
they answer, not with thread length or the viewer's chat history.
"""

import json
import random
from datetime import datetime, timezone
from uuid import UUID

import pytest
from pgdbm import AsyncDatabaseManager

from aweb.messaging.chat import (
    ensure_session,
    get_pending_conversations,
    mark_messages_read,
    mark_messages_read_up_to,
    read_wait_resume_candidates,
)
from aweb.messaging.chat_models import SendMessageRequest
from aweb.messaging.chat_send import _record_wait
from aweb.messaging.chat_storage import store_chat
from aweb.messaging.waiting import record_session_wait_horizon
from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_headers,
    register_messaging_team,
)
from test_dashboard_privacy import TEAM, privacy_stack


def _nodes(plan):
    yield plan
    for child in plan.get("Plans", []):
        yield from _nodes(child)


class ReadCost:
    """Every SELECT the native manager runs while active, with the rows its plan touched."""

    def __init__(self, env, monkeypatch):
        self.env = env
        self.statements = []
        self._monkeypatch = monkeypatch
        self._recording = False
        for name in ("fetch_all", "fetch_one", "fetch_value"):
            original = getattr(AsyncDatabaseManager, name)

            def observe(original):
                async def observed(manager, sql, *args, **kwargs):
                    if self._recording and manager is env.db:
                        self.statements.append((sql, args))
                    return await original(manager, sql, *args, **kwargs)

                return observed

            monkeypatch.setattr(AsyncDatabaseManager, name, observe(original))

    async def measure(self, call):
        self.statements = []
        self.plan_nodes = []
        self._recording = True
        try:
            result = await call()
        finally:
            self._recording = False
        touched = 0
        for sql, args in self.statements:
            head = sql.lstrip().upper()
            if not (head.startswith("SELECT") or head.startswith("WITH")):
                continue
            explained = await self.env.db.fetch_value(  # nonliteral-call: EXPLAIN of an observed statement
                "EXPLAIN (ANALYZE, FORMAT JSON) " + sql, *args
            )
            plan = (json.loads(explained) if isinstance(explained, str) else explained)[
                0
            ]
            nodes = list(_nodes(plan["Plan"]))
            self.plan_nodes.extend(nodes)
            touched += sum(
                node.get("Actual Rows", 0) * node.get("Actual Loops", 1)
                for node in nodes
            )
        return result, touched


def _row(actor):
    return {
        "did": actor.did_key,
        "alias": actor.did_key[-12:],
        "agent_id": actor.agent_id,
    }


async def _session(env, viewer, peer):
    return await ensure_session(
        env.infra,
        team_id=TEAM,
        participant_rows=[_row(viewer), _row(peer)],
        created_by=viewer.did_key,
    )


async def _send(env, session_id, sender):
    stored = await store_chat(
        env.infra, session_id=session_id, sender_did=sender.did_key, body="hello"
    )
    return str(stored["message_id"])


async def _world(env, *, prefix, sessions, length, unread):
    """A viewer with `sessions` chats of `length` messages, behind by `unread` in each."""
    viewer = await admit_messaging_actor(
        env, alias=f"{prefix}-viewer", team_id=TEAM, local=True
    )
    session_ids = []
    for index in range(sessions):
        peer = await admit_messaging_actor(
            env, alias=f"{prefix}-peer-{index}", team_id=TEAM, local=True
        )
        session_id = await _session(env, viewer, peer)
        incoming = []
        for number in range(length):
            sender = peer if number % 2 else viewer
            message_id = await _send(env, session_id, sender)
            if sender is peer:
                incoming.append(message_id)
        read = incoming[: len(incoming) - unread]
        for start in range(0, len(read), 500):
            await mark_messages_read(
                env.infra,
                session_id=session_id,
                participant_did=viewer.did_key,
                message_ids=read[start : start + 500],
            )
        session_ids.append(session_id)
    return viewer, session_ids


async def _get(env, actor, path):
    response = await env.client.get(path, headers=messaging_actor_headers(actor))
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.asyncio
async def test_chat_reads_cost_does_not_grow_with_thread_length(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        cost = ReadCost(env, monkeypatch)
        measured = {}
        for length in (8, 240):
            viewer, session_ids = await _world(
                env, prefix=f"len{length}", sessions=3, length=length, unread=2
            )
            # Autovacuum's part, as in a running deployment: planner statistics
            # for the chat tables, and no superseded index entries left by each
            # send moving every participant's activity key.
            await env.db.execute(
                "VACUUM ANALYZE {{tables.chat_participant_state}}, "
                "{{tables.chat_message_reads}}, {{tables.chat_messages}}, "
                "{{tables.chat_participants}}, {{tables.chat_sessions}}"
            )
            pending, pending_rows = await cost.measure(
                lambda viewer=viewer: _get(env, viewer, "/v1/chat/pending")
            )
            assert sorted(item["unread_count"] for item in pending["pending"]) == [
                2,
                2,
                2,
            ]
            sessions, sessions_rows = await cost.measure(
                lambda viewer=viewer: _get(env, viewer, "/v1/chat/sessions")
            )
            assert len(sessions["sessions"]) == 3
            history, history_rows = await cost.measure(
                lambda viewer=viewer, session_ids=session_ids: _get(
                    env,
                    viewer,
                    f"/v1/chat/sessions/{session_ids[0]}/messages?unread_only=true",
                )
            )
            assert len(history["messages"]) == 2
            measured[length] = (pending_rows, sessions_rows, history_rows)
        print("CHAT READ COST", measured)
        short, long = measured[8], measured[240]
        for name, few, many in zip(
            ("pending", "sessions", "history"), short, long, strict=True
        ):
            # 30x the thread length: the rows read stay within a constant slack.
            assert many <= few + 40, (name, few, many)


@pytest.mark.asyncio
async def test_mark_read_up_to_writes_no_row_per_message(shared_test_pool, monkeypatch):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        viewer = await admit_messaging_actor(
            env, alias="upto-viewer", team_id=TEAM, local=True
        )
        peer = await admit_messaging_actor(
            env, alias="upto-peer", team_id=TEAM, local=True
        )
        session_id = await _session(env, viewer, peer)
        newest = None
        for _ in range(400):
            newest = await _send(env, session_id, peer)
        await mark_messages_read_up_to(
            env.infra,
            session_id=session_id,
            participant_did=viewer.did_key,
            up_to_message_id=newest,
        )
        marks = await env.db.fetch_value(
            "SELECT count(*) FROM {{tables.chat_message_reads}} WHERE session_id = $1",
            session_id,
        )
        assert marks <= 1, marks
        pending = await _get(env, viewer, "/v1/chat/pending")
        assert pending["pending"] == []


@pytest.mark.asyncio
async def test_unread_counts_match_a_model_of_sends_and_reads(
    shared_test_pool, monkeypatch
):
    """Random sends, exact reads and watermark reads in one group chat."""
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        people = [
            await admit_messaging_actor(
                env, alias=f"model-{n}", team_id=TEAM, local=True
            )
            for n in range(3)
        ]
        session_id = await ensure_session(
            env.infra,
            team_id=TEAM,
            participant_rows=[_row(person) for person in people],
            created_by=people[0].did_key,
        )
        rng = random.Random(4100)
        messages = []  # (message_id, sender index), in send order
        read = {n: set() for n in range(3)}
        for _ in range(240):
            action = rng.random()
            if action < 0.6 or not messages:
                sender = rng.randrange(3)
                messages.append((await _send(env, session_id, people[sender]), sender))
                continue
            reader = rng.randrange(3)
            incoming = [m for m, s in messages if s != reader]
            if not incoming:
                continue
            if action < 0.85:
                chosen = rng.sample(incoming, min(len(incoming), rng.randint(1, 4)))
                await mark_messages_read(
                    env.infra,
                    session_id=session_id,
                    participant_did=people[reader].did_key,
                    message_ids=chosen,
                )
                read[reader].update(chosen)
            else:
                cut = rng.randrange(len(messages))
                await mark_messages_read_up_to(
                    env.infra,
                    session_id=session_id,
                    participant_did=people[reader].did_key,
                    up_to_message_id=messages[cut][0],
                )
                read[reader].update(m for m, s in messages[: cut + 1] if s != reader)
        for n, person in enumerate(people):
            expected = [m for m, s in messages if s != n and m not in read[n]]
            pending = await _get(env, person, "/v1/chat/pending")
            counts = {
                item["session_id"]: item["unread_count"] for item in pending["pending"]
            }
            assert counts.get(str(session_id), 0) == len(expected), (n, counts)
            history = await _get(
                env,
                person,
                f"/v1/chat/sessions/{session_id}/messages?unread_only=true&limit=500",
            )
            assert [m["message_id"] for m in history["messages"]] == expected, n
            own = {m for m, s in messages if s == n}
            assert not own & {m["message_id"] for m in history["messages"]}
        assert all(UUID(m) for m, _ in messages)


async def _all_pages(env, actor, path, key):
    seen, cursor, pages = [], None, 0
    while True:
        query = f"{path}?limit=2" + (f"&cursor={cursor}" if cursor else "")
        page = await _get(env, actor, query)
        pages += 1
        seen.extend(item["session_id"] for item in page[key])
        if not page["has_more"]:
            assert page["next_cursor"] is None
            return seen, pages
        cursor = page["next_cursor"]
        assert cursor


@pytest.mark.asyncio
async def test_pending_and_sessions_page_without_overlap(shared_test_pool, monkeypatch):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        viewer, session_ids = await _world(
            env, prefix="pages", sessions=5, length=2, unread=1
        )
        newest_first = list(reversed(session_ids))
        for path, key in (
            ("/v1/chat/pending", "pending"),
            ("/v1/chat/sessions", "sessions"),
        ):
            seen, pages = await _all_pages(env, viewer, path, key)
            assert pages == 3, path
            assert seen == [str(session_id) for session_id in newest_first], path


@pytest.mark.asyncio
async def test_exact_session_replay_reads_one_state_row_at_any_session_count(
    shared_test_pool, monkeypatch
):
    """An exact replay (aweb-aegq.4.12) of a session beyond the first page.

    The stream's replay names one session. It must come back even when it
    would not be on the newest page, and it must be found through its own
    state row: the rows read stay the same at 5 and at 120 sessions.
    """
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        cost = ReadCost(env, monkeypatch)
        measured = {}
        for sessions in (5, 120):
            viewer, session_ids = await _world(
                env, prefix=f"replay{sessions}", sessions=sessions, length=2, unread=1
            )
            await env.db.execute(
                "VACUUM ANALYZE {{tables.chat_participant_state}}, "
                "{{tables.chat_message_reads}}, {{tables.chat_messages}}, "
                "{{tables.chat_participants}}, {{tables.chat_sessions}}"
            )
            oldest = UUID(str(session_ids[0]))
            first_page = await get_pending_conversations(
                env.infra, participant_did=viewer.did_key, limit=2
            )
            assert str(oldest) not in {row["session_id"] for row in first_page}
            replay, rows = await cost.measure(
                lambda viewer=viewer, oldest=oldest: get_pending_conversations(
                    env.infra,
                    participant_did=viewer.did_key,
                    limit=2,
                    session_id=oldest,
                )
            )
            assert [row["session_id"] for row in replay] == [str(oldest)]
            assert replay[0]["unread_count"] == 1
            measured[sessions] = rows
        print("EXACT REPLAY COST", measured)
        assert measured[120] <= measured[5] + 10, measured


@pytest.mark.asyncio
async def test_wait_resume_reads_a_bounded_page_of_read_sessions(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        cost = ReadCost(env, monkeypatch)
        measured = {}
        for sessions, length in ((5, 2), (120, 18)):
            viewer, session_ids = await _world(
                env,
                prefix=f"resume{sessions}",
                sessions=sessions,
                length=length,
                unread=0,
            )
            after = datetime.now(timezone.utc)
            for index, session_id in enumerate(session_ids):
                now = datetime.now(timezone.utc)
                if index % 2:
                    await record_session_wait_horizon(
                        env.db, session_id=session_id, deadline=now
                    )
                else:
                    await _record_wait(
                        env.infra,
                        SendMessageRequest(body="please wait", wait_seconds=90),
                        session_id=session_id,
                        message={"created_at": now},
                        actor_agent_id=str(viewer.agent_id),
                    )
            assert (
                await get_pending_conversations(
                    env.infra,
                    participant_did=viewer.did_key,
                    participant_agent_id=str(viewer.agent_id),
                    limit=2,
                )
                == []
            )
            await env.db.execute(
                "VACUUM ANALYZE {{tables.chat_participant_state}}, {{tables.chat_listener_horizons}}, "
                "{{tables.chat_messages}}, {{tables.chat_participants}}, {{tables.chat_sessions}}"
            )

            async def read_page(before=None):
                page = await read_wait_resume_candidates(
                    env.db,
                    participant_did=viewer.did_key,
                    after=after,
                    before=before,
                    limit=2,
                )
                projection = await get_pending_conversations(
                    env.infra,
                    participant_did=viewer.did_key,
                    resume_session_ids=[row["session_id"] for row in page],
                )
                assert {row["session_id"] for row in projection} == {
                    str(row["session_id"]) for row in page
                }
                assert all(row["unread_count"] == 0 for row in projection)
                return page

            before = None
            measured[sessions] = []
            for end in (None, -2):
                page, rows = await cost.measure(lambda: read_page(before))
                expected = session_ids[-3:] if end is None else session_ids[-5:end]
                assert [row["session_id"] for row in page] == list(reversed(expected))
                if sessions == 120:
                    for index_name in (
                        "idx_chat_participant_state_wait_resume",
                        "idx_chat_listener_horizons_resume",
                    ):
                        assert any(
                            node.get("Index Name") == index_name
                            and node["Actual Rows"] == 3
                            and "ROW(" in node.get("Index Cond", "")
                            for node in cost.plan_nodes
                        ), cost.plan_nodes
                last = page[1]
                before = (last["expires_at"], last["session_id"])
                measured[sessions].append(rows)
        print("WAIT RESUME COST", measured)
        assert all(
            many <= few + 25
            for few, many in zip(measured[5], measured[120], strict=True)
        ), measured
