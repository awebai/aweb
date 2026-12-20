"""Measure the work inside the real mail page and unread-count queries."""

import pytest

from aweb.db import TransactionInfra
from aweb.messaging.conversations import create_conversation
from aweb.messaging.mail_storage import (
    MailAttestation,
    MailRecipient,
    MailSender,
    MailStorageInput,
    PlaintextMailContent,
    store_mail,
)
from test_mail_inbox_query_plan import _plans
from test_mcp_mail_conversation_parity import mail_server  # noqa: F401
from test_messages_http import _signed_identity_headers
from test_participant_identity_migration import seed_historical_mail

__all__ = ["mail_server"]

PAGE_SIZE = 5


async def _add_history(env, *, threads=0, length=1, existing=None, isolated=False):
    sender_did = "did:key:scale-sender" if isolated else env.human_stable
    sender = {"did": sender_did, "alias": "human", "transport_hint": "local"}
    last_id = existing
    for offset in range(0, threads or length, 500):
        async with env.db.transaction() as tx:
            infra = TransactionInfra(env.fixture.infra, tx)
            for index in range(offset, min(offset + 500, threads or length)):
                recipient_did = (
                    f"did:key:scale-reader-{index}" if isolated else env.pilot_stable
                )
                if threads:
                    conversation = await create_conversation(
                        infra,
                        conversation_type="mail",
                        created_by_did=sender_did,
                        initiator=sender,
                        recipients=[
                            {
                                "did": recipient_did,
                                "alias": "pilot",
                                "transport_hint": "local",
                            }
                        ],
                    )
                    last_id = conversation["conversation_id"]
                await store_mail(
                    infra,
                    message=MailStorageInput(
                        sender=MailSender(did=sender_did, alias="human"),
                        recipient=MailRecipient(did=recipient_did, alias="pilot"),
                        content=PlaintextMailContent(subject="Subject", body="Body"),
                        attestation=MailAttestation(),
                        priority="normal",
                        conversation_id=last_id,
                    ),
                )
    return last_id


def _rows_examined(plan, relations):
    own = 0
    if plan.get("Relation Name") in relations:
        own = plan["Actual Loops"] * sum(
            plan.get(field, 0)
            for field in (
                "Actual Rows",
                "Rows Removed by Filter",
                "Rows Removed by Index Recheck",
            )
        )
    return own + sum(
        _rows_examined(child, relations) for child in plan.get("Plans", ())
    )


async def _measure(env, path, method, select_query, relations):
    original = getattr(env.db, method)
    measured = []

    async def observe(query, *args, **kwargs):
        if select_query(query):
            measured.append((query, args))
        return await original(query, *args, **kwargs)

    headers = _signed_identity_headers(
        env.pilot_key, env.pilot_did, env.pilot_stable, b""
    )
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(env.db, method, observe)
        response = await env.client.get(path, headers=headers)
    assert response.status_code == 200, response.text
    assert len(measured) == 1, measured
    query, args = measured[0]
    explained = await _plans(env.db, query, args, full=True)
    examined = max(
        _rows_examined(plan["Plan"], relations) for plan in explained.values()
    )
    return response.json(), examined, explained["custom"]


@pytest.mark.asyncio
async def test_mail_summary_work_is_bounded_by_page_and_viewer(mail_server):
    env = mail_server
    # Even the small mailbox is one tenant on a populated server. On an empty
    # one-page heap PostgreSQL can correctly choose a sequential scan instead.
    await _add_history(env, threads=1500, isolated=True)
    growth = [(10, 10), (1000, 10), (10000, 10), (10000, 10000)]
    previous_threads = 0
    observations = []
    for thread_count, last_length in growth:
        if thread_count > previous_threads:
            last = await _add_history(env, threads=thread_count - previous_threads)
            await _add_history(env, length=last_length - 1, existing=last)
            previous_threads = thread_count
        else:
            await _add_history(env, length=last_length - growth[-2][1], existing=last)
        await env.db.execute("ANALYZE")
        page, page_rows, page_plan = await _measure(
            env,
            f"/v1/conversations?conversation_type=mail&limit={PAGE_SIZE}",
            "fetch_all",
            lambda sql: "AS has_more" in sql and "AS cursor_key" in sql,
            {"messages", "conversation_participants"},
        )
        counts, count_rows, count_plan = await _measure(
            env,
            "/v1/messages/unread-count",
            "fetch_value",
            lambda sql: (
                "tables.mail_unread_totals" in sql
                or "COUNT(*)" in sql
                and "tables.messages" in sql
            ),
            {"messages", "mail_unread_totals"},
        )
        assert len(page["conversations"]) == PAGE_SIZE
        assert page["next_cursor"]
        assert page["conversations"][0]["unread_count"] == last_length
        observations.append((thread_count, last_length, page_rows, count_rows))
        print(
            f"threads={thread_count} current_length={last_length} "
            f"page_rows={page_rows} total_rows={count_rows} total={counts['unread_count']} "
            f"page_ms={page_plan['Execution Time']} total_ms={count_plan['Execution Time']} "
            f"page_buffers={page_plan['Plan']['Shared Hit Blocks']} "
            f"total_buffers={count_plan['Plan']['Shared Hit Blocks']}"
        )
    assert all(
        page_rows <= 10 * PAGE_SIZE and count_rows <= 1
        for _, _, page_rows, count_rows in observations
    ), observations


@pytest.mark.asyncio
async def test_first_message_seek_is_bounded_for_tied_history(mail_server):
    env = mail_server
    await _add_history(env, threads=100, isolated=True)
    async with env.db.transaction() as tx:
        infra = TransactionInfra(env.fixture.infra, tx)
        conversation = await create_conversation(
            infra,
            conversation_type="mail",
            created_by_did=env.human_stable,
            initiator={
                "did": env.human_stable,
                "alias": "human",
                "transport_hint": "local",
            },
            recipients=[
                {"did": env.pilot_stable, "alias": "pilot", "transport_hint": "local"}
            ],
        )
        cid = conversation["conversation_id"]
        # All fixture rows get the same database transaction timestamp.
        ids = [
            await seed_historical_mail(
                tx,
                conversation_id=cid,
                sender=env.human_stable,
                recipient=env.pilot_stable,
            )
            for _ in range(1000)
        ]
    await env.db.execute("ANALYZE")
    response, examined, _ = await _measure(
        env,
        "/v1/conversations?conversation_type=mail&limit=1",
        "fetch_all",
        lambda sql: "AS has_more" in sql and "AS cursor_key" in sql,
        {"messages"},
    )
    [thread] = response["conversations"]
    assert thread["first_message_id"] == str(min(ids))
    assert examined <= 3
