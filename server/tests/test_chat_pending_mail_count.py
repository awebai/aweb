"""GET /v1/chat/pending's messages_waiting is the inbox's unread count.

aweb-aegq.4.27: the field counted every unread row addressed to the reader,
own sends and thread notices included, by a full count over messages. It now
reads the maintained incoming total that GET /v1/messages/unread-count reads.
"""

import pytest
from test_conversation_summary_budget import _rows_examined
from test_coordination_state_http import request_as
from test_events_http import privacy_app
from test_mail_inbox_query_plan import _plans
from test_thread_state_delivery import (
    _acknowledged_thread,
    _send_followup,
    _signed_followup,
)

from aweb.messaging.conversations import create_conversation
from aweb.messaging.mail_storage import (
    MailAttestation,
    MailRecipient,
    MailSender,
    MailStorageInput,
    PlaintextMailContent,
    store_mail,
)

__all__ = ["privacy_app"]

MAIL_RELATIONS = {"messages", "mail_unread_totals"}


async def _store(env, *, sender, recipient, body="Body"):
    """Store mail through the product writer, as the send route does."""
    conversation = await create_conversation(
        env.infra,
        conversation_type="mail",
        created_by_did=env.actors[sender].did,
        initiator={
            "did": env.actors[sender].did,
            "alias": sender,
            "transport_hint": "local",
        },
        recipients=[
            {
                "did": env.actors[recipient].did,
                "alias": recipient,
                "transport_hint": "local",
            }
        ],
    )
    await store_mail(
        env.infra,
        message=MailStorageInput(
            sender=MailSender(did=env.actors[sender].did, alias=sender),
            recipient=MailRecipient(did=env.actors[recipient].did, alias=recipient),
            content=PlaintextMailContent(subject="Subject", body=body),
            attestation=MailAttestation(),
            priority="normal",
            conversation_id=conversation["conversation_id"],
        ),
    )


async def _bob_reads(env, path):
    response = await request_as(env, alias="bob", method="GET", path=path)
    assert response.status_code == 200, response.text
    return response.json()


async def _measured_pending(env):
    """messages_waiting, and the rows its mail statement examines."""
    original = env.db.fetch_value
    observed = []

    async def observe(query, *args, **kwargs):
        if "{{tables.messages}}" in query or "{{tables.mail_unread_totals}}" in query:
            observed.append((query, args))
        return await original(query, *args, **kwargs)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(env.db, "fetch_value", observe)
        pending = await _bob_reads(env, "/v1/chat/pending")
    assert len(observed) == 1, observed
    query, args = observed[0]
    plans = await _plans(env.db, query, args, full=True)
    examined = max(
        _rows_examined(plan["Plan"], MAIL_RELATIONS) for plan in plans.values()
    )
    return pending["messages_waiting"], examined


@pytest.mark.asyncio
async def test_messages_waiting_agrees_with_the_inbox(privacy_app):
    env = privacy_app
    # A read thread, then a resolve notice in it: unread, but not actionable.
    cid = await _acknowledged_thread(env)
    notice = await _send_followup(
        env, _signed_followup(env, cid, act={"act": "resolve"}, body="Resolved.")
    )
    assert notice.status_code == 200, notice.text
    # Self-mail stored before aegn.16 refused it: unread, but bob's own send.
    await _store(env, sender="bob", recipient="bob", body="testing my address")
    # The one mail bob has waiting.
    await _store(env, sender="alice", recipient="bob")

    unread = await _bob_reads(env, "/v1/messages/unread-count")
    inbox = await _bob_reads(env, "/v1/messages/inbox?unread_only=true")
    pending = await _bob_reads(env, "/v1/chat/pending")

    assert unread["unread_count"] == 1
    assert len(inbox["messages"]) == 1
    assert pending["messages_waiting"] == 1


@pytest.mark.asyncio
async def test_messages_waiting_work_does_not_grow_with_the_mailbox(privacy_app):
    env = privacy_app
    await _store(env, sender="alice", recipient="bob")
    small_count, small_examined = await _measured_pending(env)
    for _ in range(60):
        await _store(env, sender="alice", recipient="bob")
    large_count, large_examined = await _measured_pending(env)

    assert (small_count, large_count) == (1, 61)
    assert large_examined == small_examined, (small_examined, large_examined)
