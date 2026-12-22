"""The conversation summary carries the stored signed mails that hold a thread's state."""

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from nacl.signing import SigningKey

from awid.did import did_from_public_key, stable_id_from_did_key
from awid.signing import canonical_json_bytes, sign_message
from aweb.db import TransactionInfra
from aweb.identity_auth_deps import MessagingAuth
from aweb.messaging.conversations import ConversationParticipant, create_conversation
from aweb.messaging.kinds import MessagePriority
from aweb.messaging.mail_storage import (
    EncryptedMailContent,
    MailAttestation,
    MailRecipient,
    MailSender,
    MailStorageInput,
    PlaintextMailContent,
    store_mail,
)
from aweb.migrations import apply_native_migrations, pending_native_migrations
from aweb.migrations import mail_thread_state_evidence as backfill
from aweb.routes.conversations import list_conversations_for_auth

CHOICES = ["Red", "Blue"]
_VECTORS = Path(__file__).resolve().parents[2] / "docs" / "vectors"


class _Party:
    def __init__(self):
        self.key = SigningKey.generate()
        self.did = did_from_public_key(bytes(self.key.verify_key))
        self.stable = stable_id_from_did_key(self.did)
        self.auth = MessagingAuth(did_key=self.did, did_aw=self.stable, address=None)


class _Thread:
    """One mail thread of an agent and its person, written through the storage owner."""

    def __init__(self, db):
        self.db = TransactionInfra(None, db.aweb_db)
        self.agent, self.person = _Party(), _Party()
        self.ids: dict[str, UUID] = {}

    async def open(self):
        created = await create_conversation(
            self.db,
            conversation_type="mail",
            created_by_did=self.agent.stable,
            initiator=ConversationParticipant(
                did=self.agent.stable, alias="agent", transport_hint="local"
            ),
            recipients=[
                ConversationParticipant(
                    did=self.person.stable, alias="person", transport_hint="local"
                )
            ],
        )
        self.id = UUID(created["conversation_id"])
        return self

    async def mail(self, name, sender, act=None, *, signer=None, body="words"):
        recipient = self.person if sender is self.agent else self.agent
        message_id = uuid4()
        fields = {
            "type": "mail",
            "message_id": str(message_id),
            "conversation_id": str(self.id),
            "from": "",
            "from_did": sender.did,
            "from_stable_id": sender.stable,
            "to": "",
            "to_did": recipient.did,
            "to_stable_id": recipient.stable,
            "subject": "Colour",
            "body": body,
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        if act is not None:
            fields["thread_act"] = {
                key: str(self.ids[value]) if key in ("question", "by") else value
                for key, value in act.items()
            }
        raw = canonical_json_bytes(fields)
        await store_mail(
            self.db,
            message=MailStorageInput(
                sender=MailSender(did=sender.stable, alias="sender"),
                recipient=MailRecipient(did=recipient.stable, alias="recipient"),
                content=PlaintextMailContent(subject="Colour", body=body),
                attestation=MailAttestation(
                    signature=sign_message((signer or sender).key, raw),
                    signed_payload=raw.decode(),
                ),
                priority=MessagePriority.NORMAL,
                message_id=message_id,
                conversation_id=self.id,
            ),
        )
        self.ids[name] = message_id

    async def item(self, viewer=None):
        page = await list_conversations_for_auth(
            self.db,
            (viewer or self.person).auth,
            conversation_type="mail",
            state_evidence=True,
        )
        (item,) = [c for c in page.conversations if c.conversation_id == str(self.id)]
        return item

    async def evidence(self):
        mails = (await self.item()).state_evidence
        if mails is None:
            return None
        names = {str(value): name for name, value in self.ids.items()}
        return [names[mail.message_id] for mail in mails]


def _ask(v=2):
    return {"act": "ask", "choices": CHOICES} | ({"v": v} if v else {})


ANSWER = {"act": "answer", "choice": 2, "question": "ask", "text": "Blue"}
WITHDRAW = {"act": "withdraw", "question": "ask"}
ANSWERED_BY = {"act": "answered_by", "by": "words", "question": "ask"}
RESOLVE, REOPEN = {"act": "resolve"}, {"act": "reopen"}

# Each case: the thread's mail as (name, sender, act), then the names of the
# mails its summary carries. "A" is the agent, "P" its person.
CASES = {
    "no act": ([("first", "A", None)], []),
    "question open": ([("ask", "A", _ask())], ["ask"]),
    "answered by choice": (
        [("ask", "A", _ask()), ("answer", "P", ANSWER)],
        ["ask", "answer"],
    ),
    "the asker cannot answer its own question": (
        [("ask", "A", _ask()), ("answer", "A", ANSWER)],
        ["ask"],
    ),
    "v1 answered in the person's words": (
        [("ask", "A", _ask(0)), ("own", "A", None), ("words", "P", None)],
        ["ask", "words"],
    ),
    "words never close a v2 question": (
        [("ask", "A", _ask()), ("words", "P", None)],
        ["ask"],
    ),
    "v2 answered by the asker's act": (
        [("ask", "A", _ask()), ("words", "P", None), ("said", "A", ANSWERED_BY)],
        ["ask", "words", "said"],
    ),
    "withdrawn": (
        [("ask", "A", _ask()), ("withdraw", "A", WITHDRAW)],
        ["ask", "withdraw"],
    ),
    "dropped by the person's resolve": (
        [("ask", "A", _ask()), ("resolve", "P", RESOLVE)],
        ["ask", "resolve"],
    ),
    "the asker cannot resolve over its open question": (
        [("ask", "A", _ask()), ("resolve", "A", RESOLVE)],
        ["ask"],
    ),
    "resolved with no question": (
        [("first", "A", None), ("resolve", "P", RESOLVE)],
        ["first", "resolve"],
    ),
    "reopened with no question": (
        [("first", "A", None), ("resolve", "P", RESOLVE), ("reopen", "A", REOPEN)],
        [],
    ),
    "answered, then resolved": (
        [("ask", "A", _ask()), ("answer", "P", ANSWER), ("resolve", "A", RESOLVE)],
        ["ask", "answer", "resolve"],
    ),
    "answered, resolved, reopened": (
        [
            ("ask", "A", _ask()),
            ("answer", "P", ANSWER),
            ("resolve", "A", RESOLVE),
            ("reopen", "P", REOPEN),
        ],
        ["ask", "answer"],
    ),
    "a question in a resolved thread is mail": (
        [("first", "A", None), ("resolve", "P", RESOLVE), ("ask", "A", _ask())],
        ["first", "resolve"],
    ),
    "a second question while one is open is mail": (
        [("ask", "A", _ask()), ("again", "A", _ask())],
        ["ask"],
    ),
    "more than the bound": (
        [
            ("ask", "A", _ask()),
            ("words", "P", None),
            ("said", "A", ANSWERED_BY),
            ("resolve", "P", RESOLVE),
        ],
        None,
    ),
}


async def _write(thread, mails):
    for name, sender, act in mails:
        await thread.mail(name, thread.agent if sender == "A" else thread.person, act)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES)
async def test_summary_carries_the_mails_that_hold_the_state(aweb_cloud_db, case):
    mails, expected = CASES[case]
    thread = await _Thread(aweb_cloud_db).open()
    await _write(thread, mails)
    assert await thread.evidence() == expected


@pytest.mark.asyncio
async def test_evidence_is_the_stored_signed_mail_for_both_participants(aweb_cloud_db):
    thread = await _Thread(aweb_cloud_db).open()
    await _write(thread, [("ask", "A", _ask()), ("answer", "P", ANSWER)])
    stored = {
        str(row["message_id"]): (row["signed_payload"], row["signature"])
        for row in await aweb_cloud_db.aweb_db.fetch_all(
            "SELECT message_id, signed_payload, signature FROM {{tables.messages}}"
            " WHERE conversation_id = $1",
            thread.id,
        )
    }
    for viewer in (thread.agent, thread.person):
        mails = (await thread.item(viewer)).state_evidence
        assert [mail.message_id for mail in mails] == [
            str(thread.ids["ask"]),
            str(thread.ids["answer"]),
        ]
        for mail in mails:
            assert (mail.signed_payload, mail.signature) == stored[mail.message_id]
            assert mail.verification_status == "verified"
            assert mail.from_did and mail.created_at


@pytest.mark.asyncio
async def test_a_forged_act_is_never_pointed_at(aweb_cloud_db):
    thread = await _Thread(aweb_cloud_db).open()
    await thread.mail("forged", thread.agent, _ask(), signer=_Party())
    assert await thread.evidence() == []
    await thread.mail("ask", thread.agent, _ask())
    await thread.mail("answer", thread.person, ANSWER, signer=thread.agent)
    assert await thread.evidence() == ["ask"]


@pytest.mark.asyncio
async def test_a_thread_with_unreadable_mail_carries_no_evidence(aweb_cloud_db):
    thread = await _Thread(aweb_cloud_db).open()
    await thread.mail("ask", thread.agent, _ask())
    digest = "sha256:" + "0" * 64
    await store_mail(
        thread.db,
        message=MailStorageInput(
            sender=MailSender(did=thread.person.stable, alias="person"),
            recipient=MailRecipient(did=thread.agent.stable, alias="agent"),
            content=EncryptedMailContent(
                envelope={"v": 2},
                metadata={
                    "encrypted_ciphertext": "c",
                    "encrypted_key_wraps": [],
                    "encrypted_ciphertext_hash": digest,
                    "encrypted_ciphertext_size": 1,
                    "encrypted_key_wraps_hash": digest,
                    "encrypted_inner_header_hash": digest,
                    "encrypted_suite": "suite",
                    "encrypted_signing_key_id": thread.person.did,
                    "signed_envelope_hash": digest,
                },
            ),
            attestation=MailAttestation(),
            priority=MessagePriority.NORMAL,
            conversation_id=thread.id,
        ),
    )
    assert await thread.evidence() is None


@pytest.mark.asyncio
async def test_a_mail_stored_behind_a_later_one_reads_the_thread_again(aweb_cloud_db):
    thread = await _Thread(aweb_cloud_db).open()
    await _write(thread, [("first", "A", None), ("ask", "A", _ask())])
    # The question's writer took its receipt time after the resolve's.
    await aweb_cloud_db.aweb_db.execute(
        "UPDATE {{tables.messages}} SET created_at = created_at + interval '1 hour'"
        " WHERE message_id = $1",
        thread.ids["ask"],
    )
    await thread.mail("resolve", thread.agent, RESOLVE)
    # In the thread's order the resolve comes first, so the question is mail.
    assert await thread.evidence() == ["first", "resolve"]


@pytest.mark.asyncio
async def test_backfill_resumes_and_matches_the_writer(aweb_cloud_db, monkeypatch):
    db = aweb_cloud_db.aweb_db
    threads = []
    for mails in (CASES["answered by choice"], CASES["resolved with no question"]):
        thread = await _Thread(aweb_cloud_db).open()
        await _write(thread, mails[0])
        threads.append((thread, mails[1]))
    pointers = """SELECT conversation_id, state_question_message_id,
                         state_answer_message_id, state_resolve_message_id, state_opaque
                  FROM {{tables.conversations}} ORDER BY conversation_id"""
    written = await db.fetch_all(pointers)
    await db.execute(
        """UPDATE {{tables.conversations}}
           SET state_question_message_id = NULL, state_answer_message_id = NULL,
               state_resolve_message_id = NULL"""
    )
    await db.execute(
        """UPDATE {{tables.mail_thread_state_backfill}}
           SET done = false, conversation_after = NULL"""
    )
    pending = await pending_native_migrations(db)
    assert pending.pending_thread_evidence and not pending.ready
    assert "thread state evidence" in pending.message

    # Stop after the first batch of one thread: the next run goes on from it.
    monkeypatch.setattr(backfill, "BATCH_SIZE", 1)
    rebuild, calls = backfill.rebuild_thread_evidence, []

    async def interrupted(tx, conversation_id):
        if calls:
            raise RuntimeError("stopped")
        calls.append(conversation_id)
        await rebuild(tx, conversation_id)

    with monkeypatch.context() as stop:
        stop.setattr(backfill, "rebuild_thread_evidence", interrupted)
        with pytest.raises(RuntimeError, match="stopped"):
            await backfill.backfill_thread_evidence(db)
    progress = await db.fetch_one(
        "SELECT conversation_after, done FROM {{tables.mail_thread_state_backfill}}"
    )
    assert (progress["conversation_after"], progress["done"]) == (calls[0], False)

    await apply_native_migrations(db)
    assert (await pending_native_migrations(db)).ready
    assert await db.fetch_all(pointers) == written
    for thread, expected in threads:
        assert await thread.evidence() == expected


class _Rollback(Exception):
    pass


@pytest.mark.asyncio
async def test_pointers_match_the_public_vector(aweb_cloud_db):
    """Store each vector thread's signed mail and compare what its summary carries."""
    vector = json.loads((_VECTORS / "thread-state-evidence-v1.json").read_text())
    assert vector["source"] == "thread-act-v2.json"
    source = json.loads((_VECTORS / "thread-act-v2.json").read_text())
    mails = {mail["name"]: mail for mail in source["messages"]}
    threads = {thread["name"]: thread for thread in source["threads"]}
    agent, person = source["agent"], source["person"]
    viewer = MessagingAuth(
        did_key=person["did"], did_aw=person["stable_id"], address=None
    )
    assert [case["thread"] for case in vector["threads"]] == list(threads)
    carried = {}
    for case in vector["threads"]:
        try:
            async with aweb_cloud_db.aweb_db.transaction() as tx:
                db = TransactionInfra(None, tx)
                stored = set()
                for entry in threads[case["thread"]]["mail"]:
                    mail = mails[entry["message"]]
                    if mail["name"] in stored:
                        continue  # the server repeats a mail; it stores it once
                    if not stored:
                        await create_conversation(
                            db,
                            conversation_type="mail",
                            conversation_id=mail["conversation_id"],
                            created_by_did=agent["stable_id"],
                            initiator=ConversationParticipant(
                                did=agent["stable_id"],
                                alias="agent",
                                transport_hint="local",
                            ),
                            recipients=[
                                ConversationParticipant(
                                    did=person["stable_id"],
                                    alias="person",
                                    transport_hint="local",
                                )
                            ],
                        )
                    stored.add(mail["name"])
                    await store_mail(
                        db,
                        message=MailStorageInput(
                            sender=MailSender(
                                did=source[mail["from"]]["stable_id"], alias="sender"
                            ),
                            recipient=MailRecipient(
                                did=source[mail["to"]]["stable_id"], alias="recipient"
                            ),
                            content=PlaintextMailContent(
                                subject="Colour", body=mail["body"]
                            ),
                            attestation=MailAttestation(
                                signature=mail["signature"],
                                signed_payload=mail["signed_payload"],
                            ),
                            priority=MessagePriority.NORMAL,
                            message_id=UUID(mail["message_id"]),
                            conversation_id=mail["conversation_id"],
                        ),
                    )
                page = await list_conversations_for_auth(
                    db, viewer, conversation_type="mail", state_evidence=True
                )
                (item,) = page.conversations
                names = {mail["message_id"]: name for name, mail in mails.items()}
                carried[case["thread"]] = (
                    None
                    if item.state_evidence is None
                    else [names[mail.message_id] for mail in item.state_evidence]
                )
                raise _Rollback
        except _Rollback:
            pass
    assert carried == {case["thread"]: case["evidence"] for case in vector["threads"]}
