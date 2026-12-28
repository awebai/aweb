"""Which mails hold a thread's state, kept per conversation as mail is stored.

A thread's state is each participant's to decide, from signed mail alone
(docs/mail-and-chat.md, "Questions in a thread"). The server decides
nothing: it points at the mails a participant needs for that, so that the
conversation summary can carry their stored signed bytes and one read tells
a list of threads. The pointers are the thread's current question, the mail
that closed it and the resolve that holds. They are chosen by the rules of
that section read from the typed fields of each stored signed payload; a
mail's body is never parsed. A participant verifies every pointed mail and
works the state out again, so a wrong pointer can only leave it unknown.
"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from awid.signing import VerifyResult, canonical_json_bytes, verify_signature

from aweb.messaging.kinds import ContentMode
from aweb.messaging.thread_lines import (
    FACTS,
    newest_facts,
    record_thread_line,
    thread_person,
)

_MAX_CHOICES = 5
_MAX_CHOICE_CHARACTERS = 200
# An ask of several questions (v3), and the words that answer one of them.
_QUESTIONS = range(2, 6)
_MAX_QUESTION_CHARACTERS = 500
_MAX_WORDS_CHARACTERS = 4000
_MAIL_COLUMNS = (
    "message_id, conversation_id, created_at, content_mode, signature, signed_payload,"
    " from_did, thread_line_key"
)
_PAGE = 500
MAX_EVIDENCE = 3


@dataclass(frozen=True)
class _Party:
    """A participant as a signature names them: a stable ID outlives a key."""

    did: str
    stable_id: str

    @property
    def id(self) -> str:
        return self.stable_id or self.did

    def same(self, other: _Party) -> bool:
        if self.stable_id or other.stable_id:
            return self.stable_id == other.stable_id
        return bool(self.did) and self.did == other.did


@dataclass(frozen=True)
class _Mail:
    message_id: UUID
    position: tuple[datetime, UUID]
    sender: _Party
    recipient: _Party
    act: dict[str, Any] | None


@dataclass(frozen=True)
class _Question:
    """A counted ask: who asked whom, and what the answer may be."""

    message_id: UUID
    position: tuple[datetime, UUID]
    asker: _Party
    person: _Party
    # The choices of each of its questions: one before v3, two to five in it.
    choices: list[list[str]]
    # The version: 1 is signed with none. Words close only a question of v1.
    v: int


@dataclass
class _Pointers:
    question: _Question | None = None
    answer: UUID | None = None
    resolve: UUID | None = None
    # The thread holds an encrypted mail, set with that mail and never cleared.
    # The conversation read and the draft route answer `encrypted` from it.
    opaque: bool = False


def _question(mail: _Mail | None) -> _Question | None:
    if mail is None or mail.act is None or mail.act["act"] != "ask":
        return None
    act = mail.act
    return _Question(
        message_id=mail.message_id,
        position=mail.position,
        asker=mail.sender,
        person=mail.recipient,
        choices=[question["choices"] for question in act.get("questions", [act])],
        v=act.get("v", 1),
    )


def _line(value: Any, limit: int = _MAX_CHOICE_CHARACTERS) -> bool:
    return (
        isinstance(value, str)
        and value != ""
        and value == value.strip()
        and len(value) <= limit
        and value.isprintable()
    )


def _choices(value: Any) -> bool:
    return (
        isinstance(value, list)
        and 1 <= len(value) <= _MAX_CHOICES
        and all(_line(choice) for choice in value)
        and len(set(value)) == len(value)
    )


def _several_questions(value: Any) -> bool:
    return (
        isinstance(value, list)
        and len(value) in _QUESTIONS
        and all(
            isinstance(question, dict)
            and set(question) == {"choices", "text"}
            and _line(question["text"], _MAX_QUESTION_CHARACTERS)
            and _choices(question["choices"])
            for question in value
        )
    )


def _picked(value: dict[str, Any]) -> bool:
    """A choice by its number, with that choice's words."""
    return (
        type(value["choice"]) is int
        and 1 <= value["choice"] <= _MAX_CHOICES
        and _line(value["text"])
    )


def _own_words(value: Any) -> bool:
    return (
        isinstance(value, str)
        and value != ""
        and value == value.strip()
        and len(value) <= _MAX_WORDS_CHARACTERS
        and not any(
            unicodedata.category(character) in ("Cc", "Cs") and character not in "\n\t"
            for character in value
        )
    )


def _several_answers(value: Any) -> bool:
    return (
        isinstance(value, list)
        and len(value) in _QUESTIONS
        and all(
            isinstance(answer, dict)
            and (
                (set(answer) == {"choice", "text"} and _picked(answer))
                or (set(answer) == {"text"} and _own_words(answer["text"]))
            )
            for answer in value
        )
    )


def _reference(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def valid_thread_act(value: Any) -> dict[str, Any] | None:
    """The act, when it is one of the forms a client signs; else the mail is words."""
    if not isinstance(value, dict):
        return None
    names = set(value)
    act = value.get("act")
    if act == "ask":
        version = value.get("v", 2)
        valid = type(version) is int and (
            (names | {"v"} == {"act", "choices", "v"} and version == 2)
            and _choices(value["choices"])
            or (names == {"act", "questions", "v"} and version == 3)
            and _several_questions(value["questions"])
        )
    elif act == "answer":
        valid = _reference(value.get("question")) and (
            (names == {"act", "question", "choice", "text"} and _picked(value))
            or (
                names == {"act", "answers", "question"}
                and _several_answers(value["answers"])
            )
        )
    elif act == "answered_by":
        valid = (
            names == {"act", "question", "by"}
            and _reference(value["question"])
            and _reference(value["by"])
        )
    elif act == "withdraw":
        valid = names == {"act", "question"} and _reference(value["question"])
    else:
        valid = act in ("resolve", "reopen", "update") and names == {"act"}
    return value if valid else None


def signed_fields(row) -> dict[str, Any] | None:
    """The fields of a plain mail's canonical payload, when its own signature covers this row."""
    payload, signature = row["signed_payload"], row["signature"]
    if row["content_mode"] != ContentMode.PLAINTEXT or not payload or not signature:
        return None
    try:
        fields = json.loads(payload)
        if not isinstance(fields, dict) or canonical_json_bytes(
            fields
        ) != payload.encode("utf-8"):
            return None
    except (ValueError, RecursionError):
        return None
    from_did = fields.get("from_did")
    if (
        fields.get("type") != "mail"
        or fields.get("message_id") != str(row["message_id"])
        or fields.get("conversation_id") != str(row["conversation_id"])
        or not isinstance(from_did, str)
        or verify_signature(from_did, payload.encode("utf-8"), signature)
        != VerifyResult.VERIFIED
    ):
        return None
    return fields


def _act_of(fields: dict[str, Any] | None) -> dict[str, Any] | None:
    # A mail that also carries thread_line carries neither.
    if fields is None or "thread_line" in fields:
        return None
    return valid_thread_act(fields.get("thread_act"))


def thread_facts_of(
    row, fields: dict[str, Any] | None, person: str | None
) -> dict[str, str | None]:
    """The facts of a stored plain mail (thread_lines.newest_facts)."""
    return newest_facts(
        person=person,
        sender_did=row["from_did"],
        quiet=row["thread_line_key"] is not None,
        fields=fields,
        act=_act_of(fields),
    )


def _signed_mail(row, fields: dict[str, Any] | None) -> _Mail | None:
    """The typed fields of a plain mail whose own signature covers this row."""
    if fields is None:
        return None

    def text(name: str) -> str:
        value = fields.get(name)
        return value if isinstance(value, str) else ""

    act = _act_of(fields)
    return _Mail(
        message_id=row["message_id"],
        position=(row["created_at"], row["message_id"]),
        sender=_Party(text("from_did"), text("from_stable_id")),
        recipient=_Party(text("to_did"), text("to_stable_id")),
        # An update is ordinary mail to a thread's state, as its readers take it.
        act=None if act == {"act": "update"} else act,
    )


async def _mail_by_id(db, conversation_id: UUID, message_id: Any) -> _Mail | None:
    try:
        key = message_id if isinstance(message_id, UUID) else UUID(message_id)
    except (ValueError, TypeError, AttributeError):
        return None
    row = await db.fetch_one(
        f"""
        SELECT {_MAIL_COLUMNS} FROM {{{{tables.messages}}}}
        WHERE message_id = $1 AND conversation_id = $2
        """,
        key,
        conversation_id,
    )
    return _signed_mail(row, signed_fields(row)) if row else None


def _words_to_asker(mail: _Mail, question: _Question) -> bool:
    """A plain mail the person asked signed to the one who asked."""
    return (
        mail.act is None
        and mail.sender.id == question.person.stable_id
        and mail.recipient.id == question.asker.id
    )


def _answers(act: dict[str, Any], question: _Question) -> bool:
    """An answer in the form of the question's version, to each of its questions."""
    if ("answers" in act) != (question.v == 3):
        return False
    answers = act.get("answers", [act])
    return len(answers) == len(question.choices) and all(
        "choice" not in answer
        or (
            answer["choice"] <= len(choices)
            and choices[answer["choice"] - 1] == answer["text"]
        )
        for answer, choices in zip(answers, question.choices, strict=True)
    )


async def _apply(db, conversation_id: UUID, state: _Pointers, mail: _Mail) -> bool:
    """Move the pointers for one mail, in the thread's order; say whether they moved."""
    act = mail.act
    open_question = state.question if state.answer is None else None
    if act is None:
        # The person's own words close a v1 question asked of them.
        if (
            open_question is None
            or open_question.v != 1
            or not _words_to_asker(mail, open_question)
        ):
            return False
        state.answer = mail.message_id
        return True
    kind = act["act"]
    if kind == "ask":
        question = _question(mail)
        if (
            question is None
            or open_question is not None
            or state.resolve is not None
            or not question.person.stable_id
            or question.person.same(question.asker)
        ):
            return False
        state.question, state.answer = question, None
        return True
    if kind in ("resolve", "reopen"):
        return await _apply_resolution(db, conversation_id, state, mail, open_question)
    if open_question is None or act["question"] != str(open_question.message_id):
        return False
    if kind == "answer":
        counts = open_question.person.same(mail.sender) and _answers(act, open_question)
    elif kind == "withdraw":
        counts = open_question.asker.same(mail.sender)
    else:
        # answered_by: the asker names the person's words that answer its question.
        words = await _mail_by_id(db, conversation_id, act["by"])
        counts = (
            open_question.v != 1
            and open_question.asker.same(mail.sender)
            and open_question.person.same(mail.recipient)
            and words is not None
            and open_question.position < words.position < mail.position
            and _words_to_asker(words, open_question)
        )
    if counts:
        state.answer = mail.message_id
    return counts


async def _apply_resolution(
    db,
    conversation_id: UUID,
    state: _Pointers,
    mail: _Mail,
    open_question: _Question | None,
) -> bool:
    resolves = mail.act is not None and mail.act["act"] == "resolve"
    # The person asked may resolve over their open question: that drops it.
    drops = (
        open_question is not None
        and resolves
        and open_question.person.same(mail.sender)
        and open_question.asker.same(mail.recipient)
    )
    if (open_question is not None and not drops) or resolves == (
        state.resolve is not None
    ):
        return False
    if state.question is not None:
        if mail.sender.id not in (state.question.asker.id, state.question.person.id):
            return False
    else:
        # Before any question the parties are the thread's two participants.
        rows = await db.fetch_all(
            """
            SELECT did FROM {{tables.conversation_participants}}
            WHERE conversation_id = $1
            """,
            conversation_id,
        )
        if (
            len(rows) != 2
            or mail.sender.id == mail.recipient.id
            or {mail.sender.id, mail.recipient.id} != {row["did"] for row in rows}
        ):
            return False
    state.resolve = mail.message_id if resolves else None
    if drops:
        state.answer = mail.message_id
    return True


async def _write(db, conversation_id: UUID, state: _Pointers) -> None:
    await db.execute(
        """
        UPDATE {{tables.conversations}}
        SET state_question_message_id = $2, state_answer_message_id = $3,
            state_resolve_message_id = $4, state_opaque = $5
        WHERE conversation_id = $1
          AND (state_question_message_id, state_answer_message_id,
               state_resolve_message_id, state_opaque)
              IS DISTINCT FROM ($2::uuid, $3::uuid, $4::uuid, $5::boolean)
        """,
        conversation_id,
        state.question.message_id if state.question else None,
        state.answer,
        state.resolve,
        state.opaque,
    )


async def rebuild_thread_evidence(db, conversation_id: UUID) -> None:
    """Choose the pointers again from the thread's whole mail, in its order."""
    state = _Pointers()
    person = await thread_person(db, conversation_id)
    newest: dict[str, tuple[Any, str | None]] = {}
    after: tuple[datetime, UUID] | None = None
    while True:
        rows = await db.fetch_all(
            f"""
            SELECT {_MAIL_COLUMNS} FROM {{{{tables.messages}}}}
            WHERE conversation_id = $1
              AND ($2::timestamptz IS NULL OR (created_at, message_id) > ($2, $3))
            ORDER BY created_at, message_id LIMIT $4
            """,
            conversation_id,
            after[0] if after else None,
            after[1] if after else None,
            _PAGE,
        )
        for row in rows:
            if row["content_mode"] != ContentMode.PLAINTEXT:
                state.opaque = True
                continue
            fields = signed_fields(row)
            for key, detail in thread_facts_of(row, fields, person).items():
                newest[key] = row, detail
            if mail := _signed_mail(row, fields):
                await _apply(db, conversation_id, state, mail)
        if len(rows) < _PAGE:
            break
        after = (rows[-1]["created_at"], rows[-1]["message_id"])
    # An act that this version knows, and an older one did not, changes them.
    await db.execute(
        """
        DELETE FROM {{tables.conversation_thread_lines}}
        WHERE conversation_id = $1 AND key = ANY($2::text[])
        """,
        conversation_id,
        list(FACTS),
    )
    for key, (row, detail) in newest.items():
        await record_thread_line(
            db,
            conversation_id=conversation_id,
            key=key,
            message_id=row["message_id"],
            created_at=row["created_at"],
            detail=detail,
        )
    await _write(db, conversation_id, state)


async def record_thread_evidence(db, row) -> None:
    """Move a mail thread's pointers for the mail just stored, in its transaction."""
    conversation_id = row["conversation_id"]
    if conversation_id is None:
        return
    # The summary trigger took this lock at the insert: it orders the writers.
    stored = await db.fetch_one(
        """
        SELECT state_question_message_id, state_answer_message_id,
               state_resolve_message_id, state_opaque
        FROM {{tables.conversations}}
        WHERE conversation_id = $1 AND conversation_type = 'mail'
        FOR NO KEY UPDATE
        """,
        conversation_id,
    )
    if stored is None:
        return
    if row["content_mode"] != ContentMode.PLAINTEXT:
        if not stored["state_opaque"]:
            await db.execute(
                """
                UPDATE {{tables.conversations}} SET state_opaque = true
                WHERE conversation_id = $1
                """,
                conversation_id,
            )
        return
    fields = signed_fields(row)
    person = await thread_person(db, conversation_id)
    for key, detail in thread_facts_of(row, fields, person).items():
        await record_thread_line(
            db,
            conversation_id=conversation_id,
            key=key,
            message_id=row["message_id"],
            created_at=row["created_at"],
            detail=detail,
        )
    mail = _signed_mail(row, fields)
    open_question = (
        stored["state_question_message_id"] is not None
        and stored["state_answer_message_id"] is None
    )
    if mail is None or (mail.act is None and not open_question):
        return
    # A writer that took its time before this one may store behind it: the
    # thread's order is by receipt time, so read the whole thread again.
    if await db.fetch_value(
        """
        SELECT EXISTS (
            SELECT 1 FROM {{tables.messages}}
            WHERE conversation_id = $1 AND (created_at, message_id) > ($2, $3)
        )
        """,
        conversation_id,
        *mail.position,
    ):
        await rebuild_thread_evidence(db, conversation_id)
        return
    state = _Pointers(
        answer=stored["state_answer_message_id"],
        resolve=stored["state_resolve_message_id"],
        opaque=stored["state_opaque"],
    )
    if stored["state_question_message_id"] is not None:
        state.question = _question(
            await _mail_by_id(db, conversation_id, stored["state_question_message_id"])
        )
        if state.question is None:
            await rebuild_thread_evidence(db, conversation_id)
            return
    if await _apply(db, conversation_id, state, mail):
        await _write(db, conversation_id, state)


async def thread_state_evidence(db, threads) -> dict[UUID, list[Any] | None]:
    """The stored rows of each thread's pointed mails, in the thread's order.

    threads are conversation rows with their pointers and first_message_id.
    A thread whose mail the server cannot read has None: its participant
    reads the thread. A thread with no act has an empty list.
    """
    wanted: dict[UUID, set[UUID]] = {}
    for thread in threads:
        if thread["state_opaque"]:
            continue
        ids = {
            thread[name]
            for name in (
                "state_question_message_id",
                "state_answer_message_id",
                "state_resolve_message_id",
            )
            if thread[name] is not None
        }
        # Before any question, a resolve stands on the pair that the
        # thread's ordinary mail names: its first mail shows it.
        if ids and thread["state_question_message_id"] is None:
            ids.add(thread["first_message_id"])
        wanted[thread["row_id"]] = ids
    found: dict[UUID, dict[UUID, Any]] = {thread: {} for thread in wanted}

    async def read(pairs: set[tuple[UUID, UUID]]) -> list[Any]:
        if not pairs:
            return []
        rows = await db.fetch_all(
            """
            SELECT m.team_id, m.message_id, m.from_agent_id, m.from_alias, m.from_address,
                   m.to_alias, m.subject, m.body, m.priority, m.read_at, m.created_at,
                   m.from_did, m.to_did, m.signature, m.signed_payload, m.id_chain,
                   m.conversation_id, m.content_mode, m.message_version, m.encrypted_envelope
            FROM {{tables.messages}} m
            WHERE m.message_id = ANY($1::uuid[]) AND m.conversation_id = ANY($2::uuid[])
            """,
            [message for _, message in pairs],
            list({thread for thread, _ in pairs}),
        )
        rows = [r for r in rows if (r["conversation_id"], r["message_id"]) in pairs]
        for row in rows:
            found[row["conversation_id"]][row["message_id"]] = row
        return rows

    pointed = await read(
        {(thread, item) for thread, ids in wanted.items() for item in ids}
    )
    # An answered_by act stands on the person's words that it names.
    named: set[tuple[UUID, UUID]] = set()
    for row in pointed:
        mail = _signed_mail(row, signed_fields(row))
        if mail and mail.act and mail.act["act"] == "answered_by":
            try:
                named.add((row["conversation_id"], UUID(mail.act["by"])))
            except ValueError:
                continue
    await read(named)
    evidence: dict[UUID, list[Any] | None] = {}
    for thread in threads:
        rows = found.get(thread["row_id"])
        # More than the bound: the participant reads the thread instead.
        evidence[thread["row_id"]] = (
            None
            if rows is None or len(rows) > MAX_EVIDENCE
            else sorted(
                rows.values(), key=lambda row: (row["created_at"], row["message_id"])
            )
        )
    return evidence
