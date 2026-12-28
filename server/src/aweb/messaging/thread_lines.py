"""The typed thread_line field of a mail, and when the service counts it as quiet.

A thread line states one fact of a thread beside the mail's body
(docs/mail-and-chat.md, "Thread lines"). The service never reads the body:
it reads the signed field. A line from the thread's agent to its person, or
the person's rename, is a quiet line: it does not enter unread, it is not
the thread's last line and it wakes nobody. The reader checks the same rule
again and shows any line that fails it as an ordinary message, so the
service can only change a count that the reader can recheck.
"""

from __future__ import annotations

import re
from typing import Any
from uuid import UUID

from aweb.human_kind import human_predicate_sql

_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_STATES = {"working", "waiting", "idle"}  # and "read", a receipt (below)
_TITLE, _TEXT = 60, 120

# The keys whose newest line holds: the service keeps a pointer to each.
# starting and thinking are quiet only.
POINTED_KEYS = (
    "parent",
    "state",
    "title",
    "moved",
    "dropped",
    "task",
    "agent",
    "points",
    "view",
)
KEYS = (*POINTED_KEYS, "starting", "thinking")

# The facts of a thread of a person and an agent whose newest mail the service
# points at beside the lines (docs/mail-and-chat.md, "What waits in a thread").
FROM_PERSON, TURN_END, READ_RECEIPT = "from_person", "turn_end", "read_receipt"
UNKNOWN_ACT = "unknown_act"
FACTS = (FROM_PERSON, TURN_END, READ_RECEIPT, UNKNOWN_ACT)
# The acts of an agent that end no turn.
_TURN_GOES_ON = {"answered_by", "withdraw", "reopen", "update"}


def _text(value: Any, limit: int) -> bool:
    return (
        isinstance(value, str)
        and value != ""
        and value == value.strip()
        and len(value) <= limit
        and not any(
            ord(c) < 0x20 or 0x7F <= ord(c) < 0xA0 or c in "\u2028\u2029" for c in value
        )
    )


def _uuid(value: Any) -> bool:
    return isinstance(value, str) and _UUID.fullmatch(value) is not None


def _slug(value: Any) -> bool:
    return isinstance(value, str) and _SLUG.fullmatch(value) is not None


def _on(value: Any) -> bool:
    if not isinstance(value, str) or ":" not in value:
        return False
    kind, name = value.split(":", 1)
    if kind == "thread":
        return _uuid(name)
    if kind == "agent":
        return _slug(name)
    return kind == "task" and _slug(name) and name != "none"


def thread_line_key(fields: dict[str, Any]) -> str | None:
    """The key of the line a canonical signed payload carries, or None.

    None: no field, a key this service does not know, a line that says more
    or less than its grammar, or a mail that also carries thread_act.
    """
    line = fields.get("thread_line")
    if not isinstance(line, dict) or "thread_act" in fields:
        return None
    key, names = line.get("key"), set(line)
    value = line.get("value")
    if key in ("points", "view"):
        valid = names == {"key"}
    elif key == "parent":
        valid = names == {"key", "value"} and (value is None or _uuid(value))
    elif key == "state" and value == "read":
        # The stream bridge's receipt for one message: it names the message
        # and says nothing more.
        valid = names == {"key", "value", "answers"} and _uuid(line["answers"])
    elif key == "state":
        valid = (
            "value" in names
            and names <= {"key", "value", "note", "on"}
            and value in _STATES
            and ("note" not in names or _text(line["note"], _TEXT))
            and ("on" not in names or (value == "waiting" and _on(line["on"])))
        )
    elif key == "starting":
        valid = (
            names == {"key", "value", "agent"}
            and _text(value, _TITLE)
            and _slug(line["agent"])
        )
    elif key == "agent":
        valid = (
            names in ({"key", "value", "agent"}, {"key", "value", "agent", "task"})
            and _text(value, _TITLE)
            and _slug(line["agent"])
            and (
                "task" not in names or (_slug(line["task"]) and line["task"] != "none")
            )
        )
    elif key in KEYS:
        valid = names == {"key", "value"} and (
            _text(value, _TITLE)
            if key == "title"
            else _uuid(value)
            if key == "moved"
            else _slug(value)
            if key == "task"
            else _text(value, _TEXT)
        )
    else:
        valid = False
    return key if valid else None


def line_words(line: dict[str, Any]) -> str:
    """The words a mail's body begins with to say this line, as its sender writes it.

    docs/mail-and-chat.md, "Thread lines"; the aweb client's BodyLine.
    """
    key, value = line["key"], line.get("value")
    if key in ("points", "view"):
        return f"{key}:"
    if key == "parent" and value is None:
        return "parent: none"
    if key in ("starting", "agent"):
        words = f"{key}: {line['agent']} | {value}"
        return words + (f"\ntask: {line['task']}" if "task" in line else "")
    words = f"{key}: {value}"
    if "note" in line:
        words += f" {line['note']}"
    return words + (f"\non: {line['on']}" if "on" in line else "")


def line_begins(line: dict[str, Any], body: str) -> bool:
    """Whether body begins with the line's words; points may go on beside them."""
    words = line_words(line)
    rest = body.removeprefix(words)
    return body.startswith(words) and (
        rest == "" or rest[0] == "\n" or (line["key"] == "points" and rest[0] == " ")
    )


async def quiet_line_key(
    db,
    *,
    fields: dict[str, Any] | None,
    conversation_id: UUID | None,
    sender_did: str,
    recipient_did: str,
) -> str | None:
    """The line's key when the service counts the mail as quiet, else None.

    fields are the payload of a plain mail whose own signature verified
    (thread_evidence.signed_fields). The rule of docs/mail-and-chat.md,
    "Thread lines": the conversation has exactly two native participants,
    the sender and the recipient; the sender is an agent and the recipient a
    person, or, for a title only, the other way round. Kind is read from the
    participants' current local identities; one that cannot be read is no
    agent and no person, and the mail is ordinary.
    """
    if fields is None or conversation_id is None:
        return None
    key = thread_line_key(fields)
    if key is None:
        return None
    if (fields.get("from_stable_id") or fields.get("from_did")) != sender_did:
        return None
    participants = await db.fetch_all(
        f"""
        SELECT cp.did,
               BOOL_OR({human_predicate_sql("a")}) AS human,
               BOOL_OR(a.agent_id IS NOT NULL AND NOT {human_predicate_sql("a")}) AS agent
        FROM {{{{tables.conversation_participants}}}} cp
        LEFT JOIN {{{{tables.agents}}}} a
          ON a.deleted_at IS NULL AND (a.did_aw = cp.did OR a.did_key = cp.did)
        WHERE cp.conversation_id = $1
        GROUP BY cp.did
        """,
        conversation_id,
    )
    kinds = {row["did"]: row for row in participants}
    if set(kinds) != {sender_did, recipient_did} or sender_did == recipient_did:
        return None
    sender, recipient = kinds[sender_did], kinds[recipient_did]
    if sender["agent"] and not sender["human"] and recipient["human"]:
        return key
    if key == "title" and sender["human"] and recipient["agent"]:
        return key
    return None


def holds(fields: dict[str, Any]) -> bool:
    """Whether a quiet line's newest one holds for its key.

    A read state is a receipt for one message, no state of the thread: it
    is quiet, and never the line that the service points at for state.
    """
    line = fields.get("thread_line") or {}
    if line.get("key") == "state" and line.get("value") == "read":
        return False
    return line.get("key") in POINTED_KEYS


async def thread_person(db, conversation_id: UUID) -> str | None:
    """The one person of a thread of two participants, by their stored DID."""
    rows = await db.fetch_all(
        f"""
        SELECT cp.did,
               COALESCE(BOOL_OR({human_predicate_sql("a")}), false) AS human
        FROM {{{{tables.conversation_participants}}}} cp
        LEFT JOIN {{{{tables.agents}}}} a
          ON a.deleted_at IS NULL AND (a.did_aw = cp.did OR a.did_key = cp.did)
        WHERE cp.conversation_id = $1
        GROUP BY cp.did
        """,
        conversation_id,
    )
    people = [row["did"] for row in rows if row["human"]]
    return people[0] if len(rows) == 2 and len(people) == 1 else None


def newest_facts(
    *,
    person: str | None,
    sender_did: str,
    quiet: bool,
    fields: dict[str, Any] | None,
    act: dict[str, Any] | None,
) -> dict[str, str | None]:
    """The facts that a plain mail is the newest of, when no later one is.

    Each has its detail: the act of the person's mail, or the message that a
    receipt answers. fields are the payload whose signature verified, or None,
    and act the thread act in it that this service knows. Without a signature
    the person's mail still counts, so that nothing of theirs is missed, and
    the other's does not: it would say that nothing waits.
    """
    facts: dict[str, str | None] = {}
    fields = fields or {}
    unknown = "thread_act" in fields and act is None
    if unknown:
        facts[UNKNOWN_ACT] = None
    if person is None:
        return facts
    line = fields.get("thread_line")
    if quiet:
        if line == {"key": "state", "value": "read", "answers": line.get("answers")}:
            facts[READ_RECEIPT] = line["answers"]
    elif sender_did == person:
        facts[FROM_PERSON] = act["act"] if act else None
    elif fields and not unknown and (act or {}).get("act") not in _TURN_GOES_ON:
        facts[TURN_END] = None
    return facts


async def record_thread_line(
    db, *, conversation_id, key, message_id, created_at, detail=None
):
    """Point at this mail when it is its key's newest in the thread.

    A key is a line's (the caller checks holds() first) or a fact's.
    """
    await db.execute(
        """
        INSERT INTO {{tables.conversation_thread_lines}}
            (conversation_id, key, message_id, created_at, detail)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (conversation_id, key) DO UPDATE
        SET message_id = EXCLUDED.message_id, created_at = EXCLUDED.created_at,
            detail = EXCLUDED.detail
        WHERE (EXCLUDED.created_at, EXCLUDED.message_id)
              > ({{tables.conversation_thread_lines}}.created_at,
                 {{tables.conversation_thread_lines}}.message_id)
        """,
        conversation_id,
        key,
        message_id,
        created_at,
        detail,
    )


async def thread_line_rows(db, threads) -> dict[UUID, list[Any]]:
    """The stored rows of each thread's pointed lines, in the thread's order.

    threads are page rows with their thread_line_ids; nothing is read when
    no thread has a line.
    """
    found: dict[UUID, list[Any]] = {thread["row_id"]: [] for thread in threads}
    ids = [line for thread in threads for line in thread["thread_line_ids"] or []]
    if not ids:
        return found
    rows = await db.fetch_all(
        """
        SELECT m.team_id, m.message_id, m.from_agent_id, m.from_alias, m.from_address,
               m.to_alias, m.subject, m.body, m.priority, m.read_at, m.created_at,
               m.from_did, m.to_did, m.signature, m.signed_payload, m.id_chain,
               m.conversation_id, m.content_mode, m.message_version, m.encrypted_envelope
        FROM {{tables.messages}} m
        WHERE m.message_id = ANY($1::uuid[]) AND m.conversation_id = ANY($2::uuid[])
        ORDER BY m.created_at, m.message_id
        """,
        ids,
        list(found),
    )
    for row in rows:
        found[row["conversation_id"]].append(row)
    return found


async def thread_facts(db, threads) -> dict[UUID, dict[str, Any]]:
    """Each thread's newest mail of each fact: message_id, created_at, detail."""
    found: dict[UUID, dict[str, Any]] = {thread["row_id"]: {} for thread in threads}
    if not found:
        return found
    rows = await db.fetch_all(
        """
        SELECT conversation_id, key, message_id, created_at, detail
        FROM {{tables.conversation_thread_lines}}
        WHERE conversation_id = ANY($1::uuid[]) AND key = ANY($2::text[])
        """,
        list(found),
        list(FACTS),
    )
    for row in rows:
        found[row["conversation_id"]][row["key"]] = row
    return found
