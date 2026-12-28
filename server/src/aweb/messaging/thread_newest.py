"""What waits in a thread of a person and an agent, told without its mail.

docs/mail-and-chat.md, "What waits in a thread". As mail is stored, the
service keeps the newest mail of each fact for each sender. Who the person is
gets decided when a thread is read. Whatever the service cannot tell for sure
makes the thread one to read whole: no reader may learn that nothing waits
from a service that does not know.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from aweb.human_kind import human_predicate_sql
from aweb.messaging.thread_lines import KEYS, thread_line_key

MESSAGE, TURN_END, READ_RECEIPT = "message", "turn_end", "read_receipt"
# Of the thread, with no sender: a mail with an act that this service does not
# know, and the last mail that it read for all of these.
UNKNOWN, LAST_READ = "unknown", "last_read"
# The acts that end no turn.
_TURN_GOES_ON = {"answered_by", "withdraw", "reopen", "update"}
# A line that a client before the typed field wrote into the body alone.
_OLD_LINE = re.compile(rf"\s*(?:{'|'.join(KEYS)}):")


def facts_of(
    sender_did: str, fields: Mapping[str, Any] | None, act: Mapping[str, Any] | None
) -> dict[tuple[str, str], str | None]:
    """The (fact, sender) that a mail is the newest of, each with its detail.

    fields are the signed payload of a plain mail whose signature verified,
    else None, and act the thread act in it that this service knows.
    """
    # In doubt it is a message, for the person's sake, and never a turn's end.
    message: dict[tuple[str, str], str | None] = {
        (MESSAGE, sender_did): act["act"] if act else None
    }
    if fields is None:
        return message
    if "thread_line" in fields:
        key, line = thread_line_key(dict(fields)), fields["thread_line"]
        if key == "state" and line["value"] == "read":
            return {(READ_RECEIPT, sender_did): line["answers"]}
        return {} if key == "title" else message
    if "thread_act" in fields and act is None:
        return {**message, (UNKNOWN, ""): None}
    if act is None and _OLD_LINE.match(str(fields.get("body") or "")):
        return message
    if act is None or act["act"] not in _TURN_GOES_ON:
        return {**message, (TURN_END, sender_did): None}
    return message


async def record_newest(db, conversation_id: UUID, row, facts) -> None:
    """Point at this mail for each fact that no later mail has."""
    for (fact, sender_did), detail in facts.items():
        await db.execute(
            """
            INSERT INTO {{tables.conversation_newest_mail}} AS newest
                (conversation_id, fact, sender_did, message_id, created_at, detail)
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (conversation_id, fact, sender_did) DO UPDATE
            SET message_id = EXCLUDED.message_id, created_at = EXCLUDED.created_at,
                detail = EXCLUDED.detail
            WHERE (EXCLUDED.created_at, EXCLUDED.message_id)
                  > (newest.created_at, newest.message_id)
            """,
            conversation_id,
            fact,
            sender_did,
            row["message_id"],
            row["created_at"],
            detail,
        )


async def replace_newest(db, conversation_id: UUID, newest) -> None:
    """The facts of a thread that was read whole, in the place of the old ones."""
    await db.execute(
        "DELETE FROM {{tables.conversation_newest_mail}} WHERE conversation_id = $1",
        conversation_id,
    )
    for fact, (row, detail) in newest.items():
        await record_newest(db, conversation_id, row, {fact: detail})


async def last_read(db, conversation_id: UUID) -> UUID | None:
    return await db.fetch_value(
        """
        SELECT message_id FROM {{tables.conversation_newest_mail}}
        WHERE conversation_id = $1 AND fact = $2
        """,
        conversation_id,
        LAST_READ,
    )


@dataclass(frozen=True)
class Waiting:
    """The rows of a thread's newest mail, or that its reader reads the thread."""

    from_person: Any = None
    turn_end: Any = None
    read_receipt: Any = None
    read_whole: bool = False


def _waiting(thread, participants, facts) -> Waiting:
    people = [p["did"] for p in participants if p["human"]]
    here = {p["did"] for p in participants}
    newest = {(row["fact"], row["sender_did"]): row for row in facts}
    read = newest.pop((LAST_READ, ""), None)
    if (
        thread["state_opaque"]
        or read is None
        or read["message_id"] != thread["newest_message_id"]
        or (UNKNOWN, "") in newest
        # A mail of somebody whose place another identity has taken.
        or {sender for _, sender in newest} - here
        # Not a thread of a person and an agent, for all that is known here.
        or len(here) != 2
        or len(people) != 1
    ):
        return Waiting(read_whole=True)
    (person,) = people
    (agent,) = here - {person}
    return Waiting(
        from_person=newest.get((MESSAGE, person)),
        turn_end=newest.get((TURN_END, agent)),
        read_receipt=newest.get((READ_RECEIPT, agent)),
    )


async def what_waits(db, threads) -> dict[UUID, Waiting]:
    """For each conversation row, with its newest_message_id and state_opaque."""
    ids = [thread["row_id"] for thread in threads]
    if not ids:
        return {}
    kinds: dict[UUID, list[Any]] = {key: [] for key in ids}
    for row in await db.fetch_all(
        f"""
        SELECT cp.conversation_id, cp.did,
               COALESCE(BOOL_OR({human_predicate_sql("a")}), false) AS human
        FROM {{{{tables.conversation_participants}}}} cp
        LEFT JOIN {{{{tables.agents}}}} a
          ON a.deleted_at IS NULL AND (a.did_aw = cp.did OR a.did_key = cp.did)
        WHERE cp.conversation_id = ANY($1::uuid[])
        GROUP BY cp.conversation_id, cp.did
        """,
        ids,
    ):
        kinds[row["conversation_id"]].append(row)
    facts: dict[UUID, list[Any]] = {key: [] for key in ids}
    for row in await db.fetch_all(
        """
        SELECT conversation_id, fact, sender_did, message_id, created_at, detail
        FROM {{tables.conversation_newest_mail}}
        WHERE conversation_id = ANY($1::uuid[])
        """,
        ids,
    ):
        facts[row["conversation_id"]].append(row)
    return {
        thread["row_id"]: _waiting(
            thread, kinds[thread["row_id"]], facts[thread["row_id"]]
        )
        for thread in threads
    }
