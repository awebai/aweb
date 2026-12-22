"""Live drafts of a mail: an answer that a reader sees while it is written.

A draft is the text of a mail that is not sent yet. It is content in transit
and never state: it is not stored, not signed and not replayed. The final
signed mail reuses the draft's ``message_id`` and replaces it, so a stream that
misses a draft loses nothing.

Drafts do not use the wake path, which keeps its rule (a wake carries no
content, ``aweb.agent_wake``). They travel on Redis channels of their own,
``message-draft:{key}``, keyed like a wake by the reader's DID. The wake hub's
one subscriber per process also reads them and hands each stream the latest
draft of each mail.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Iterable
from typing import Any

MESSAGE_DRAFT_EVENT = "message_draft"
DRAFT_CHANNEL_PREFIX = "message-draft:"
# The whole text so far, in every event: bound it like a small mail.
MAX_DRAFT_TEXT_BYTES = 32 * 1024
# What a draft is. A closed list, here only: each kind has its line in
# docs/mail-and-chat.md ("Live drafts of a mail") saying what a reader may
# show for it. `text` is the mail so far; every other kind is a status.
DRAFT_KINDS = (
    "text",
    "thinking",
    "model_thinking",
    "step",
    "received",
    "thinking_started",
)
# Marks say only that a thing happened: no text, never final.
DRAFT_MARK_KINDS = frozenset({"received", "thinking_started"})
# A step's text is one short line that a reader shows as it is.
MAX_DRAFT_STEP_CHARS = 120
# The Unicode categories that end or control a line: a step's text has none.
_STEP_TEXT_REFUSED = frozenset({"Cc", "Zl", "Zp"})
# Pending drafts one stream holds between two reads (a mail's text and its status count apart).
MAX_PENDING_DRAFTS = 16
# The shortest time between two drafts of one mail by one sender. The server
# holds it, so that no client chooses how often a draft costs a read and a
# publish; a client paces itself by it (awid.MessageDraftMinInterval).
MIN_DRAFT_INTERVAL_MS = 100
DRAFT_RATE_PREFIX = "message-draft-rate:"
# The drafts one sender may send across all its mails in one window: two mails
# written at once at the interval above, with room to spare.
MAX_SENDER_DRAFTS_PER_WINDOW = 30
SENDER_DRAFT_WINDOW_SECONDS = 1


def draft_rate_key(sender_did: str, message_id: str) -> str:
    return f"{DRAFT_RATE_PREFIX}{sender_did}:{message_id}"


def draft_kind_refusal(kind: str, text: str, final: bool) -> str | None:
    """Why a draft of this kind cannot carry this text, or None when it can."""
    if kind in DRAFT_MARK_KINDS and (text or final):
        return f"a {kind} draft has no text and is never final"
    if kind == "step":
        if final:
            return "a step draft is never final"
        if len(text) > MAX_DRAFT_STEP_CHARS:
            return f"a step draft's text is at most {MAX_DRAFT_STEP_CHARS} characters"
        if any(unicodedata.category(ch) in _STEP_TEXT_REFUSED for ch in text):
            return "a step draft's text is one line, with no control character"
    return None


def draft_channel(key: str) -> str:
    """Map a wake key (``did:{did}``) to its draft channel."""
    return f"{DRAFT_CHANNEL_PREFIX}{key}"


def is_draft_channel(channel: str) -> bool:
    return channel.startswith(DRAFT_CHANNEL_PREFIX)


class DraftBuffer:
    """The latest text and the latest status of each mail since the stream
    last took them.

    Every `text` draft holds the whole text so far, and every status replaces
    the one before, so only the newest of each matters. A status leaves the
    mail so far as it is, so the two are held apart. A slow reader therefore
    gets at most two events for each mail, not a queue.
    """

    def __init__(self, limit: int = MAX_PENDING_DRAFTS) -> None:
        self._limit = limit
        self._latest: dict[tuple[str, bool], dict[str, Any]] = {}

    def add(self, data: str) -> bool:
        """Hold a published draft; False when it is unreadable or not newer."""
        try:
            draft = json.loads(data)
        except ValueError:
            return False
        if not isinstance(draft, dict) or draft.get("type") != MESSAGE_DRAFT_EVENT:
            return False
        message_id, seq = draft.get("message_id"), draft.get("seq")
        if not isinstance(message_id, str) or type(seq) is not int:
            return False
        slot = (message_id, draft.get("kind") == "text")
        held = self._latest.pop(slot, None)
        if held is not None and held["seq"] >= seq:
            self._latest[slot] = held
            return False
        self._latest[slot] = draft
        while len(self._latest) > self._limit:
            del self._latest[next(iter(self._latest))]
        return True

    def take(self) -> tuple[dict[str, Any], ...]:
        drafts = tuple(self._latest.values())
        self._latest.clear()
        return drafts


async def publish_message_draft(
    redis, keys: Iterable[str], draft: dict[str, Any]
) -> None:
    """Publish one draft to every reader key; raises when Redis does not take it.

    Nothing is counted and nothing is retried: a draft that is not delivered
    now is worth nothing later.
    """
    data = json.dumps(draft)
    pipe = redis.pipeline(transaction=False)
    for key in dict.fromkeys(keys):
        pipe.publish(draft_channel(key), data)
    await pipe.execute()
