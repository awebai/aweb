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
from collections.abc import Iterable
from typing import Any

MESSAGE_DRAFT_EVENT = "message_draft"
DRAFT_CHANNEL_PREFIX = "message-draft:"
# The whole text so far, in every event: bound it like a small mail.
MAX_DRAFT_TEXT_BYTES = 32 * 1024
# A step draft's text is one short line that a reader shows as it is.
MAX_DRAFT_STEP_CHARS = 120
# Mails one stream holds a pending draft of between two reads.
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


def draft_channel(key: str) -> str:
    """Map a wake key (``did:{did}``) to its draft channel."""
    return f"{DRAFT_CHANNEL_PREFIX}{key}"


def is_draft_channel(channel: str) -> bool:
    return channel.startswith(DRAFT_CHANNEL_PREFIX)


class DraftBuffer:
    """The latest draft of each mail since the stream last took them.

    Every draft holds the whole text so far, so only the newest one of a mail
    matters. A slow reader therefore gets one event for each mail, not a queue.
    """

    def __init__(self, limit: int = MAX_PENDING_DRAFTS) -> None:
        self._limit = limit
        self._latest: dict[str, dict[str, Any]] = {}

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
        held = self._latest.pop(message_id, None)
        if held is not None and held["seq"] >= seq:
            self._latest[message_id] = held
            return False
        self._latest[message_id] = draft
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
