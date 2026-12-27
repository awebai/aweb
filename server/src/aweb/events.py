"""Event publishing and streaming via Redis pub/sub."""

from __future__ import annotations


from aweb.messaging.kinds import ContentMode
from aweb.event_types import TransportEventType

import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from redis.asyncio import Redis
from redis.asyncio.client import Pipeline


logger = logging.getLogger(__name__)


class EventCategory(str, Enum):
    """Categories of events that can be streamed."""

    MESSAGE = "message"
    CHAT = "chat"


@dataclass
class Event:
    """Base class for all events."""

    workspace_id: str
    type: str = ""
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @property
    def category(self) -> EventCategory:
        """Extract category from event type (e.g., 'message.delivered' -> 'message')."""
        return EventCategory(self.type.split(".")[0])


@dataclass
class MessageDeliveredEvent(Event):
    """Event emitted when a message is delivered to a workspace inbox."""

    type: str = field(default=TransportEventType.MAIL_DELIVERED.value, init=False)
    message_id: str = ""
    from_workspace: str = ""
    from_alias: str = ""
    to_alias: str = ""
    subject: str = ""
    priority: str = "normal"
    content_mode: str = ContentMode.PLAINTEXT
    encrypted: bool = False


@dataclass
class MessageAcknowledgedEvent(Event):
    """Event emitted when a message is acknowledged."""

    type: str = field(default=TransportEventType.MAIL_ACKNOWLEDGED.value, init=False)
    message_id: str = ""
    from_alias: str = ""
    subject: str = ""
    content_mode: str = ContentMode.PLAINTEXT
    encrypted: bool = False


@dataclass
class ChatMessageEvent(Event):
    """Event emitted when a chat message is sent."""

    type: str = field(default=TransportEventType.CHAT_MESSAGE_SENT.value, init=False)
    session_id: str = ""
    message_id: str = ""
    from_alias: str = ""
    to_aliases: list[str] = field(default_factory=list)
    preview: str = ""


@dataclass
class TeamEvent:
    """Minimal dashboard-facing event payload."""

    team_id: str
    type: str = ""
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


@dataclass
class TeamMessageSentEvent(TeamEvent):
    type: str = field(default=TransportEventType.MAIL_DELIVERED.value, init=False)
    message_id: str = ""
    from_alias: str = ""
    to_alias: str = ""
    subject: str = ""
    priority: str = "normal"
    content_mode: str = ContentMode.PLAINTEXT
    encrypted: bool = False


@dataclass
class TeamMessageAcknowledgedEvent(TeamEvent):
    type: str = field(default=TransportEventType.MAIL_ACKNOWLEDGED.value, init=False)
    alias: str = ""
    from_alias: str = ""
    subject: str = ""
    content_mode: str = ContentMode.PLAINTEXT
    encrypted: bool = False


@dataclass
class TeamChatMessageSentEvent(TeamEvent):
    type: str = field(default=TransportEventType.CHAT_MESSAGE_SENT.value, init=False)
    from_alias: str = ""
    to_aliases: list[str] = field(default_factory=list)
    preview: str = ""


@dataclass
class TeamAgentOnlineEvent(TeamEvent):
    type: str = field(default=TransportEventType.AGENT_ONLINE.value, init=False)
    alias: str = ""


@dataclass
class TeamAgentOfflineEvent(TeamEvent):
    type: str = field(default=TransportEventType.AGENT_OFFLINE.value, init=False)
    alias: str = ""


@dataclass
class TeamAgentStatesChangedEvent(TeamEvent):
    """A computer said something new of the team's agents: whoever shows their
    states reads them again (docs/agent-state.md). It names no agent."""

    type: str = field(default=TransportEventType.AGENT_STATES_CHANGED.value, init=False)


@dataclass
class TeamAutomationRunsChangedEvent(TeamEvent):
    """A computer said something new of the team's automations or their runs:
    whoever shows them reads them again (docs/automation-runs.md)."""

    type: str = field(
        default=TransportEventType.AUTOMATION_RUNS_CHANGED.value, init=False
    )


def _channel_name(workspace_id: str) -> str:
    """Generate Redis channel name for a workspace."""
    return f"events:{workspace_id}"


def team_events_channel_name(team_id: str) -> str:
    """Generate Redis channel name for dashboard team events."""
    return f"team-events:{team_id}"


def chat_session_channel_name(session_id: str) -> str:
    """Generate Redis channel name for private chat session wake signals."""
    return f"chat-session:{session_id}"


async def publish_event(redis: Redis, event: Event) -> int:
    """Publish an event to the workspace's Redis pub/sub channel.

    Args:
        redis: Redis client
        event: Event to publish

    Returns:
        Number of subscribers that received the message
    """
    channel = _channel_name(event.workspace_id)
    message = event.to_json()
    count = await redis.publish(channel, message)
    logger.debug(f"Published {event.type} to {channel}, {count} subscribers")
    return count


def queue_team_event(pipeline: Pipeline, event: TeamEvent) -> None:
    """Queue the canonical team publication in a caller-owned MULTI transaction.

    The caller queues its presence snapshot alongside this event, then executes
    or retries WATCH/MULTI. Serialization happens before that Redis commit;
    queueing neither executes nor publishes outside the transaction.
    """
    pipeline.publish(team_events_channel_name(event.team_id), event.to_json())


async def publish_chat_session_signal(
    redis: Redis,
    *,
    session_id: str,
    signal_type: str,
    agent_id: str | None = None,
    message_id: str | None = None,
) -> int:
    """Publish a lightweight wake signal for an in-session chat SSE stream.

    The chat SSE route keeps Postgres as the source of truth and uses this
    pub/sub channel only as a wake hint to avoid tight DB polling.
    """
    channel = chat_session_channel_name(session_id)
    payload: dict[str, Any] = {
        "type": "chat.session_updated",
        "session_id": session_id,
        "signal_type": signal_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    if agent_id:
        payload["agent_id"] = agent_id
    if message_id:
        payload["message_id"] = message_id
    count = await redis.publish(channel, json.dumps(payload))
    logger.debug("Published %s to %s, %s subscribers", signal_type, channel, count)
    return count
