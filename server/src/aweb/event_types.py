"""Canonical names for standard mutations and published stream events.

docs/aw-hooks-sot.md:48-90 keeps the callback's (str, dict) integration seam.
These constants name standard events; they do not reject host-defined names
or make an unproduced event into a delivery guarantee.
"""

from enum import StrEnum


class MutationEventType(StrEnum):
    """Produced or explicitly handled mutations from the embedding contract."""

    AGENT_DELETED = "agent.deleted"
    MAIL_SENT = "message.sent"
    MAIL_ACKNOWLEDGED = "message.acknowledged"
    CHAT_MESSAGE_SENT = "chat.message_sent"


class TransportEventType(StrEnum):
    """Stream names; hook translation decides which mutations publish them."""

    AGENT_ONLINE = "agent.online"
    AGENT_OFFLINE = "agent.offline"
    AGENT_STATES_CHANGED = "agent.states_changed"
    AUTOMATION_RUNS_CHANGED = "automation.runs_changed"
    MAIL_DELIVERED = "message.delivered"
    MAIL_ACKNOWLEDGED = "message.acknowledged"
    CHAT_MESSAGE_SENT = "chat.message_sent"
