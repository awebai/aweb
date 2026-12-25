"""The field that opens the thread of an automation's run to a team
(docs/mail-and-chat.md, "The thread of an automation's run")."""

from __future__ import annotations

import re
from typing import Any

_AUTOMATION = re.compile(r"[a-z0-9-]{1,100}")
# A canonical team ID: a name that a registry takes, and a domain.
_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_TEAM = re.compile(rf"{_LABEL}:{_LABEL}(?:\.{_LABEL})*")


def thread_readers(fields: dict[str, Any]) -> dict[str, str] | None:
    """The field of a canonical signed payload, or None: none, or another form."""
    readers = fields.get("thread_readers")
    if not isinstance(readers, dict) or set(readers) != {"automation", "team"}:
        return None
    for name, form in (("automation", _AUTOMATION), ("team", _TEAM)):
        value = readers[name]
        if not isinstance(value, str) or not form.fullmatch(value):
            return None
    return readers


def body_says_readers(readers: dict[str, str], body: str) -> bool:
    """Whether the body's last line says who reads the thread."""
    line = f"Your team {readers['team']} can read this thread."
    return f"\n{body}".endswith(f"\n{line}")
