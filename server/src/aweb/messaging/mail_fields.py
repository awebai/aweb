"""The one builder of the fields that a hosted identity signs for a mail.

Pure: no database, network or clock. The hosted service's custody builds a
person's mail from its record of the act with this function
(docs/trust-model.md, "A person whose key a service holds"), and the MCP mail
tool builds every mail with it. What it returns is what
``awid.signing.canonical_payload`` writes and the key signs, the same bytes
that the aweb client signs for the same mail
(the hosted mail fields in docs/vectors/README.md).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from aweb.messaging.thread_evidence import valid_thread_act
from aweb.messaging.thread_lines import line_begins, line_words, thread_line_key

# The acts whose body is fixed by the act, as the aweb client writes it.
_ACT_WORDS = {"resolve": "Resolved.", "reopen": "Reopened."}


class MailFieldsRefused(ValueError):
    """Fields that a reader would not read as the mail they are meant to be."""


def _act_words(act: Mapping[str, Any]) -> str | None:
    """The body of an act that says no more than the act, or None."""
    if "choice" in act:
        return f"{act['choice']}. {act['text']}"
    return _ACT_WORDS.get(act["act"])


def mail_fields(
    *,
    sender: str,
    sender_did_key: str,
    sender_did_aw: str | None,
    to: str,
    to_did: str,
    to_stable_id: str,
    subject: str,
    message_id: str,
    conversation_id: str,
    timestamp: str,
    body: str = "",
    priority: str = "normal",
    thread_act: Mapping[str, Any] | None = None,
    thread_line: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The signed fields of one plain mail.

    ``thread_act`` and ``thread_line`` are the signed objects of
    docs/mail-and-chat.md ("Questions in a thread", "Thread lines"); a mail
    carries at most one. For an answer of one choice, a resolve, a reopen and a
    line, an empty ``body`` is filled with the words the aweb client writes. Raises
    MailFieldsRefused for an act or a line that readers would not read as one,
    and for a body that says something else.
    """
    fields: dict[str, Any] = {
        "body": body,
        "conversation_id": conversation_id,
        "from": sender,
        "from_did": sender_did_key,
        "message_id": message_id,
        "subject": subject,
        "timestamp": timestamp,
        "to": to,
        "to_did": to_did,
        "type": "mail",
    }
    if to_stable_id:
        fields["to_stable_id"] = to_stable_id
    if sender_did_aw:
        fields["from_stable_id"] = sender_did_aw
    if priority != "normal":
        fields["priority"] = priority
    if thread_act is not None and thread_line is not None:
        raise MailFieldsRefused("A mail carries thread_act or thread_line, not both")
    if thread_act is not None:
        act = valid_thread_act(dict(thread_act))
        if act is None:
            raise MailFieldsRefused("thread_act is not an act")
        words = _act_words(act)
        if words is not None and body not in ("", words):
            raise MailFieldsRefused(f"The body of this act is {words!r}")
        fields["body"] = body or words or ""
        fields["thread_act"] = act
    if thread_line is not None:
        line = dict(thread_line)
        if thread_line_key({"thread_line": line}) is None:
            raise MailFieldsRefused("thread_line is not a line")
        fields["body"] = body or line_words(line)
        if not line_begins(line, fields["body"]):
            raise MailFieldsRefused(
                f"The body does not begin with its line {line_words(line)!r}"
            )
        fields["thread_line"] = line
    if not fields["body"]:
        raise MailFieldsRefused("A mail needs a body")
    return fields
