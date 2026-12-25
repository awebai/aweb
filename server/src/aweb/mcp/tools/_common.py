from __future__ import annotations

import json

from aweb.identity_scope import normalize_identity_scope
from aweb.mcp.auth import AuthContext, get_auth
from aweb.messaging.sender_reading import SenderReading
from aweb.team_auth_deps import TeamIdentity

TEAM_CONTEXT_ERROR = json.dumps(
    {"error": "This tool requires team context. Use a team certificate."}
)


def require_team_context() -> tuple[AuthContext | None, str | None]:
    auth = get_auth()
    if auth.team_id and (auth.certificate_id or auth.trusted_proxy):
        return auth, None
    return None, TEAM_CONTEXT_ERROR


def team_identity(auth: AuthContext) -> TeamIdentity:
    """The authenticated team member, as the services shared with the REST routes take it."""
    return TeamIdentity(
        team_id=auth.team_id or "",
        alias=auth.alias or "",
        did_key=auth.did_key,
        did_aw=auth.did_aw or "",
        address=auth.address or "",
        agent_id=auth.agent_id or "",
        identity_scope=normalize_identity_scope(auth.identity_scope),
        certificate_id=auth.certificate_id or "",
        address_resolution=auth.address_resolution,
    )


# The members of a shown message that hold its sender's words, or its signed
# bytes, which hold them too.
_TEXT_MEMBERS = {
    "subject": "",
    "body": "",
    "last_message": "",
    "last_message_preview": "",
    "attachments": [],
}
_SIGNED_MEMBERS = ("signature", "signed_payload")


def told_of_sender(message: dict, reading: SenderReading) -> dict:
    """message with what it says of its sender beside its text, or in its place."""
    shown = {k: v for k, v in message.items() if k not in _TEXT_MEMBERS}
    text = {k: v for k, v in message.items() if k in _TEXT_MEMBERS}
    if reading.withheld:
        text = {name: _TEXT_MEMBERS[name] for name in text}
        for name in _SIGNED_MEMBERS:
            shown.pop(name, None)
        if "attachments_available" in shown:
            shown["attachments_available"] = False
    if "from_address" in shown and not reading.has_permanent_id:
        shown["from_address"] = ""
    return {**shown, **reading.fields(), **text}
