"""What a hosted identity signs about a mail's parties, before it signs.

A custody that signs a mail looks nobody up: the caller resolves the
recipient first and records these values (docs/trust-model.md, "A person whose
key a service holds"). The MCP mail tool and the hosted service both ask here,
so that the names they sign are the ones the send validates.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any
import uuid

from aweb.auth_context import MessagingAuth
from aweb.messaging.address_auth import local_recipient_for_own_route
from aweb.messaging.mail_models import SendMessageRequest
from aweb.messaging.mail_routing import (
    participant_is_remote,
    recipient_for_conversation_participant,
    remote_recipient_from_participant,
)
from aweb.messaging.mail_send import MailTarget, resolve_mail_target
from aweb.messaging.runtime import MessagingRuntime
from aweb.messaging.sender_address import sender_address


@dataclass(frozen=True, kw_only=True)
class MailRoute:
    """The signed names of a mail's parties, and the target it is sent to."""

    sender: str
    to: str
    to_did: str
    to_stable_id: str
    # The conversation the mail continues, or the new one it opens.
    conversation_id: str
    # What to call the recipient when telling the sender where the mail went.
    sent_to: str
    recipient: Mapping[str, Any]
    selector: SendMessageRequest
    target: MailTarget


def named_recipient(reference: str, alias: str) -> str:
    """The recipient a first mail signs: the DID, address or team~alias the
    caller named, otherwise the alias it resolved to."""
    if reference.startswith("did:") or "/" in reference or "~" in reference:
        return reference
    return alias


async def resolve_mail_route(
    db,
    auth: MessagingAuth,
    runtime: MessagingRuntime,
    *,
    source: str,
    to: str = "",
    conversation_id: str = "",
) -> MailRoute:
    """Resolve the recipient that ``to`` names, or the other participant of
    ``conversation_id``. Give one of the two.

    ``auth`` is the verified sender. ``source`` keys the federation
    authority's rate bucket for this caller. Nothing is stored, and a thread's
    state is not checked. Raises what ``resolve_mail_target`` raises.
    """
    if bool(to) == bool(conversation_id):
        raise ValueError("Give a recipient or a conversation, not both")
    # These arguments are not an HTTP request body: they select the recipient
    # as given, without the request model's field validators.
    if conversation_id:
        selector = SendMessageRequest.model_construct(conversation_id=conversation_id)
    elif to.startswith("did:"):
        selector = SendMessageRequest.model_construct(to_did=to)
    elif "/" in to:
        selector = SendMessageRequest.model_construct(to_address=to)
    else:
        selector = SendMessageRequest.model_construct(to_alias=to)
    own_address = sender_address(auth)
    own_name = (auth.alias or auth.address or auth.did_aw or auth.did_key or "").strip()
    target = await resolve_mail_target(db, auth, selector, runtime, source)
    if target.continuation is None:
        if target.recipient is None:
            raise ValueError("A named mail target requires a resolved recipient")
        recipient = target.recipient
        alias = target.to_alias or to
        return MailRoute(
            sender=(own_address if recipient.get("external") else "") or own_name,
            to=named_recipient(to, alias),
            to_did=(recipient.get("did_key") or "").strip(),
            to_stable_id=(recipient.get("did_aw") or "").strip(),
            conversation_id=str(uuid.uuid4()),
            sent_to=alias,
            recipient=recipient,
            selector=selector,
            target=target,
        )
    participant = target.continuation.recipient_participant
    did = str(participant["did"])
    sent_to = participant.get("alias") or did
    if participant_is_remote(participant):
        recipient = await remote_recipient_from_participant(
            runtime.registry_client, participant
        )
        local = await local_recipient_for_own_route(db, recipient, runtime)
        if local is not None:
            recipient = replace(recipient, did_key=local.did_key)
        return MailRoute(
            sender=own_address or own_name,
            to=(recipient.get("address") or "").strip(),
            to_did=(recipient.get("did_key") or "").strip(),
            to_stable_id=(recipient.get("did_aw") or "").strip(),
            conversation_id=conversation_id,
            sent_to=sent_to,
            recipient=recipient,
            selector=selector,
            target=target,
        )
    # A reply on a stored local route signs the identity the thread names: the
    # stable one with no current key, or the did:key of a participant that has
    # no other. A thread counts an act only when it names its recipient.
    stable = did.startswith("did:aw:")
    return MailRoute(
        sender=own_name,
        to="",
        to_did="" if stable else did,
        to_stable_id=did if stable else "",
        conversation_id=conversation_id,
        sent_to=sent_to,
        recipient=await recipient_for_conversation_participant(db, participant),
        selector=selector,
        target=target,
    )
