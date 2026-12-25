"""What a reader that shows a message's text is told of who sent it.

The rule is the client's, in docs/identity-messaging-contract.md ("Readers that
show a message's text"). It is for display alone: whether a conversation may go on
is message_verification_status's to say, from the signed bytes.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from fastapi import Request

from aweb.application_state import (
    RegistryClientUnavailable,
    application_registry_client,
)
from aweb.awid_error_handling import AWID_DEPENDENCY_ERRORS
from aweb.messaging.kinds import MessageKind
from aweb.messaging.sender_membership import (
    SenderMembership,
    SenderMembershipState,
    sender_memberships,
)
from aweb.messaging.verification import message_verification_status
from aweb.service_errors import AuthenticationError
from aweb.team_scope import member_team_scope

logger = logging.getLogger(__name__)


class SenderStatus(StrEnum):
    """The client's words (docs/trust-model.md)."""

    VERIFIED = "verified"
    VERIFIED_LEGACY = "verified_legacy"
    UNVERIFIED = "unverified"
    VERIFICATION_STALE = "verification_stale"
    IDENTITY_MISMATCH = "identity_mismatch"
    FAILED = "failed"


# The statuses whose text is shown; every other is withheld, also one that
# nobody has decided on yet. As channel-core's withholdsMessageContent
# (docs/receiving-events.md).
SHOWN = frozenset(
    {
        SenderStatus.VERIFIED,
        SenderStatus.VERIFIED_LEGACY,
        SenderStatus.UNVERIFIED,
        SenderStatus.VERIFICATION_STALE,
    }
)

_SAID = {
    SenderStatus.FAILED: "The text is withheld: the message's signature does not verify.",
    SenderStatus.IDENTITY_MISMATCH: "The text is withheld: the message is not confirmed as the sender's it names.",
    SenderStatus.VERIFICATION_STALE: "Who sent this message could not be checked now.",
    SenderStatus.UNVERIFIED: "This message is not signed: nothing proves who sent it.",
}
_UNDECIDED = "The text is withheld: this reader does not know the message's status."
# Of mail whose signing key the registry no longer names (docs/trust-model.md,
# "Mail signed by a retired key"). The ID's log can prove it; it is not read here.
_REPLACED_KEY = (
    "The sender has replaced the key that signed this message, "
    "and it is not checked here that the key was theirs when it was sent."
)


@dataclass(frozen=True)
class SenderReading:
    status: SenderStatus
    membership: SenderMembership
    # What to say beside the text, in sentences; empty when there is nothing.
    notice: str
    # Only an identity with a did:aw has an address to be shown under.
    has_permanent_id: bool

    @property
    def withheld(self) -> bool:
        return self.status not in SHOWN

    def fields(self) -> dict[str, Any]:
        """The members of a shown message that say whose its words are."""
        return {
            "verification_status": self.status.value,
            "sender_membership": self.membership.model_dump(),
            "sender_notice": self.notice,
            "content_withheld": self.withheld,
        }


@dataclass(frozen=True)
class _Claim:
    """Who the signed bytes, and the row they came in, say the sender is."""

    did_key: str
    stable_id: str
    name: str
    stored_did: str
    stored_address: str

    @property
    def address(self) -> str:
        return self.name if "/" in self.name else self.stored_address

    @property
    def contradicts_its_row(self) -> bool:
        return (
            bool(self.stored_did)
            and self.stored_did not in (self.did_key, self.stable_id)
        ) or (
            bool(self.stable_id)
            and "/" in self.name
            and bool(self.stored_address)
            and self.name != self.stored_address
        )


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _object(value: Any) -> Mapping[str, Any]:
    parsed = json.loads(value) if isinstance(value, str) and value else value
    return parsed if isinstance(parsed, Mapping) else {}


def _claim(row: Mapping[str, Any]) -> _Claim:
    """Of a row whose signature verifies, so its signed bytes parse."""
    stored_did = _text(row.get("from_did"))
    signed = _object(row.get("signed_payload"))
    if signed:
        did_key = _text(signed.get("from_did")) or stored_did
        stable_id = _text(signed.get("from_stable_id"))
        name = _text(signed.get("from"))
    else:
        sender = _object(_object(row.get("encrypted_envelope")).get("from"))
        did_key, stable_id = _text(sender.get("did")), _text(sender.get("stable_id"))
        name = _text(sender.get("address"))
    if not stable_id and stored_did.startswith("did:aw:"):
        stable_id = stored_did
    return _Claim(did_key, stable_id, name, stored_did, _text(row.get("from_address")))


def _names_member(name: str, membership: SenderMembership) -> bool:
    """A local sender's signed name is this member's, in its team."""
    if not name:
        return True
    scope, separator, alias = name.rpartition("/")
    if separator:
        try:
            domain, _ = member_team_scope(membership.team_id)
        except AuthenticationError:
            return False
        if scope not in (domain, membership.team_id):
            return False
    return alias.rpartition("~")[2] == membership.member_alias


def _local_status(claim: _Claim, membership: SenderMembership) -> SenderStatus:
    """A sender with no permanent ID is its team's word, and no registry's."""
    if membership.state is SenderMembershipState.UNKNOWN:
        return SenderStatus.VERIFICATION_STALE
    if membership.state is SenderMembershipState.INACTIVE or membership.member_did_aw:
        return SenderStatus.IDENTITY_MISMATCH
    if not membership.member_did_key or not membership.member_alias:
        return SenderStatus.VERIFICATION_STALE
    if membership.member_did_key != claim.did_key or not _names_member(
        claim.name, membership
    ):
        return SenderStatus.IDENTITY_MISMATCH
    return SenderStatus.VERIFIED


@dataclass(frozen=True)
class _Question:
    """One sender, as the registry is asked about it."""

    address: str
    stable_id: str
    did_key: str


async def _registry_word(
    registry, question: _Question, kind: MessageKind
) -> tuple[SenderStatus, str]:
    """Whether the registry gives this ID, and its address, this signing key:
    the word, and what to say of it.

    A cached answer that disagrees is asked again past the cache, once.
    """
    if question.address:
        domain, _, name = question.address.partition("/")
        reads = (registry.resolve_address, registry.resolve_address_fresh)
        arguments = (domain, name)
    else:
        reads = (registry.resolve_key, registry.resolve_key_fresh)
        arguments = (question.stable_id,)
    answer = None
    for read in reads:
        try:
            answer = await read(*arguments)
        except AWID_DEPENDENCY_ERRORS:
            logger.warning("Sender evidence unavailable", exc_info=True)
            return _said(SenderStatus.VERIFICATION_STALE)
        if (
            answer is not None
            and answer.did_aw == question.stable_id
            and answer.current_did_key == question.did_key
        ):
            return _said(SenderStatus.VERIFIED)
    if (
        kind is MessageKind.MAIL
        and answer is not None
        and answer.did_aw == question.stable_id
    ):
        return SenderStatus.VERIFICATION_STALE, _REPLACED_KEY
    return _said(SenderStatus.IDENTITY_MISMATCH)


def _said(status: SenderStatus) -> tuple[SenderStatus, str]:
    return status, _SAID.get(status, "" if status in SHOWN else _UNDECIDED)


async def _registry_words(
    request: Request | None, questions: set[_Question], kind: MessageKind
) -> dict[_Question, tuple[SenderStatus, str]]:
    if not questions:
        return {}
    ordered = list(questions)
    try:
        if request is None:
            raise RegistryClientUnavailable()
        registry = application_registry_client(request.app.state)
    except RegistryClientUnavailable:
        return dict.fromkeys(ordered, _said(SenderStatus.VERIFICATION_STALE))
    answers = await asyncio.gather(
        *(_registry_word(registry, question, kind) for question in ordered)
    )
    return dict(zip(ordered, answers, strict=True))


def _notice(said: str, membership: SenderMembership) -> str:
    if membership.state is not SenderMembershipState.INACTIVE:
        return said
    left = f"The sender is no longer in the team {membership.team_id}."
    return f"{left} {said}".rstrip()


async def sender_readings(
    request: Request | None,
    db,
    rows: Sequence[Mapping[str, Any]],
    *,
    kind: MessageKind,
    own_did_keys: Collection[str | None],
) -> list[SenderReading]:
    """One reading for each row, in order. Call after participant authorization.

    A row has its message's stored team_id, from_agent_id, from_did,
    from_address, conversation_id and signed bytes. The memberships are read
    once for all rows, and the registry is asked once for each sender. A
    message signed with one of the reader's own keys is the reader's own.
    """
    memberships = await sender_memberships(request, db, rows)
    signed = [SenderStatus(message_verification_status(dict(row))) for row in rows]
    held = [
        memberships[
            (str(row.get("team_id") or ""), str(row.get("from_agent_id") or ""))
        ]
        for row in rows
    ]
    decided: list[SenderStatus | _Question] = []
    for row, status, membership in zip(rows, signed, held, strict=True):
        if status not in (SenderStatus.VERIFIED, SenderStatus.VERIFIED_LEGACY):
            decided.append(status)
            continue
        claim = _claim(row)
        if claim.did_key in own_did_keys:
            decided.append(SenderStatus.VERIFIED)
        elif claim.contradicts_its_row:
            decided.append(SenderStatus.IDENTITY_MISMATCH)
        elif not claim.stable_id:
            decided.append(_local_status(claim, membership))
        elif claim.address:
            decided.append(_Question(claim.address, claim.stable_id, claim.did_key))
        elif membership.state is SenderMembershipState.UNKNOWN:
            decided.append(SenderStatus.VERIFICATION_STALE)
        elif (
            membership.state is SenderMembershipState.INACTIVE
            or membership.member_did_aw != claim.stable_id
        ):
            decided.append(SenderStatus.IDENTITY_MISMATCH)
        else:
            decided.append(_Question("", claim.stable_id, claim.did_key))
    answers = await _registry_words(
        request, {item for item in decided if isinstance(item, _Question)}, kind
    )
    readings = []
    for row, item, status, membership in zip(rows, decided, signed, held, strict=True):
        word, said = answers[item] if isinstance(item, _Question) else _said(item)
        if word is SenderStatus.VERIFIED:
            # verified_legacy names the signed form, not a weaker sender.
            word = status
        readings.append(
            SenderReading(
                word,
                membership,
                _notice(said, membership),
                has_permanent_id=_text(row.get("from_did")).startswith("did:aw:"),
            )
        )
    return readings
