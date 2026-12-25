"""What a reader that shows a message's text is told of who sent it.

The rule is the client's, in docs/identity-messaging-contract.md ("Readers that
show a message's text"). It is for display alone: whether a conversation may go on
is message_verification_status's to say, from the signed bytes.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from functools import partial
from typing import Any

import httpx
from awid.federation_errors import FederationAuthorityError
from fastapi import Request

from aweb.application_state import (
    RegistryClientUnavailable,
    application_registry_client,
    native_application_state,
)
from aweb.awid_error_handling import AWID_DEPENDENCY_ERRORS
from aweb.federation.domain_registry import LookupFailures, domain_registry
from aweb.messaging.address_auth import namespace_uses_home_registry
from aweb.messaging.kinds import MessageKind
from aweb.messaging.refusals import DeliveryRefusal
from aweb.messaging.sender_membership import (
    SenderMembership,
    SenderMembershipState,
    sender_memberships,
)
from aweb.messaging.verification import message_verification_status
from aweb.service_errors import AuthenticationError
from aweb.team_scope import member_team_scope

logger = logging.getLogger(__name__)


# How many senders of a page are asked at once: at home, for each domain, and
# outside in all, shared among up to so many domains. A registry admits no more
# reads of this process than that at once.
_AT_ONCE = 8
# How long a page waits for its senders at home, and then for those outside.
_PAGE_SECONDS = 5.0
# How long an outside domain answers nothing before its silence is its own, and
# not that the page ended.
_SILENT_SECONDS = 3.0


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
# Of mail whose signing key is not the one the registry gives (docs/trust-model.md,
# "Mail signed by a retired key"). The ID's log can prove it; it is not read here.
_REPLACED_KEY = (
    "The key that signed this message is not the sender's key now, "
    "and it is not checked here that it was theirs when it was sent."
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
    # Only an envelope signs its sender's team.
    team_id: str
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
    team_id = ""
    if signed:
        did_key = _text(signed.get("from_did")) or stored_did
        stable_id = _text(signed.get("from_stable_id"))
        name = _text(signed.get("from"))
    else:
        sender = _object(_object(row.get("encrypted_envelope")).get("from"))
        did_key, stable_id = _text(sender.get("did")), _text(sender.get("stable_id"))
        name, team_id = _text(sender.get("address")), _text(sender.get("team_id"))
    if not stable_id and stored_did.startswith("did:aw:"):
        stable_id = stored_did
    return _Claim(
        did_key,
        stable_id,
        name,
        team_id,
        stored_did,
        _text(row.get("from_address")),
    )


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
    return alias == membership.member_alias


def _local_status(claim: _Claim, membership: SenderMembership) -> SenderStatus:
    """A sender with no permanent ID is its team's word, and no registry's."""
    if claim.team_id and membership.team_id not in ("", claim.team_id):
        return SenderStatus.IDENTITY_MISMATCH
    if membership.state is SenderMembershipState.UNKNOWN:
        return SenderStatus.VERIFICATION_STALE
    if membership.state is SenderMembershipState.INACTIVE or membership.member_did_aw:
        return SenderStatus.IDENTITY_MISMATCH
    if not membership.member_did_key or not membership.member_alias:
        return SenderStatus.VERIFICATION_STALE
    if membership.member_did_key != claim.did_key or not (
        # A sender with no address that writes to an ID signs its key as its name.
        claim.name == claim.did_key or _names_member(claim.name, membership)
    ):
        return SenderStatus.IDENTITY_MISMATCH
    return SenderStatus.VERIFIED


@dataclass(frozen=True)
class _Question:
    """One sender, as the registry is asked about it."""

    address: str
    stable_id: str
    did_key: str
    # Whose registry answers: the address's, or the member's team's.
    domain: str


def _decide(
    row: Mapping[str, Any],
    signed: SenderStatus,
    membership: SenderMembership,
    own_did_keys: Collection[str | None],
) -> SenderStatus | _Question:
    """The sender's word, or what to ask the registry for it."""
    if signed not in (SenderStatus.VERIFIED, SenderStatus.VERIFIED_LEGACY):
        return signed
    claim = _claim(row)
    if claim.did_key in own_did_keys:
        return SenderStatus.VERIFIED
    if claim.contradicts_its_row:
        return SenderStatus.IDENTITY_MISMATCH
    if not claim.stable_id:
        return _local_status(claim, membership)
    if not claim.stable_id.startswith("did:aw:"):
        # An ID that no registry gives, so nothing can confirm it.
        return SenderStatus.IDENTITY_MISMATCH
    if claim.address:
        domain, _, _ = claim.address.partition("/")
        return _Question(claim.address, claim.stable_id, claim.did_key, domain)
    if membership.state is SenderMembershipState.UNKNOWN:
        return SenderStatus.VERIFICATION_STALE
    if (
        membership.state is SenderMembershipState.INACTIVE
        or membership.member_did_aw != claim.stable_id
    ):
        return SenderStatus.IDENTITY_MISMATCH
    domain, _ = member_team_scope(membership.team_id)
    return _Question("", claim.stable_id, claim.did_key, domain)


async def _registry_word(
    registry,
    question: _Question,
    kind: MessageKind,
    *,
    named: bool,
    origin: str | None = None,
) -> tuple[SenderStatus, str]:
    """Whether the registry gives this ID, and its address, this signing key:
    the word, and what to say of it.

    A cached answer that disagrees is asked again past the cache, once. An
    address that the registry does not have counts only where the domain is
    ``named`` there. ``origin`` is a registry that is not the server's own.
    """
    if question.address:
        _, _, name = question.address.partition("/")
        reads = (registry.resolve_address, registry.resolve_address_fresh)
        arguments = (question.domain, name)
    elif origin is not None:
        reads = (partial(registry.resolve_key_fresh, registry_url=origin),)
        arguments = (question.stable_id,)
    else:
        reads = (registry.resolve_key, registry.resolve_key_fresh)
        arguments = (question.stable_id,)
    answer = None
    for read in reads:
        try:
            answer = await read(*arguments)
        except Exception:
            # Whatever a registry answers, or fails with, is the matter of the one
            # sender it is asked about: a sender may run the registry.
            logger.warning("Sender evidence unavailable", exc_info=True)
            return _said(SenderStatus.VERIFICATION_STALE)
        if (
            answer is not None
            and answer.did_aw == question.stable_id
            and answer.current_did_key == question.did_key
        ):
            return _said(SenderStatus.VERIFIED)
    if answer is None and not named:
        return _said(SenderStatus.VERIFICATION_STALE)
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
    request: Request | None,
    db,
    questions: Collection[_Question],
    kind: MessageKind,
    *,
    reader: str,
) -> dict[_Question, tuple[SenderStatus, str]]:
    """The word for each question; the first ones are asked first.

    Whom nobody was asked about, or in time, stays as not checked now.
    """
    if not questions:
        return {}
    words = dict.fromkeys(questions, _said(SenderStatus.VERIFICATION_STALE))
    try:
        if request is None:
            raise RegistryClientUnavailable()
        home = application_registry_client(request.app.state)
    except RegistryClientUnavailable:
        return words
    authority = getattr(
        native_application_state(request.app.state), "federation_authority", None
    )
    by_domain: dict[str, list[_Question]] = defaultdict(list)
    for question in questions:
        by_domain[question.domain].append(question)
    outside: set[str] = set()
    slots = asyncio.Semaphore(_AT_ONCE)
    loop = asyncio.get_running_loop()
    silent_since: dict[str, float] = {}
    failed: set[str] = set()

    async def ask(registry, domain: str, at_once: int, **answering) -> None:
        async def one(question: _Question) -> None:
            async with places:
                words[question] = await _registry_word(
                    registry, question, kind, **answering
                )
            if domain in silent_since:
                silent_since[domain] = loop.time()

        places = asyncio.Semaphore(at_once)
        await asyncio.gather(*(one(question) for question in by_domain[domain]))

    async def ask_home(domain: str) -> None:
        try:
            if await namespace_uses_home_registry(db, home, domain, cached=True):
                await ask(home, domain, _AT_ONCE, named=True)
            else:
                outside.add(domain)
        except (DeliveryRefusal, *AWID_DEPENDENCY_ERRORS):
            logger.warning("Sender evidence unavailable", exc_info=True)

    async def ask_outside(domain: str) -> None:
        async with slots:
            silent_since[domain] = loop.time()
            try:
                async with domain_registry(authority, domain, home) as answering:
                    await ask(
                        answering.client,
                        domain,
                        _AT_ONCE // min(len(outside), _AT_ONCE),
                        named=answering.named,
                        origin=answering.origin,
                    )
            except Exception as exc:
                # As for one sender: it is this domain's matter alone.
                logger.warning("Outside registry not available", exc_info=True)
                # A read that this server's own limit refused says nothing of it.
                if not isinstance(exc.__cause__, httpx.PoolTimeout):
                    failed.add(domain)
            del silent_since[domain]

    # The reader's own domains do not wait for a stranger's.
    try:
        async with asyncio.timeout(_PAGE_SECONDS):
            await asyncio.gather(*(ask_home(domain) for domain in by_domain))
    except TimeoutError:
        logger.warning("Senders at home were not all checked in time")
    if not outside or authority is None:
        return words
    failures = LookupFailures(home.redis_client)
    try:
        async with (
            asyncio.timeout(_PAGE_SECONDS),
            asyncio.TaskGroup() as asking,
        ):
            for domain in by_domain:
                if domain not in outside or await failures.recent(domain):
                    continue
                try:
                    await authority.charge_reader(reader)
                except FederationAuthorityError:
                    logger.warning("Outside senders are beyond the reader's budget")
                    break
                asking.create_task(ask_outside(domain))
    except TimeoutError:
        logger.warning("Outside senders were not all checked in time")
    ended = loop.time()
    for domain, since in silent_since.items():
        if ended - since >= _SILENT_SECONDS:
            failed.add(domain)
    for domain in failed:
        await failures.keep(domain)
    return words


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
    decided = [
        _decide(row, status, membership, own_did_keys)
        for row, status, membership in zip(rows, signed, held, strict=True)
    ]
    answers = await _registry_words(
        request,
        db,
        dict.fromkeys(item for item in decided if isinstance(item, _Question)),
        kind,
        reader=next(filter(None, own_did_keys), "unknown"),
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
