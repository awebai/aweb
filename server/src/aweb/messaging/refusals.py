"""Stable delivery refusal codes shared by transport adapters."""

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from enum import StrEnum
from http import HTTPStatus
import logging

from fastapi import HTTPException

from aweb.member_team_key import RECIPIENT_RECONNECT_DETAIL
from aweb.service_errors import IdentityBindingError, ServiceError
from aweb.messaging.kinds import MessageKind
from aweb.messaging.recipient_bindings import RecipientSelectorField

logger = logging.getLogger(__name__)


class RecipientIdentityBindingError(IdentityBindingError):
    """The recipient binding failed; sender authentication remains separate."""


class DeliveryRefusalCode(StrEnum):
    """Machine-readable reasons supplementing the existing human detail."""

    SENDER_ADDRESS_MISMATCH = "sender_address_mismatch"
    SIGNED_RECIPIENT_MISMATCH = "signed_recipient_mismatch"
    TIMESTAMP_OUTSIDE_SKEW = "message_timestamp_outside_skew"

    LOCAL_RECIPIENT_ROUTE_MISSING = "local_recipient_route_missing"
    RECIPIENT_POLICY_REJECTED = "recipient_policy_rejected"
    CONTACT_IDENTITY_BINDING_REQUIRED = "contact_identity_binding_required"
    CONVERSATION_EXISTS = "conversation_exists"
    RECIPIENT_IDENTITY_NOT_FOUND = "recipient_identity_not_found"
    RECIPIENT_REGISTRY_UNAVAILABLE = "recipient_registry_unavailable"
    REQUEST_INVALID = "request_invalid"
    SELF_SEND = "self_send"
    PERSON_SIGNATURE_REQUIRED = "person_signature_required"
    PERSON_GRANT_NO_CHAT = "person_grant_no_chat"


CONTACT_REBIND_ACTION = "This address now belongs to a different identity. Check the contact and explicitly bind it again before sending."


class DeliveryRefusal(ServiceError):
    """A delivery refusal whose data survives both HTTP and direct Python calls.

    docs/mail-and-chat.md describes one send contract for HTTP and hosted MCP.
    Adapters serialize status, detail and optional headers; services do not
    construct a framework exception or discard a structured detail.
    """

    def __init__(
        self,
        *,
        status_code: HTTPStatus | int,
        detail: str | dict,
        headers: dict[str, str] | None = None,
        code: DeliveryRefusalCode | None = None,
    ) -> None:
        super().__init__(detail)
        self.status_code = int(status_code)
        self.headers = headers
        self.code = code


class RecipientAddressNotFound(DeliveryRefusal):
    """A recipient address has no usable route under the address binding rule."""

    code: DeliveryRefusalCode

    def __init__(self, *, address: str) -> None:
        super().__init__(
            status_code=HTTPStatus.NOT_FOUND,
            detail=f"Recipient address not found: {address}. Check the address and try again.",
            code=DeliveryRefusalCode.RECIPIENT_IDENTITY_NOT_FOUND,
        )


class RecipientRegistryUnavailable(DeliveryRefusal):
    """A send stopped because a registry did not answer: nothing was sent.

    ``address`` is the recipient's, when nobody can say now who holds it.
    Without one it is another check that comes before a message is stored: the
    sender's or the recipient's membership.
    """

    code: DeliveryRefusalCode

    def __init__(self, *, address: str = "", because: str = "") -> None:
        unanswered = because or (
            f"The registry that says who holds {address} did not answer."
            if address
            else "The registry did not answer a check that this message needs."
        )
        super().__init__(
            status_code=HTTPStatus.SERVICE_UNAVAILABLE,
            detail=f"{unanswered} Nothing was sent; send it again later.",
            code=DeliveryRefusalCode.RECIPIENT_REGISTRY_UNAVAILABLE,
        )


@contextmanager
def before_a_message_is_stored() -> Iterator[None]:
    """A check of a send that asks the registry. When the registry does not
    answer, the refusal says that nothing was sent. A registry that answers and
    refuses this service is another fault, and keeps its own words."""
    from aweb.awid_error_handling import (
        AWID_DEPENDENCY_ERRORS,
        is_private_team_refusal,
    )

    try:
        yield
    except HTTPException as exc:
        if exc.status_code == 503 and isinstance(exc.detail, dict):
            if exc.detail.get("code") == "standing_unavailable":
                # Without a fresh view of the registry's standing feed, too.
                because = str(exc.detail.get("message") or "")
                raise RecipientRegistryUnavailable(
                    because=because.removesuffix(" Retry shortly.")
                ) from exc
        cause = exc.__cause__ if exc.status_code == 503 else None
        while cause is not None and not isinstance(cause, AWID_DEPENDENCY_ERRORS):
            cause = cause.__cause__
        if cause is None or is_private_team_refusal(cause):
            raise
        raise RecipientRegistryUnavailable() from exc


class RecipientLeftTeam(DeliveryRefusal):
    """A name whose member the team has removed: a name reaches only a current
    member (docs/aweb-sot.md, "Recipient binding validation")."""

    code: DeliveryRefusalCode

    def __init__(self, *, names: Sequence[str], team_id: str) -> None:
        verb = (
            "is not a current member" if len(names) == 1 else "are not current members"
        )
        super().__init__(
            status_code=HTTPStatus.NOT_FOUND,
            detail=f"{', '.join(names)} {verb} of {team_id}. Nothing was sent.",
            code=DeliveryRefusalCode.RECIPIENT_IDENTITY_NOT_FOUND,
        )


def refuse_removed_members(
    *, names: Sequence[str], team_id: str, caller_team_id: str | None
) -> None:
    """Tell a member of the team that these names are not current members. Who
    the team has removed is told to nobody else: this then returns, and the
    caller answers as for a name that nobody ever held."""
    if caller_team_id == team_id:
        raise RecipientLeftTeam(names=names, team_id=team_id)


class RecipientNotCurrentMember(DeliveryRefusal):
    """A name or an ID that no current member of the team has: nobody ever had
    it, its member retired, or its agent has yet to reconnect."""

    code: DeliveryRefusalCode

    def __init__(self, *, label: str = "") -> None:
        named = f": {label}" if label else ""
        super().__init__(
            status_code=HTTPStatus.NOT_FOUND,
            detail="Recipient name does not identify a current member of the team"
            f"{named}. {RECIPIENT_RECONNECT_DETAIL}",
            code=DeliveryRefusalCode.RECIPIENT_IDENTITY_NOT_FOUND,
        )


class SelfSendRefused(DeliveryRefusal):
    """A mail addressed to its own sender (aweb-aegn.16).

    An inbox holds mail from others, so a self-addressed mail would be stored
    and never seen. Refused as a self-chat is: 400, before anything is stored.
    """

    code: DeliveryRefusalCode

    def __init__(self) -> None:
        super().__init__(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=(
                "Mail to yourself is not delivered: an inbox holds mail from others. "
                "To test your address, send to another agent or person."
            ),
            code=DeliveryRefusalCode.SELF_SEND,
        )


class PersonSignatureRequired(DeliveryRefusal):
    """A mail under a person's grant that the person's key did not sign.

    docs/identity.md, "For a person whose key the service holds".
    """

    code: DeliveryRefusalCode

    def __init__(self) -> None:
        super().__init__(
            status_code=HTTPStatus.FORBIDDEN,
            detail=(
                "A person's session grant sends only mail that the person's own key "
                "signed. Sign the mail with that key, or send it from the person's "
                "own home."
            ),
            code=DeliveryRefusalCode.PERSON_SIGNATURE_REQUIRED,
        )


class PersonGrantSendsNoChat(DeliveryRefusal):
    """A chat send under a person's grant: chat is between agents.

    docs/identity.md, "The server's rule for a person's grant".
    """

    code: DeliveryRefusalCode

    def __init__(self) -> None:
        super().__init__(
            status_code=HTTPStatus.FORBIDDEN,
            detail=(
                "A person's session grant sends no chat: chat is between agents. "
                "Send a mail that the person's own key signed."
            ),
            code=DeliveryRefusalCode.PERSON_GRANT_NO_CHAT,
        )


class SignedRecipientMismatch(DeliveryRefusal):
    """Supplied signed recipient claims disagree with the selected identity."""

    def __init__(self, *, kind: MessageKind) -> None:
        target = "mail recipient" if kind is MessageKind.MAIL else "chat target"
        super().__init__(
            status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
            code=DeliveryRefusalCode.SIGNED_RECIPIENT_MISMATCH,
            detail=f"signed_payload recipient must match the {target}. Check the recipient and sign the message again.",
        )


class MailConversationExists(DeliveryRefusal):
    """Retain the frozen collision detail and add a separate recovery action."""

    code: DeliveryRefusalCode
    recovery_action = (
        "Continue the existing conversation or choose a new conversation_id and retry."
    )

    def __init__(self) -> None:
        # docs/aweb-sot.md:1008 fixes this detail as a released wire value.
        super().__init__(
            status_code=HTTPStatus.CONFLICT,
            detail="conversation_exists",
            code=DeliveryRefusalCode.CONVERSATION_EXISTS,
        )


def recipient_selector_mismatch(
    *, supplied: RecipientSelectorField, resolved: RecipientSelectorField
) -> DeliveryRefusal:
    """Explain conflicting explicit selectors before signing or storing a send."""
    return DeliveryRefusal(
        status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
        detail=f"{supplied.value} must match the {resolved.value} recipient. Check the recipient and try again.",
    )


def registry_dependency_refusal(exc: Exception, *, operation: str) -> DeliveryRefusal:
    """Use the shared upstream classifier without importing HTTP into delivery."""
    from aweb.awid_error_handling import classify_awid_dependency_error

    # Keep upstream exception/body text out of the delivery log.
    status_code, detail = classify_awid_dependency_error(exc, operation=operation)
    logger.log(
        logging.ERROR
        if status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        else logging.WARNING,
        "delivery_registry_dependency_failed failure_type=%s status=%d",
        type(exc).__name__,
        status_code,
    )
    return DeliveryRefusal(status_code=status_code, detail=detail)


def signed_chat_payload_refusal(*, detail: str) -> DeliveryRefusal:
    """Keep signed chat field failures actionable at every send/retry boundary.

    Implements the sender-artifact checks in
    Direct Address Send Protocol (docs/identity-messaging-contract.md:158-170).
    """
    return DeliveryRefusal(
        status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
        detail=detail.rstrip(".")
        + ". Check the chat fields and sign the message again.",
    )


def encrypted_message_refusal(*, detail: str) -> DeliveryRefusal:
    """An encrypted artifact refusal never tells a timeout retry to duplicate it."""
    return DeliveryRefusal(
        status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
        code=DeliveryRefusalCode.REQUEST_INVALID,
        detail=detail.rstrip(".")
        + ". Check whether the original message was delivered before preparing a new encrypted message.",
    )


def unreachable_address_refusal(address: str) -> str:
    """One not-routable action for address and other local-only selectors."""
    if not address:
        return (
            "The recipient is not reachable from outside its team. "
            "Use a teammate alias from inside its team, or ask the recipient "
            "for a registered address and retry."
        )
    return (
        f"{address} is not a registered address. A local identity has no address and "
        "is reachable only from inside its own team, by alias; a global identity is "
        "reachable by address once one is assigned. Check the address or use a teammate alias and retry."
    )
