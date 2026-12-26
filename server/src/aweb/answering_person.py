"""A removed person's agents stop being accepted (aweb-aegm.24).

Product spec v1, section 7, "Removal is real": removing a person from a team
revokes their certificate, and their agents stop being accepted by the team,
wherever they run. An agent's own team certificate names no person, so the
member's row records the person its verified ID chain answers to and that
person's certificate in the same team. The row's requests are then refused
once that certificate is revoked.

The person is resolved from a verified chain only: at live connect, and once
at the first ordinary request of a row whose recorded person is not the one
its chain names (a row connected before this was recorded, or an agent whose
owner changed). A person who holds no certificate in the team records no
certificate, and the agent is admitted as before.

The check is the team's cached revocation list, the same read and bound as
the agent's own certificate: a removal reaches a connected agent within that
cache's window (60 s fresh, 120 s at worst), at its next request.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass

from fastapi import HTTPException

from aweb.application_state import application_registry_client
from aweb.awid_error_handling import AWID_DEPENDENCY_ERRORS
from aweb.certificate_registration import (
    RegistrationMode,
    configured_registration_mode,
)
from aweb.team_registry import revoked_certificates
from aweb.team_scope import member_team_scope

logger = logging.getLogger(__name__)

REMOVED_MESSAGE = (
    "The person this agent answers to is no longer a member of this team, "
    "so the team no longer accepts this agent."
)


@dataclass(frozen=True)
class AnsweringPerson:
    """The person a member answers to and their certificate in the member's team.

    ``certificate_id`` is None when the person holds no certificate there.
    ``revoked`` marks a person whose only certificates in the team are revoked.
    ``machine_id`` is their computer that the member came through, if it came
    through one, and ``machine_domain`` the domain whose registry holds its ID.
    """

    did_aw: str
    certificate_id: str | None = None
    revoked: bool = False
    machine_id: str | None = None
    machine_domain: str | None = None


def person_removed() -> HTTPException:
    return HTTPException(
        status_code=403,
        detail={"code": "standing_denied", "message": REMOVED_MESSAGE},
    )


def _unavailable() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail={
            "code": "standing_unavailable",
            "message": "Whether the person this agent answers to is still a member "
            "of this team cannot be checked right now. Retry shortly.",
        },
        headers={"Retry-After": "5"},
    )


def nearest_human(id_chain_result: object, *, member_did_aw: str) -> str | None:
    """The person a verified chain result says this member answers to, or None.

    None for a member with no valid chain, for an outcome other than
    nearest_human, and for the person themselves.
    """
    if not isinstance(id_chain_result, Mapping):
        return None
    if (
        id_chain_result.get("outcome") != "nearest_human"
        or id_chain_result.get("identity_valid") is not True
    ):
        return None
    human = id_chain_result.get("human_id")
    if not isinstance(human, str) or not human or human == (member_did_aw or ""):
        return None
    return human


def nearest_machine(
    id_chain: object, *, human_did_aw: str | None
) -> tuple[str, str] | None:
    """The computer that a member came through, and its domain: the ID directly
    under the person in the member's verified chain, at whatever depth below it
    the member stands. None for a member that the person issued themselves, the
    computer's own ID among them."""
    if not isinstance(id_chain, Mapping):
        return None
    chain = [signed["certificate"] for signed in id_chain["certificates"]]
    ids = [certificate["id"] for certificate in chain]
    below = chain[ids.index(human_did_aw) + 1 :] if human_did_aw in ids else []
    if len(below) < 2:
        return None
    return below[0]["id"], below[0]["domain"]


async def resolve_answering_person(
    registry_client, *, team_id: str, did_aw: str
) -> AnsweringPerson:
    """The person's certificate in the team.

    The person's active certificate, from the certificate list this request's
    registration check has already read and cached, when the cached revocation
    list does not name it: no registry request of its own. Otherwise a fresh
    read of the team's certificates decides: the most recently issued active
    certificate that the revocation list does not name; with none active, the most recently issued revoked one; with
    none at all, no certificate.
    """
    domain, name = member_team_scope(team_id)
    try:
        # The same list and cache entry as the registration check.
        cached = await registry_client.list_team_certificates(
            domain,
            name,
            active_only=configured_registration_mode() is RegistrationMode.NOT_REQUIRED,
        )
    except AWID_DEPENDENCY_ERRORS as exc:
        logger.warning(
            "The certificates of team %s could not be read to resolve %s",
            team_id,
            did_aw,
            exc_info=True,
        )
        raise _unavailable() from exc
    active = sorted(
        (c for c in cached if c.member_did_aw == did_aw and c.revoked_at is None),
        key=lambda c: c.issued_at,
    )
    if active:
        newest = active[-1].certificate_id
        if newest not in await revoked_certificates(
            registry_client, team_id, certificate_ids=[newest]
        ):
            return AnsweringPerson(did_aw, newest)
    try:
        certificates = await registry_client.list_team_certificates_fresh(
            domain, name, active_only=False
        )
    except AWID_DEPENDENCY_ERRORS as exc:
        logger.warning(
            "The certificates of team %s could not be read to resolve %s",
            team_id,
            did_aw,
            exc_info=True,
        )
        raise _unavailable() from exc
    theirs = sorted(
        (c for c in certificates if c.member_did_aw == did_aw),
        key=lambda c: c.issued_at,
    )
    active = [c for c in theirs if c.revoked_at is None]
    if active:
        # A registry that lost a revocation gives the certificate as active;
        # this server goes on refusing one that it knew to be revoked.
        known = await revoked_certificates(
            registry_client,
            team_id,
            certificate_ids=[c.certificate_id for c in active],
        )
        active = [c for c in active if c.certificate_id not in known]
    if active:
        return AnsweringPerson(did_aw, active[-1].certificate_id)
    if theirs:
        return AnsweringPerson(did_aw, theirs[-1].certificate_id, revoked=True)
    return AnsweringPerson(did_aw)


async def require_answering_person(
    request,
    db,
    *,
    row,
    certificate_id: str,
    member_did_aw: str,
) -> None:
    """Refuse an ordinary request whose member answers to a removed person.

    ``db`` is the aweb database manager and ``row`` the member's projection,
    which the request has already read. A row with no recorded person, whose
    request carries no verified chain naming one, is admitted as before,
    with no registry read.
    """
    team_id = row["team_id"]
    depends_on = row["answers_to_certificate_id"]
    human = nearest_human(
        getattr(request.state, "id_chain_result", None), member_did_aw=member_did_aw
    )
    resolves = human is not None and human != row["answers_to_did_aw"]
    machine_id, machine_domain = nearest_machine(
        getattr(request.state, "id_chain", None), human_did_aw=human
    ) or (None, None)
    if human and not resolves and machine_id != row["answers_to_machine_id"]:
        # Connected before the computer was recorded, or moved to another one.
        await db.execute(
            """
            UPDATE {{tables.agents}}
            SET answers_to_machine_id = $2, answers_to_machine_domain = $3
            WHERE agent_id = $1
            """,
            row["agent_id"],
            machine_id,
            machine_domain,
        )
    if not resolves and not depends_on:
        return
    registry_client = application_registry_client(request.app.state)
    if resolves:
        person = await resolve_answering_person(
            registry_client, team_id=team_id, did_aw=human
        )
        await db.execute(
            """
            UPDATE {{tables.agents}}
            SET answers_to_did_aw = $2, answers_to_certificate_id = $3,
                answers_to_machine_id = $4, answers_to_machine_domain = $5
            WHERE agent_id = $1
            """,
            row["agent_id"],
            person.did_aw,
            person.certificate_id,
            machine_id,
            machine_domain,
        )
        depends_on = person.certificate_id
    if not depends_on:
        return
    # The team's cached revocation list: its window, outage grace and 503.
    revoked = await revoked_certificates(
        registry_client, team_id, certificate_ids=[depends_on]
    )
    if depends_on in revoked:
        logger.warning(
            "Refused certificate %s of team %s: the certificate %s of the person "
            "it answers to is revoked",
            certificate_id,
            team_id,
            depends_on,
        )
        raise person_removed()
