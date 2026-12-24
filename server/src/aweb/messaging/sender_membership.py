"""Read-time delivery-team membership, independent of message claims."""

import logging
from enum import StrEnum
from uuid import UUID

from awid.registry import TeamCertificateStanding
from fastapi import HTTPException, Request
from pydantic import BaseModel

from aweb.application_state import (
    RegistryClientUnavailable,
    application_registry_client,
)
from aweb.config import require_member_standing
from aweb.identity_binding import IdentityProjectionField, verified_identity_field_sql
from aweb.member_team_key import (
    CertificateStandingState,
    current_member,
    member_key_columns_sql,
    read_certificate_standings,
)
from aweb.service_errors import AuthenticationError
from aweb.team_registry import certificate_status_standings


logger = logging.getLogger(__name__)


class SenderMembershipState(StrEnum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    UNKNOWN = "unknown"


class SenderMembership(BaseModel):
    # The team of the member row, and empty when no row was found or read: the
    # delivery team is not a statement about a sender the server does not hold.
    team_id: str = ""
    member_did_aw: str | None = None
    state: SenderMembershipState = SenderMembershipState.UNKNOWN
    # The member row's current did:key, set only when ``state`` is active: a
    # reader compares it with the signing key, so mail signed before a
    # replace-key does not verify (aweb-aegq.3.1).
    member_did_key: str | None = None
    # The member row's current alias, set with ``member_did_key``: a reader
    # checks that the signed sender name is this member's, so the signed
    # name still binds to the signing key at read time (aweb-aegq.3.1).
    member_alias: str | None = None


async def sender_memberships(
    request: Request | None,
    db,
    rows,
    *,
    member_rows: list[dict] | None = None,
) -> dict[tuple[str, str], SenderMembership]:
    """Project only stored sender IDs in their stored delivery teams.

    Call only after participant authorization. Missing provenance or unavailable
    revocation state cannot establish active membership. No roster discovery.
    ``member_rows`` are the senders' agent rows when the caller read them with
    its messages; otherwise they are read here.
    """
    keys = {
        (str(r.get("team_id") or ""), str(r.get("from_agent_id") or "")) for r in rows
    }
    result = {key: SenderMembership() for key in keys}
    if request is None:
        return result
    ids = [UUID(agent) for team, agent in keys if team and agent]
    if not ids:
        return result
    members = (
        member_rows
        if member_rows is not None
        else await db.get_manager("aweb").fetch_all(
            f"""SELECT a.agent_id, a.team_id, {verified_identity_field_sql(IdentityProjectionField.STABLE_DID, agent="a")} AS did_aw, a.did_key, a.alias, a.status, a.deleted_at, a.certificate_id, """
            + member_key_columns_sql("a")
            + " "
            "FROM {{tables.agents}} AS a WHERE a.agent_id = ANY($1::uuid[])",
            ids,
        )
    )
    pending: dict[str, list[tuple[str, SenderMembership]]] = {}
    current_keys: list[tuple[SenderMembership, str | None, str | None]] = []
    for member in members:
        key = (str(member["team_id"]), str(member["agent_id"]))
        if key not in result:
            continue
        projection = result[key]
        projection.team_id = key[0]
        projection.member_did_aw = str(member.get("did_aw") or "").strip() or None
        current_keys.append(
            (
                projection,
                str(member.get("did_key") or "").strip() or None,
                str(member.get("alias") or "").strip() or None,
            )
        )
        if not current_member(member):
            projection.state = SenderMembershipState.INACTIVE
            continue
        certificate_id = str(member.get("certificate_id") or "").strip()
        if certificate_id:
            pending.setdefault(key[0], []).append((certificate_id, projection))
    if require_member_standing():
        await _project_certificate_statuses(request, pending)
        return _with_current_keys(result, current_keys)
    for team, projections in pending.items():
        try:
            standing = await read_certificate_standings(
                application_registry_client(request.app.state),
                team,
                {certificate_id for certificate_id, _ in projections},
                request=request,
            )
        except AuthenticationError:
            logger.warning("Sender membership has invalid team scope", exc_info=True)
            continue
        except (HTTPException, RegistryClientUnavailable):
            logger.warning("Sender certificate standing unavailable", exc_info=True)
            continue
        for certificate_id, projection in projections:
            state = standing[certificate_id].state
            if state is CertificateStandingState.ACTIVE:
                projection.state = SenderMembershipState.ACTIVE
            elif state is not CertificateStandingState.UNAVAILABLE:
                projection.state = SenderMembershipState.INACTIVE
    return _with_current_keys(result, current_keys)


def _with_current_keys(
    result: dict[tuple[str, str], SenderMembership],
    current_keys: list[tuple[SenderMembership, str | None, str | None]],
) -> dict[tuple[str, str], SenderMembership]:
    """Each active projection carries its row's current did:key and alias; no other does."""
    for projection, did_key, alias in current_keys:
        if projection.state is SenderMembershipState.ACTIVE:
            projection.member_did_key = did_key
            projection.member_alias = alias
    return result


async def _project_certificate_statuses(
    request: Request, pending: dict[str, list[tuple[str, SenderMembership]]]
) -> None:
    """Under member standing, each sender's exact certificate status.

    A question about specific sender certificates, answered one bounded
    status read per distinct certificate (aweb-adyx.10.4), never the team's
    revocation or certificate list. An unavailable status leaves the sender
    unknown.
    """
    for team, projections in pending.items():
        try:
            standings = await certificate_status_standings(
                application_registry_client(request.app.state),
                team,
                {certificate_id for certificate_id, _ in projections},
            )
        except AuthenticationError:
            logger.warning("Sender membership has invalid team scope", exc_info=True)
            continue
        except RegistryClientUnavailable:
            logger.warning("Sender certificate status unavailable", exc_info=True)
            continue
        for certificate_id, projection in projections:
            standing = standings[certificate_id]
            if standing is TeamCertificateStanding.ACTIVE:
                projection.state = SenderMembershipState.ACTIVE
            elif standing is not None:
                projection.state = SenderMembershipState.INACTIVE
