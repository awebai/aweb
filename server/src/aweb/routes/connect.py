"""POST /v1/connect — agent auto-provisioning via team certificate.

Called by `aw init`. Auto-provisions team and agent rows from the
verified certificate, creates or updates a workspace.
"""

from __future__ import annotations

from aweb.alias_allocator import extract_name_prefix
from aweb.member_team_key import current_member_sql

import json
import logging
import uuid
from dataclasses import dataclass, replace
from enum import StrEnum
from collections.abc import Awaitable, Callable
from typing import Any

import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pgdbm import AsyncDatabaseManager, TransactionManager
from pgdbm.errors import QueryError
from awid.log import canonical_server_origin
from awid.registry import RegistryError
from awid.team_certificate import decode_team_certificate
from awid.team_ids import parse_team_id
from pydantic import BaseModel, Field

from aweb.answering_person import (
    AnsweringPerson,
    nearest_human,
    nearest_machine,
    person_removed,
    resolve_answering_person,
)
from aweb.application_state import application_registry_client
from aweb.certificate_auth import VerifiedCertificateGeneration
from aweb.config import require_member_standing
from aweb.controller_import import VerifiedControllerImportMember
from aweb.coordination.workspace_registry import ensure_repo
from aweb.deps import get_db, get_redis
from aweb.presence_due import note_presence
from aweb.human_kind import IdentityKindObservation, human_predicate_sql
from aweb.identity_binding import (
    IdentityBinding,
    lock_identity_rows,
    refresh_projection_binding,
)
from aweb.live_authority import LiveAuthority
from aweb.removed_member_name import removed_name_holder, retire_removed_name_holder
from aweb.identity_scope import normalize_identity_scope
from aweb.inbound_modes import (
    INBOUND_MODE_OPEN,
    INBOUND_MODE_TEAM_AND_CONTACTS,
    effective_inbound_mode,
    set_identity_inbound_mode,
)
from aweb.service_errors import ServiceError, ValidationError
from aweb.team_admission import admit_team
from aweb.standing_admission import (
    AdmittedStatement,
    StandingFeeds,
    admit_connect_id_statement,
    cross_issuer_identity_registry,
    standing_unavailable,
)
from aweb.team_auth_deps import get_team_identity, verify_request_certificate
from aweb.id_chain_auth import SUPERSEDED_ID_CHAIN_RECOVERY

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1", tags=["connect"])


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------


class ConnectRequest(BaseModel):
    hostname: str = Field(default="", max_length=256)
    workspace_path: str = Field(default="", max_length=1024)
    repo_origin: str = Field(default="", max_length=1024)
    human_name: str = Field(default="", max_length=64)
    agent_type: str = Field(default="agent", max_length=32)


class ConnectResponse(BaseModel):
    agent_type: str = "agent"
    team_id: str
    alias: str
    agent_id: str
    workspace_id: str


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


class _ProfileUpdate(StrEnum):
    RECONNECT = "reconnect"
    IMPORT = "import"


class WorkspaceContact(StrEnum):
    """The observed contact a constructor caller can attest to."""

    NONE = "none"
    SIGNED_CONNECT = "signed_connect"
    PERSON_SESSION = "person_session"
    OBSERVED_REFRESH = "observed_refresh"


class WorkspaceProfile(StrEnum):
    """Host-requested kinds for an admitted workspace without a repository."""

    MANUAL = "manual"
    HOSTED_MCP = "hosted_mcp"


@dataclass(frozen=True)
class _ConnectedWorkspace:
    workspace_id: str
    workspace_type: str


@dataclass(frozen=True, kw_only=True)
class PlannedIdentityIds:
    """Exact retained creation resources; these IDs grant no identity authority."""

    agent_id: uuid.UUID
    workspace_id: uuid.UUID

    def __post_init__(self) -> None:
        if not isinstance(self.agent_id, uuid.UUID) or not isinstance(
            self.workspace_id, uuid.UUID
        ):
            raise TypeError("Pass UUID values for the planned agent and workspace IDs.")


class PlannedIdentityConflict(ServiceError):
    """The retained IDs differ from the identity the constructor would reuse."""

    status_code = 409
    code = "planned_identity_conflict"

    def __init__(self) -> None:
        self.message = "Reload the retained creation request and use its exact agent and workspace IDs."
        super().__init__({"code": self.code, "message": self.message})


def _require_planned_id(actual: uuid.UUID | str, planned: uuid.UUID | None) -> None:
    if planned is not None and str(actual) != str(planned):
        raise PlannedIdentityConflict()


class ConnectIdentityRefusalReason(StrEnum):
    """Stable refusal codes returned by the native identity constructor."""

    BINDING_MISMATCH = "identity_binding_mismatch"
    KIND_MISMATCH = "identity_kind_mismatch"
    GENERATION_MISMATCH = "certificate_generation_mismatch"
    GENERATION_STALE = "certificate_generation_stale"
    IMPORT_MISMATCH = "controller_import_mismatch"
    IMPORT_STALE = "controller_import_stale"


class ConnectIdentityRefusal(ValueError):
    """A verified observation does not describe the identity being connected."""

    def __init__(self, reason: ConnectIdentityRefusalReason) -> None:
        super().__init__(reason.value)
        self.reason = reason
        messages = {
            ConnectIdentityRefusalReason.BINDING_MISMATCH: "Verify the certificate's exact identity and address before connecting this agent.",
            ConnectIdentityRefusalReason.KIND_MISMATCH: "Verify the certificate's exact identity kind before connecting this agent.",
            ConnectIdentityRefusalReason.GENERATION_MISMATCH: "Use the verified generation's exact certificate claims and current team key, then retry connecting.",
        }
        messages[ConnectIdentityRefusalReason.GENERATION_STALE] = (
            "Verify the retained certificate under the team's current controller key, then retry connecting."
        )
        messages[ConnectIdentityRefusalReason.IMPORT_MISMATCH] = (
            "Use the checked import's exact live member and controller fields, then retry importing."
        )
        messages[ConnectIdentityRefusalReason.IMPORT_STALE] = (
            "Read and verify the import again under the team's current controller, then retry importing."
        )
        self.message = messages[reason]


def _require_matching_admission_fields(
    *,
    supplied: dict[str, str] | None,
    supplied_team_key: str | None,
    checked: dict[str, str],
    reason: ConnectIdentityRefusalReason,
) -> None:
    """Accompanying fields constrain a checked proof; they cannot replace it."""
    if supplied_team_key is not None and supplied_team_key != checked["team_did_key"]:
        raise ConnectIdentityRefusal(reason)
    if supplied is None:
        return
    for field in (
        "team_id",
        "team_did_key",
        "alias",
        "did_key",
        "member_did_key",
        "certificate_id",
        "member_did_aw",
        "member_address",
    ):
        if field not in supplied:
            continue
        value, expected = supplied[field], checked.get(field, "")
        if field in ("member_did_aw", "member_address"):
            value, expected = value or "", expected or ""
        if value != expected:
            raise ConnectIdentityRefusal(reason)
    if "identity_scope" in supplied or "lifetime" in supplied:
        scope = normalize_identity_scope(
            supplied.get("identity_scope") or supplied.get("lifetime")
        )
        expected = normalize_identity_scope(
            checked.get("identity_scope") or checked.get("lifetime")
        )
        if scope != expected:
            raise ConnectIdentityRefusal(reason)


class AliasConflictError(ValueError):
    """Raised when a connect would give an alias or a did_key two owners.

    code is the stable wire code: alias_active when another active agent holds
    the alias, alias_mismatch when the did_key or the did:aw is already bound
    to another alias in the team, member_key_changed when another key took the
    member's row while the connect was verified.
    """

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class StandingIdentityEvidence:
    """Identity evidence a live connect verified, kept for standing reuse.

    ``issuer`` is the registry selected for the identity's own domain; the
    server reuses this evidence for ordinary admission only where that
    registry is the team's standing issuer (docs/awid-sot.md, the commit
    rule). ``id_chain`` and ``id_chain_result`` are the verified chain and
    the verifier's result, including the nearest human.
    """

    did_aw: str | None
    address: str | None
    issuer: str | None
    id_chain: Any
    id_chain_result: dict | None
    id_standing: IDStanding | None = None


@dataclass(frozen=True)
class IDStanding:
    """The cross-issuer ID statement this live connect verified.

    Its handle is the identity issuer's handle for the binding of the
    member's nearest registered identity, whose exact certificate digest and
    key ordinary admission matches the ID statement against
    (docs/team-auth-envelope-v2.md, "Ordinary member standing"). The receipt
    keeps the statement's original expiry and feed decision, so the write
    that records the handle can re-decide it after its lock waits.
    """

    certificate_sha256: str
    did_key: str
    receipt: AdmittedStatement
    feeds: StandingFeeds

    @property
    def handle(self) -> str:
        return self.receipt.statement.handle

    def recheck(self) -> None:
        """Re-decide the statement against its applied feed; no registry I/O."""
        self.receipt.recheck(self.feeds.clock())


@dataclass(frozen=True)
class _StandingRow:
    fingerprint: str
    issuer: str
    identity: StandingIdentityEvidence | None


def _recheck_id_standing(standing: _StandingRow | None) -> None:
    """Refuse the write if the carried ID statement no longer admits.

    Called after the member-row lock and immediately before the write that
    records the handle: a statement that expired, or whose handle a feed
    deny reached, while this connect waited is not recorded.
    """
    identity = None if standing is None else standing.identity
    if identity is not None and identity.id_standing is not None:
        identity.id_standing.recheck()


def _standing_columns(standing: _StandingRow | None) -> tuple:
    if standing is None:
        return (None,) * 10
    identity = standing.identity or StandingIdentityEvidence(
        None, None, None, None, None
    )
    id_standing = identity.id_standing
    return (
        standing.fingerprint,
        standing.issuer,
        identity.did_aw or None,
        identity.address or None,
        identity.issuer,
        None if identity.id_chain is None else json.dumps(identity.id_chain),
        None
        if identity.id_chain_result is None
        else json.dumps(identity.id_chain_result),
        None if id_standing is None else id_standing.certificate_sha256,
        None if id_standing is None else id_standing.did_key,
        None if id_standing is None else id_standing.handle,
    )


async def _first_as_person(db, did_aw: str) -> bool:
    """Whether no live row of this identity is a verified person's yet."""
    if not str(did_aw or "").startswith("did:aw:"):
        return False
    return not await db.fetch_value(
        f"""
        SELECT EXISTS (
            SELECT 1 FROM {{{{tables.agents}}}}
            WHERE did_aw = $1 AND deleted_at IS NULL AND {human_predicate_sql()}
        )
        """,
        did_aw,
    )


async def _close_unchosen_open_mode(db, did_aw: str) -> str:
    """The identity's mode at its first connect verified as a person.

    A row made before the person was verified got an agent's default, which
    the person did not choose: `open` becomes `team_and_contacts` on every
    live row. A stricter mode stays. Returns the mode a new row takes.
    """
    mode = await effective_inbound_mode(
        db, did_aw, for_update=True, default=INBOUND_MODE_TEAM_AND_CONTACTS
    )
    if mode != INBOUND_MODE_OPEN:
        return mode
    await set_identity_inbound_mode(db, did_aw, INBOUND_MODE_TEAM_AND_CONTACTS)
    return INBOUND_MODE_TEAM_AND_CONTACTS


async def _held_key(request: Request, db) -> str | None:
    """The key that holds the name of this request's certificate in its team.

    Read before the registry is asked, from a certificate that is not verified
    yet: it only says which key a later move may replace.
    """
    try:
        claims = decode_team_certificate(
            request.headers.get("X-AWID-Team-Certificate", "")
        )
    except ValueError:
        return None
    return await db.fetch_value(
        "SELECT did_key FROM {{tables.agents}} "
        "WHERE team_id = $1 AND alias = $2 AND deleted_at IS NULL",
        str(claims.get("team_id") or ""),
        str(claims.get("alias") or ""),
    )


async def _member_under_new_key(
    db, *, team_id: str, alias: str, did_aw: str, held_did_key: str | None
):
    """The team's live row of this permanent ID, for a connect under a new key.

    The same permanent ID under a new key is the same member: its row keeps its
    agent ID and what hangs on it (docs/aweb-sot.md, "Certificate reissuance").
    ``did_aw`` is the connect's verified ID. The row's own verification mark is
    not asked, since a connect in another team under the new key clears it.

    The row moves only from ``held_did_key``, the key that was read before the
    registry was asked: a connect that asked before another key took the row
    does not take it back.
    """
    row = await db.fetch_one(
        """
        SELECT agent_id, did_key, alias, human_name, agent_type, human_verified_key
        FROM {{tables.agents}}
        WHERE team_id = $1 AND did_aw = $2 AND deleted_at IS NULL
        ORDER BY alias = $3 DESC, agent_id
        LIMIT 1 FOR UPDATE
        """,
        team_id,
        did_aw,
        alias,
    )
    if row is None:
        return None
    if row["alias"] != alias:
        raise AliasConflictError(
            f"{did_aw} is already in team {team_id} as {row['alias']!r}: connect "
            "with a certificate for that name",
            code="alias_mismatch",
        )
    if held_did_key is None:
        return None
    if row["did_key"] != held_did_key:
        raise AliasConflictError(
            f"the key of {alias!r} in team {team_id} changed meanwhile: connect again",
            code="member_key_changed",
        )
    # The old key's session lease ends with it. Its session grants end by
    # themselves, with the certificate that issued them, and its encryption keys
    # are given out only beside the key that signed them.
    await db.execute(
        "DELETE FROM {{tables.session_admission_leases}} "
        "WHERE team_id = $1 AND principal_agent_id = $2",
        team_id,
        row["agent_id"],
    )
    return row


async def _ensure_agent(
    db: AsyncDatabaseManager | TransactionManager,
    team_id: str,
    did_key: str,
    did_aw: str,
    address: str,
    alias: str,
    identity_scope: str,
    human_name: str,
    agent_type: str,
    certificate_id: str,
    human_verified_key: str | None,
    accepted_team_did_key: str,
    planned_agent_id: uuid.UUID | None = None,
    profile_update: _ProfileUpdate = _ProfileUpdate.RECONNECT,
    identity_kind: IdentityKindObservation | None = None,
    standing_credential: _StandingRow | None = None,
    answers_to: AnsweringPerson | None = None,
    held_did_key: str | None = None,
) -> str:
    """Find or create the agent row. Returns agent_id as string.

    answers_to is the person this connect's verified chain names, with their
    certificate in this team. A connect that names none leaves the row's
    recorded person in place: only a verified chain replaces it.

    did_aw and address come from independently verified identity bindings. Empty strings are stored as NULL (local
    certificates do not carry these fields).
    """

    stored_certificate_id = (
        certificate_id
        if profile_update is _ProfileUpdate.IMPORT
        else (certificate_id or "").strip() or None
    )
    # The live-checked credential and identity evidence, or none: a write
    # without them leaves no earlier credential's standing binding.
    standing_values = _standing_columns(standing_credential)
    person_values = (
        (None, None)
        if answers_to is None
        else (answers_to.did_aw, answers_to.certificate_id)
    )
    machine_values = (
        (None, None)
        if answers_to is None
        else (answers_to.machine_id, answers_to.machine_domain)
    )

    async def _update_existing_agent(existing_agent) -> str:
        _require_planned_id(existing_agent["agent_id"], planned_agent_id)
        existing_alias = existing_agent["alias"]
        if existing_alias != alias:
            raise AliasConflictError(
                f"cert claims alias {alias!r} but did_key is already bound to alias {existing_alias!r} in team {team_id}",
                code="alias_mismatch",
            )
        if profile_update is _ProfileUpdate.IMPORT:
            effective_name = existing_agent["human_name"]
            if identity_kind is None:
                effective_type = existing_agent["agent_type"]
                effective_human_key = existing_agent["human_verified_key"]
            else:
                effective_type, effective_human_key = agent_type, human_verified_key
        else:
            effective_name = human_name
            effective_type, effective_human_key = agent_type, human_verified_key
        first_as_person = bool(effective_human_key) and await _first_as_person(
            db, did_aw
        )
        _recheck_id_standing(standing_credential)
        await db.execute(
            """
            UPDATE {{tables.agents}}
            SET did_aw = $1, address = $2, identity_scope = $3, human_name = $4,
                agent_type = $5, status = 'active', certificate_id = $7, did_aw_verified_key = $8, human_verified_key = $9,
                accepted_team_did_key = $10, standing_certificate_sha256 = $11,
                standing_issuer = $12, standing_did_aw = $13, standing_address = $14,
                standing_identity_issuer = $15, standing_id_chain = $16::jsonb,
                standing_id_chain_result = $17::jsonb,
                standing_id_certificate_sha256 = $18, standing_id_did_key = $19,
                standing_id_handle = $20,
                answers_to_certificate_id = CASE
                    WHEN $21::text IS NULL THEN answers_to_certificate_id ELSE $22
                END,
                answers_to_did_aw = COALESCE($21, answers_to_did_aw),
                answers_to_machine_id = CASE
                    WHEN $21::text IS NULL THEN answers_to_machine_id ELSE $24
                END,
                answers_to_machine_domain = CASE
                    WHEN $21::text IS NULL THEN answers_to_machine_domain ELSE $25
                END,
                did_key = $23
            WHERE agent_id = $6
            """,
            did_aw or None,
            address or None,
            identity_scope,
            effective_name,
            effective_type,
            existing_agent["agent_id"],
            stored_certificate_id,
            did_key if did_aw else None,
            effective_human_key,
            accepted_team_did_key,
            *standing_values,
            *person_values,
            did_key,
            *machine_values,
        )
        if first_as_person:
            await _close_unchosen_open_mode(db, did_aw)
        return str(existing_agent["agent_id"])

    existing_agent = await db.fetch_one(
        """
        SELECT agent_id, alias, human_name, agent_type, human_verified_key FROM {{tables.agents}}
        WHERE team_id = $1 AND did_key = $2 AND deleted_at IS NULL FOR UPDATE
        """,
        team_id,
        did_key,
    )
    if existing_agent is None and did_aw:
        existing_agent = await _member_under_new_key(
            db,
            team_id=team_id,
            alias=alias,
            did_aw=did_aw,
            held_did_key=held_did_key,
        )
    if existing_agent:
        return await _update_existing_agent(existing_agent)

    existing_alias = await db.fetch_one(
        """
        SELECT agent_id, did_key FROM {{tables.agents}}
        WHERE team_id = $1 AND alias = $2 AND deleted_at IS NULL
        """,
        team_id,
        alias,
    )
    if existing_alias and existing_alias["did_key"] != did_key:
        raise AliasConflictError(
            f"alias {alias!r} is already in use by another active agent in team {team_id}",
            code="alias_active",
        )

    # A person's address takes mail from their teams and contacts until they
    # open it; an agent's is open (docs/mail-and-chat.md, "Who can write to a
    # person"). The mode is the identity's: a later team keeps the one it has.
    inbound_mode = (
        INBOUND_MODE_TEAM_AND_CONTACTS if human_verified_key else INBOUND_MODE_OPEN
    )
    if str(did_aw or "").startswith("did:aw:"):
        if human_verified_key and await _first_as_person(db, did_aw):
            inbound_mode = await _close_unchosen_open_mode(db, did_aw)
        else:
            inbound_mode = await effective_inbound_mode(
                db, did_aw, for_share=True, default=inbound_mode
            )
    agent_id = planned_agent_id or uuid.uuid4()
    _recheck_id_standing(standing_credential)
    try:
        async with db.transaction() as insert_tx:
            await insert_tx.execute(
                """
                INSERT INTO {{tables.agents}}
                    (agent_id, team_id, did_key, did_aw, address,
                     alias, identity_scope, human_name, agent_type, inbound_mode,
                     certificate_id, did_aw_verified_key, human_verified_key, accepted_team_did_key,
                     name_prefix, standing_certificate_sha256, standing_issuer,
                     standing_did_aw, standing_address, standing_identity_issuer,
                     standing_id_chain, standing_id_chain_result,
                     standing_id_certificate_sha256, standing_id_did_key,
                     standing_id_handle, answers_to_did_aw, answers_to_certificate_id,
                     answers_to_machine_id, answers_to_machine_domain)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $12, $10, $11, $13, $14,
                        $15, $16, $17, $18, $19, $20, $21::jsonb, $22::jsonb,
                        $23, $24, $25, $26, $27, $28, $29)
                ON CONFLICT (team_id, did_key) WHERE deleted_at IS NULL DO NOTHING
                """,
                agent_id,
                team_id,
                did_key,
                did_aw or None,
                address or None,
                alias,
                identity_scope,
                human_name,
                agent_type,
                stored_certificate_id,
                did_key if did_aw else None,
                inbound_mode,
                human_verified_key,
                accepted_team_did_key,
                extract_name_prefix(alias),
                *standing_values,
                *person_values,
                *machine_values,
            )
    except (QueryError, asyncpg.exceptions.UniqueViolationError) as exc:
        if isinstance(exc, QueryError) and not isinstance(
            exc.__cause__, asyncpg.exceptions.UniqueViolationError
        ):
            raise
        existing_agent = await db.fetch_one(
            """
            SELECT agent_id, alias, human_name, agent_type, human_verified_key FROM {{tables.agents}}
            WHERE team_id = $1 AND did_key = $2 AND deleted_at IS NULL FOR UPDATE
            """,
            team_id,
            did_key,
        )
        if existing_agent:
            try:
                return await _update_existing_agent(existing_agent)
            except AliasConflictError as conflict:
                raise conflict from exc
        existing_alias = await db.fetch_one(
            """
            SELECT agent_id, did_key FROM {{tables.agents}}
            WHERE team_id = $1 AND alias = $2 AND deleted_at IS NULL
            """,
            team_id,
            alias,
        )
        if existing_alias and existing_alias["did_key"] != did_key:
            raise AliasConflictError(
                f"alias {alias!r} is already in use by another active agent in team {team_id}",
                code="alias_active",
            ) from exc
        if planned_agent_id is not None:
            raise PlannedIdentityConflict() from exc
        raise

    row = await db.fetch_one(
        """
        SELECT agent_id, alias, human_name, agent_type, human_verified_key FROM {{tables.agents}}
        WHERE team_id = $1 AND did_key = $2 AND deleted_at IS NULL FOR UPDATE
        """,
        team_id,
        did_key,
    )
    assert (
        row is not None
    )  # The insert or its locked existing winner supplies this row.
    if row["alias"] != alias:
        raise AliasConflictError(
            f"cert claims alias {alias!r} but did_key is already bound to alias {row['alias']!r} in team {team_id}",
            code="alias_mismatch",
        )
    _require_planned_id(row["agent_id"], planned_agent_id)
    return str(row["agent_id"])


async def _lock_reconnecting_workspace(db, *, team_id: str, alias: str) -> None:
    """Take the selected workspace before member writes, matching lifecycle order.

    docs/aweb-sot.md:1242-1244 locks cleanup workspaces before member/claim
    mutations. A reconnect must not hold its agent while waiting for a cleanup
    that already holds this workspace and needs that agent. These storage locks
    grant no identity or membership authority.
    """
    await db.fetch_all(
        "SELECT workspace_id FROM {{tables.workspaces}} "
        "WHERE team_id=$1 AND alias=$2 AND deleted_at IS NULL "
        "ORDER BY workspace_id FOR UPDATE",
        team_id,
        alias,
    )


async def _ensure_workspace(
    db: AsyncDatabaseManager | TransactionManager,
    team_id: str,
    agent_id: str,
    alias: str,
    hostname: str,
    workspace_path: str,
    repo_origin: str,
    human_name: str,
    planned_workspace_id: uuid.UUID | None = None,
    workspace_profile: WorkspaceProfile | None = None,
    profile_update: _ProfileUpdate = _ProfileUpdate.RECONNECT,
    contact: WorkspaceContact = WorkspaceContact.NONE,
) -> _ConnectedWorkspace:
    """Find or create a workspace row. Returns workspace_id as string.

    On reconnect (same team_id + alias), updates the existing workspace
    with fresh hostname/path/agent_id info.
    """
    repo_id = None
    if repo_origin:
        repo_id = await _ensure_repo(db, team_id, repo_origin)

    async def _get_existing_workspace():
        return await db.fetch_one(
            """
            SELECT workspace_id, agent_id, repo_id, workspace_type FROM {{tables.workspaces}}
            WHERE team_id = $1 AND alias = $2 AND deleted_at IS NULL
            """,
            team_id,
            alias,
        )

    async def _update_existing_workspace(existing) -> _ConnectedWorkspace:
        workspace_id = existing["workspace_id"]
        _require_planned_id(workspace_id, planned_workspace_id)
        if profile_update is _ProfileUpdate.IMPORT:
            return _ConnectedWorkspace(str(workspace_id), existing["workspace_type"])
        if repo_id is not None or existing["repo_id"] is not None:
            workspace_type = "agent"
        elif workspace_profile is not None:
            workspace_type = workspace_profile.value
        else:
            workspace_type = existing["workspace_type"]
        await db.execute(
            """
            UPDATE {{tables.workspaces}}
            SET hostname = $1, workspace_path = $2,
                human_name = $3, repo_id = COALESCE($4, repo_id),
                agent_id = $5, last_seen_at = CASE
                    WHEN $8 IN ('signed_connect', 'person_session')
                        OR ($8 = 'observed_refresh' AND last_seen_at IS NOT NULL)
                    THEN NOW()
                    ELSE last_seen_at
                END,
                updated_at = NOW(), workspace_type = $7
            WHERE workspace_id = $6
            """,
            hostname,
            workspace_path,
            human_name,
            repo_id,
            uuid.UUID(agent_id),
            workspace_id,
            workspace_type,
            contact.value,
        )
        return _ConnectedWorkspace(str(workspace_id), workspace_type)

    existing = await _get_existing_workspace()
    if existing:
        if str(existing["agent_id"]) != agent_id:
            raise AliasConflictError(
                f"alias {alias!r} is already in use by another active agent in team {team_id}",
                code="alias_active",
            )
        return await _update_existing_workspace(existing)

    workspace_id = planned_workspace_id or uuid.uuid4()
    if repo_id is not None:
        workspace_type = "agent"
    elif workspace_profile is not None:
        workspace_type = workspace_profile.value
    else:
        workspace_type = "manual"
    try:
        async with db.transaction() as insert_tx:
            row = await insert_tx.fetch_one(
                """
                INSERT INTO {{tables.workspaces}}
                    (workspace_id, team_id, agent_id, repo_id, alias, human_name,
                     hostname, workspace_path, workspace_type, last_seen_at,
                     name_prefix)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $10 = 'signed_connect' THEN NOW() END, $11)
                RETURNING workspace_id
                """,
                workspace_id,
                team_id,
                uuid.UUID(agent_id),
                repo_id,
                alias,
                human_name,
                hostname,
                workspace_path,
                workspace_type,
                contact.value,
                extract_name_prefix(alias),
            )
        assert row is not None  # This INSERT always returns the workspace it created.
        return _ConnectedWorkspace(str(row["workspace_id"]), workspace_type)
    except (QueryError, asyncpg.exceptions.UniqueViolationError) as exc:
        if isinstance(exc, QueryError) and not isinstance(
            exc.__cause__, asyncpg.exceptions.UniqueViolationError
        ):
            raise
        existing = await _get_existing_workspace()
        if existing and str(existing["agent_id"]) == agent_id:
            return await _update_existing_workspace(existing)
        if planned_workspace_id is not None and existing is None:
            raise PlannedIdentityConflict() from exc
        raise AliasConflictError(
            f"alias {alias!r} is already in use by another active agent in team {team_id}",
            code="alias_active",
        ) from exc


async def _ensure_repo(
    db: AsyncDatabaseManager | TransactionManager,
    team_id: str,
    repo_origin: str,
) -> str:
    """Find or create a repo row. Returns repo id."""
    try:
        return await ensure_repo(db, team_id, repo_origin)
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail=f"invalid repo_origin: {exc}"
        ) from exc


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


async def connect_agent(
    *,
    db: AsyncDatabaseManager,
    cert_info: dict[str, str] | None = None,
    team_did_key: str | None = None,
    hostname: str,
    workspace_path: str,
    repo_origin: str,
    human_name: str,
    agent_type: str,
    identity_binding: IdentityBinding | None = None,
    identity_kind: IdentityKindObservation | None = None,
    planned_ids: PlannedIdentityIds | None = None,
    generation: VerifiedCertificateGeneration | None = None,
    controller_import: VerifiedControllerImportMember | None = None,
    workspace_profile: WorkspaceProfile | None = None,
    contact: WorkspaceContact = WorkspaceContact.NONE,
    standing_issuer: str | None = None,
    standing_identity: StandingIdentityEvidence | None = None,
    live_authority: LiveAuthority | None = None,
    answers_to: AnsweringPerson | None = None,
    release_name: Callable[[Any], Awaitable[bool]] | None = None,
    held_did_key: str | None = None,
) -> dict[str, Any]:
    """Auto-provision team + agent + workspace from certificate info.

    Args:
        db: The aweb database manager.
        cert_info: Verified team membership fields; member identity fields are claims.
        identity_binding: Exact fresh observation from observe_identity_binding,
            obtained before the caller opens its transaction. Required for global
            identity/address claims. This function performs no registry I/O.
        team_did_key: The team's public key from awid registry.
        hostname: Agent's hostname.
        workspace_path: Agent's workspace path.
        repo_origin: Git remote URL (empty if none).
        human_name: Agent display name.
        agent_type: Non-authoritative runtime label; a human claim alone is ignored.
        identity_kind: Exact-subject observation from the public ID-chain verifier.
        planned_ids: Retained creation IDs; existing projections must match both exactly.
        workspace_profile: Explicit non-repository kind; an existing repository
            always keeps agent kind. Omission preserves an existing workspace kind.
        contact: Signed connect records contact on insert and update. A current
            person session refreshes an existing row. An observed refresh updates
            an existing row only once contact has already been recorded.
        controller_import: Actual live APPLY member from verify_controller_import.
            It is separate from generation/request proof, needs independent global
            binding/kind observations and preserves existing profiles on reuse.
        generation: Actual current-controller proof from verify_certificate_generation.
            Its immutable claims and verified key replace issuer-supplied mint fields.
            Registration status remains separate. Acquire this proof before locks;
            this constructor performs no registry read or certificate reparse.
        standing_issuer: The registry origin the caller selected for the team's
            domain during this live check. With the checked certificate's
            fingerprint it makes the row positive standing evidence
            (docs/aweb-sot.md, "Local membership evidence for standing").
            Without it, or for a controller import, the row carries none.
        answers_to: The person this connect's verified chain names, with their
            certificate in this team (aweb.answering_person). The caller
            resolves it before its transaction; this function reads no registry.

    Returns:
        Dict with team_id, alias, agent_id, workspace_id.
    """
    if workspace_profile is not None and not isinstance(
        workspace_profile, WorkspaceProfile
    ):
        raise ValidationError(
            {
                "code": "workspace_profile_invalid",
                "message": "Choose WorkspaceProfile.MANUAL or WorkspaceProfile.HOSTED_MCP, then retry.",
            }
        )
    if generation is not None and controller_import is not None:
        raise TypeError(
            "Choose exactly one generation or checked controller-import input."
        )
    if controller_import is not None:
        if not isinstance(controller_import, VerifiedControllerImportMember):
            raise TypeError(
                "Pass a checked controller-import member from verify_controller_import."
            )
        controller_import.require_freshness()
        certificate = controller_import.certificate
        if certificate.revoked_at is not None or controller_import.request.dry_run:
            raise ConnectIdentityRefusal(ConnectIdentityRefusalReason.IMPORT_MISMATCH)
        imported = {
            "team_id": controller_import.team_id,
            "team_did_key": controller_import.verified_team_did_key,
            "did_key": certificate.member_did_key,
            "member_did_key": certificate.member_did_key,
            "certificate_id": certificate.certificate_id,
            "alias": certificate.alias,
            "identity_scope": certificate.identity_scope,
            "member_did_aw": certificate.member_did_aw or "",
            "member_address": certificate.member_address or "",
        }
        _require_matching_admission_fields(
            supplied=cert_info,
            supplied_team_key=team_did_key,
            checked=imported,
            reason=ConnectIdentityRefusalReason.IMPORT_MISMATCH,
        )
        cert_info = imported
        team_did_key = controller_import.verified_team_did_key
        # Ordinary self-custodial import supplies no runtime/worktree profile.
        # Existing workspaces retain their complete profile; new ones are manual.
        hostname, workspace_path, repo_origin = "", "", ""
        workspace_profile = WorkspaceProfile.MANUAL
    if generation is not None:
        if not isinstance(generation, VerifiedCertificateGeneration):
            raise TypeError(
                "Pass the result of verify_certificate_generation for generation admission."
            )
        claims = generation.certificate.claims
        verified = dict(claims)
        verified["did_key"] = claims["member_did_key"]
        verified["team_did_key"] = generation.verified_team_did_key
        _require_matching_admission_fields(
            supplied=cert_info,
            supplied_team_key=team_did_key,
            checked=verified,
            reason=ConnectIdentityRefusalReason.GENERATION_MISMATCH,
        )
        cert_info = verified
        team_did_key = generation.verified_team_did_key
    if generation is not None:
        checked_fingerprint = generation.certificate_fingerprint
    elif controller_import is None and cert_info is not None:
        checked_fingerprint = cert_info.get("certificate_fingerprint") or None
    else:
        checked_fingerprint = None
    standing_credential = (
        _StandingRow(checked_fingerprint, standing_issuer, standing_identity)
        if checked_fingerprint and standing_issuer
        else None
    )
    if cert_info is None or team_did_key is None:
        raise TypeError(
            "Pass verified request fields and team key, a verified generation, or a checked controller-import member."
        )
    if planned_ids is not None and not isinstance(planned_ids, PlannedIdentityIds):
        raise TypeError("Pass PlannedIdentityIds for retained creation resources.")
    team_id = cert_info["team_id"]
    alias = cert_info["alias"]
    did_key = cert_info["did_key"]
    identity_scope = normalize_identity_scope(
        cert_info.get("identity_scope") or cert_info.get("lifetime")
    )
    claimed_did_aw = cert_info.get("member_did_aw") or ""
    claimed_address = cert_info.get("member_address") or ""
    has_claims = bool(claimed_did_aw or claimed_address)
    if has_claims and identity_binding is None:
        raise ConnectIdentityRefusal(ConnectIdentityRefusalReason.BINDING_MISMATCH)
    if identity_binding is not None and (
        not isinstance(identity_binding, IdentityBinding)
        or identity_binding.did_key != did_key
        or identity_binding.did_aw != claimed_did_aw
        or identity_binding.address != claimed_address
        or (has_claims and not identity_binding.fresh_observation)
    ):
        raise ConnectIdentityRefusal(ConnectIdentityRefusalReason.BINDING_MISMATCH)
    did_aw = identity_binding.did_aw if identity_binding is not None else ""
    address = identity_binding.address if identity_binding is not None else ""

    if identity_kind is not None and (
        not isinstance(identity_kind, IdentityKindObservation)
        or identity_kind.did_key != did_key
        or identity_kind.did_aw != did_aw
    ):
        raise ConnectIdentityRefusal(ConnectIdentityRefusalReason.KIND_MISMATCH)
    human_verified_key = (
        did_key if identity_kind is not None and identity_kind.is_human else None
    )
    if human_verified_key:
        agent_type = "human"
    elif agent_type == "human":
        agent_type = "agent"

    async with db.transaction() as tx:
        await admit_team(db=tx, team_id=team_id, team_did_key=team_did_key)
        if generation is not None or controller_import is not None:
            # Lock the admitted pin before any member/workspace write. A proof
            # obtained before a concurrent controller move cannot restore the
            # old accepted key; the factory must verify it again outside locks.
            current_key = await tx.fetch_value(
                "SELECT team_did_key FROM {{tables.teams}} WHERE team_id=$1 FOR SHARE",
                team_id,
            )
            if current_key != team_did_key:
                reason = (
                    ConnectIdentityRefusalReason.IMPORT_STALE
                    if controller_import is not None
                    else ConnectIdentityRefusalReason.GENERATION_STALE
                )
                raise ConnectIdentityRefusal(reason)

        await _lock_reconnecting_workspace(tx, team_id=team_id, alias=alias)
        await lock_identity_rows(
            tx, team_id=team_id, did_key=did_key, did_aw=did_aw, every_live_row=True
        )
        if controller_import is not None:
            controller_import.require_freshness()
        if release_name is not None:
            # A removed member's name is reusable (aweb-aein.38).
            await release_name(tx)
        profile_update = (
            _ProfileUpdate.IMPORT
            if controller_import is not None
            else _ProfileUpdate.RECONNECT
        )

        agent_id = await _ensure_agent(
            tx,
            team_id=team_id,
            did_key=did_key,
            did_aw=did_aw,
            address=address,
            alias=alias,
            identity_scope=identity_scope,
            human_name=human_name,
            agent_type=agent_type,
            certificate_id=cert_info.get("certificate_id", ""),
            human_verified_key=human_verified_key,
            accepted_team_did_key=team_did_key,
            planned_agent_id=planned_ids.agent_id if planned_ids is not None else None,
            profile_update=profile_update,
            identity_kind=identity_kind,
            standing_credential=standing_credential,
            answers_to=answers_to,
            held_did_key=held_did_key,
        )

        if controller_import is not None:
            controller_import.require_freshness()
        if identity_binding is not None:
            await refresh_projection_binding(
                tx,
                agent_id=agent_id,
                did_key=did_key,
                binding=identity_binding,
            )

        workspace = await _ensure_workspace(
            tx,
            team_id=team_id,
            agent_id=agent_id,
            alias=alias,
            hostname=hostname,
            workspace_path=workspace_path,
            repo_origin=repo_origin,
            human_name=human_name,
            planned_workspace_id=planned_ids.workspace_id
            if planned_ids is not None
            else None,
            workspace_profile=workspace_profile,
            profile_update=profile_update,
            contact=contact,
        )
        if controller_import is not None:
            controller_import.require_freshness()
            effective_profile = await tx.fetch_one(
                "SELECT agent_type FROM {{tables.agents}} WHERE agent_id=$1",
                uuid.UUID(agent_id),
            )
            assert (
                effective_profile is not None
            )  # The member write is held in this transaction.
            agent_type = effective_profile["agent_type"]
        if live_authority is not None:
            # A signed connect decides on its live evidence, still within its
            # bound after every wait above; a refusal rolls back every
            # provisional projection.
            live_authority.require_current()

    return {
        "team_id": team_id,
        "agent_type": agent_type,
        "alias": alias,
        "agent_id": agent_id,
        "workspace_id": workspace.workspace_id,
        "workspace_type": workspace.workspace_type,
    }


# ---------------------------------------------------------------------------
# HTTP endpoint
# ---------------------------------------------------------------------------


def covering_issuer(fact_issuers: list[str | None]) -> str | None:
    """The one registry that commits every identity fact, or None.

    An unknown source, or facts committed by different registries, leave the
    evidence outside the single-issuer standing cohort.
    """
    if not fact_issuers or any(issuer is None for issuer in fact_issuers):
        return None
    distinct = set(fact_issuers)
    return distinct.pop() if len(distinct) == 1 else None


async def _verified_standing_identity(
    request: Request, cert_info: dict
) -> StandingIdentityEvidence | None:
    """The identity evidence this live connect verified, with its covering registry.

    Each fact has its own source: the key from the registry it was read at
    (the identity registry a verified chain selects, else the configured
    one), the address from the registry that answered its fresh read, and a
    carried chain from the registry that answered the status this connect
    verified (enrolled without a chain: its domain's registry). ``issuer`` is
    set only when one registry covers every fact present (docs/awid-sot.md,
    the commit rule); otherwise the row keeps no reusable identity evidence
    and ordinary admission keeps its live identity checks.
    """
    binding = cert_info.get("identity_binding")
    result = getattr(request.state, "id_chain_result", None)
    chain = getattr(request.state, "id_chain", None)
    did_aw = getattr(binding, "did_aw", "") or ""
    address = getattr(binding, "address", "") or ""
    enrollment = getattr(binding, "id_tree", None)
    client = application_registry_client(request.app.state)
    domains: list[str] = []
    if isinstance(chain, dict):
        try:
            domains.append(chain["certificates"][0]["certificate"]["domain"])
        except (KeyError, IndexError, TypeError):
            return StandingIdentityEvidence(
                did_aw or None, address or None, None, chain, result
            )
    elif did_aw and enrollment is not None and getattr(enrollment, "enrolled", False):
        domains.append(enrollment.domain)
    fact_issuers: list[str | None] = []
    if address:
        # The origin that answered the binding's fresh address read; a later
        # route for the address's domain cannot relabel it.
        fact_issuers.append(getattr(binding, "address_registry_origin", None))
    if did_aw:
        # The origin the key and enrollment were read at
        # (verify_identity_binding).
        fact_issuers.append(
            getattr(binding, "registry_origin", None)
            or canonical_server_origin(client.registry_url)
        )
    # The chain's issuer is the origin that answered the status this connect
    # verified, never a later lookup that a route change could relabel.
    kind = cert_info.get("identity_kind")
    chain_origin = (
        getattr(kind, "registry_origin", None)
        if isinstance(chain, dict) and getattr(kind, "registered", None) is not None
        else None
    )
    try:
        for domain in domains:
            if chain_origin is not None:
                fact_issuers.append(chain_origin)
                continue
            fact_issuers.append(
                await client.registry_audience(domain) if domain else None
            )
    except RegistryError:
        logger.warning(
            "Identity issuer selection failed for %s; no reusable identity evidence",
            did_aw or cert_info.get("did_key"),
            exc_info=True,
        )
        fact_issuers.append(None)
    issuer = covering_issuer(fact_issuers) if fact_issuers else None
    return StandingIdentityEvidence(
        did_aw or None, address or None, issuer, chain, result
    )


async def _with_id_standing(
    request: Request,
    cert_info: dict,
    *,
    team_issuer: str | None,
    identity: StandingIdentityEvidence | None,
) -> StandingIdentityEvidence | None:
    """Add the handle a cross-issuer connect's ID statement names.

    docs/team-auth-envelope-v2.md, "Ordinary member standing": when the
    member's nearest registered identity selects another registry than its
    team, connect carries [ID statement] only as the source of the handle it
    records. Without one the row records no handle and ordinary admission
    refuses until a live connect records it. A same-issuer connect records
    none, and nor does a server that does not require member standing: reading
    the statement would start following the other registry's feed, which nothing
    there uses.
    """
    if identity is None or not require_member_standing():
        return identity
    identity_issuer = cross_issuer_identity_registry(
        team_issuer=team_issuer,
        identity_issuer=identity.issuer,
        id_chain_result=identity.id_chain_result,
    )
    standing = cert_info.get("signed_standing")
    if identity_issuer is None or standing is None:
        return identity
    registered = getattr(cert_info.get("identity_kind"), "registered", None)
    if registered is None:
        raise standing_unavailable(
            "this connect's identity evidence names no registered certificate"
        )
    feeds = getattr(request.app.state, "standing_feeds", None)
    if feeds is None:
        raise standing_unavailable("this server is not following a standing feed")
    receipt = await admit_connect_id_statement(
        feeds,
        standing,
        issuer=identity_issuer,
        certificate_fingerprint=registered.certificate_sha256,
        member_did_key=registered.did_key,
    )
    return replace(
        identity,
        id_standing=IDStanding(
            registered.certificate_sha256, registered.did_key, receipt, feeds
        ),
    )


async def _selected_registry_origin(request: Request, team_id: str) -> str | None:
    """The registry selected for the team's domain during this live connect.

    Without it the member's row carries no standing evidence, which refuses
    ordinary standing until a later live connect; connect itself proceeds.
    """
    domain, _name = parse_team_id(team_id)
    try:
        return await application_registry_client(request.app.state).registry_audience(
            domain
        )
    except RegistryError:
        logger.warning(
            "Standing issuer selection failed for team %s; its row has no standing evidence",
            team_id,
            exc_info=True,
        )
        return None


async def _answering_person(
    request: Request, cert_info: dict
) -> AnsweringPerson | None:
    """The person this connect's verified chain answers to, in this team.

    Product spec v1, section 7, "Removal is real": a connect whose person's
    certificates in the team are all revoked is refused. A person who holds
    none records no certificate, and the agent connects as before.
    """
    binding = cert_info.get("identity_binding")
    human = nearest_human(
        getattr(request.state, "id_chain_result", None),
        member_did_aw=getattr(binding, "did_aw", "") or "",
    )
    if human is None:
        return None
    person = await resolve_answering_person(
        application_registry_client(request.app.state),
        team_id=cert_info["team_id"],
        did_aw=human,
    )
    if person.revoked:
        logger.warning(
            "Refused the connect of certificate %s of team %s: the certificate %s "
            "of the person it answers to is revoked",
            cert_info.get("certificate_id"),
            cert_info["team_id"],
            person.certificate_id,
        )
        raise person_removed()
    machine = nearest_machine(request.state.id_chain, human_did_aw=human)
    if machine is None:
        return person
    return replace(person, machine_id=machine[0], machine_domain=machine[1])


@router.post("/connect", response_model=ConnectResponse)
async def connect_endpoint(
    request: Request, payload: ConnectRequest, db=Depends(get_db)
) -> ConnectResponse | JSONResponse:
    """Agent connects with certificate. Auto-provisions team + agent + workspace.

    Uses certificate-only auth (no agent lookup) since the agent may not
    exist yet — this endpoint creates the agent row.
    """
    held_did_key = await _held_key(request, db.get_manager("aweb"))
    try:
        cert_info = await verify_request_certificate(request, db, live=True)
    except HTTPException as exc:
        if exc.status_code != 403 or exc.detail != "superseded_certificate":
            raise
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "message": SUPERSEDED_ID_CHAIN_RECOVERY},
            headers=exc.headers,
        )

    aweb_db = db.get_manager("aweb")

    # Use the registry-resolved team key (verified by verify_request_certificate)
    team_did_key = cert_info.get("verified_team_did_key", "")
    standing_issuer = await _selected_registry_origin(request, cert_info["team_id"])
    standing_identity = await _with_id_standing(
        request,
        cert_info,
        team_issuer=standing_issuer,
        identity=await _verified_standing_identity(request, cert_info),
    )

    answers_to = await _answering_person(request, cert_info)

    release_name = None
    holder = await removed_name_holder(
        aweb_db,
        application_registry_client(request.app.state),
        team_id=cert_info["team_id"],
        alias=cert_info["alias"],
        did_key=cert_info["did_key"],
        did_aw=binding.did_aw if (binding := cert_info.get("identity_binding")) else "",
    )
    if holder is not None:

        async def release_name(tx) -> bool:
            return await retire_removed_name_holder(
                tx,
                get_redis(request),
                holder,
                team_id=cert_info["team_id"],
                alias=cert_info["alias"],
            )

    try:
        result = await connect_agent(
            db=aweb_db,
            cert_info=cert_info,
            identity_binding=cert_info.get("identity_binding"),
            identity_kind=cert_info.get("identity_kind"),
            team_did_key=team_did_key,
            hostname=payload.hostname,
            workspace_path=payload.workspace_path,
            repo_origin=payload.repo_origin,
            human_name=payload.human_name,
            agent_type=payload.agent_type,
            contact=WorkspaceContact.SIGNED_CONNECT,
            standing_issuer=standing_issuer,
            standing_identity=standing_identity,
            live_authority=cert_info["live_authority"],
            answers_to=answers_to,
            release_name=release_name,
            held_did_key=held_did_key,
        )
    except AliasConflictError as exc:
        raise HTTPException(
            status_code=409, detail={"code": exc.code, "message": str(exc)}
        ) from exc
    except ConnectIdentityRefusal as exc:
        return JSONResponse(
            status_code=403,
            content={"detail": exc.reason.value, "message": exc.message},
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    await note_presence(
        get_redis(request), team_id=cert_info["team_id"], alias=cert_info["alias"]
    )
    return ConnectResponse(**result)


class TeamInfoResponse(BaseModel):
    team_id: str
    namespace: str
    team_name: str
    team_did_key: str
    member_count: int


@router.get("/team", response_model=TeamInfoResponse)
async def get_team_info(request: Request, db=Depends(get_db)) -> TeamInfoResponse:
    """Get team info from the authenticated certificate."""

    identity = await get_team_identity(request, db)
    aweb_db = db.get_manager("aweb")

    team = await aweb_db.fetch_one(
        "SELECT * FROM {{tables.teams}} WHERE team_id = $1",
        identity.team_id,
    )
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")

    count = await aweb_db.fetch_one(
        "SELECT COUNT(*)::int AS cnt FROM {{tables.agents}} a WHERE a.team_id = $1 AND "
        + current_member_sql("a"),
        identity.team_id,
    )

    return TeamInfoResponse(
        team_id=team["team_id"],
        namespace=team["namespace"],
        team_name=team["team_name"],
        team_did_key=team["team_did_key"],
        member_count=count["cnt"] if count else 0,
    )
