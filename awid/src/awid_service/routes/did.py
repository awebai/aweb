from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_serializer, model_validator

from awid_service.deps import get_db as get_db_infra
from awid_service.id_revocation import revoked_through_chain
from awid_service.id_tree_clock import app_clock, serialization_time
from awid_service.standing_feed import (
    MemberStandingStatement,
    StandingSigner,
    sign_member_standing,
)
from awid.ratelimit import SignerCharge, rate_limit_dep, write_with_signer_charge
from awid.did import (
    public_key_from_did,
    stable_id_from_public_key,
    validate_stable_id,
)
from awid.log import (
    identity_state_hash as awid_identity_state_hash,
    log_entry_payload as awid_log_entry_payload,
    sha256_hex as awid_sha256_hex,
)
from awid.e2ee_keys import encryption_key_id, validate_encryption_key_assertion
from awid.id_certificates import ID_CHAIN_MAX_DEPTH
from awid.signing import verify_did_key_signature
from awid.pagination import encode_cursor, validate_pagination_params
from awid_service.routes.dns_addresses import (
    AddressDeliveryResponse,
    AddressListResponse,
    AddressResponse,
)
from awid.dns_auth import enforce_timestamp_skew, parse_didkey_auth, require_timestamp

router = APIRouter(prefix="/v1/did", tags=["did"])


class DidRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    did_aw: str = Field(..., max_length=256)
    new_did_key: str = Field(..., max_length=256)
    operation: Literal["register_did"]
    previous_did_key: str | None = Field(..., max_length=256)
    prev_entry_hash: str | None
    seq: Literal[1]
    state_hash: str = Field(..., max_length=128)
    authorized_by: str = Field(..., max_length=256)
    timestamp: str = Field(..., max_length=64)
    proof: str = Field(..., max_length=2048)

    @model_validator(mode="before")
    @classmethod
    def reject_legacy_bundled_fields(cls, data):
        if isinstance(data, dict):
            legacy_fields = {"address", "server", "handle", "did_key"} & set(data)
            if legacy_fields:
                fields = ", ".join(sorted(legacy_fields))
                raise ValueError(
                    f"legacy bundled DID payload fields are not accepted ({fields}); "
                    "see awid-sot.md#identity-operations"
                )
        return data

    @model_validator(mode="after")
    def reject_register_previous_key(self):
        if self.previous_did_key is not None:
            raise ValueError(
                "register_did previous_did_key must be null; see awid-sot.md#identity-operations"
            )
        return self


class DidKeyEvidence(BaseModel):
    seq: int
    operation: str
    previous_did_key: str | None
    new_did_key: str
    prev_entry_hash: str | None
    entry_hash: str
    state_hash: str
    authorized_by: str
    signature: str
    timestamp: str


class EncryptionKeyAssertion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operation: Literal["publish_encryption_key"]
    version: Literal["aweb-e2ee-key-v1"]
    identity_did: str = Field(..., max_length=256)
    identity_stable_id: str | None = Field(default=None, max_length=256)
    custody: Literal["self", "hosted_custodial"] | None = None
    encryption_key_id: str = Field(..., max_length=128)
    encryption_public_key: str = Field(..., max_length=128)
    algorithm: Literal["x25519"]
    created_at: str = Field(..., max_length=64)
    not_before: str = Field(..., max_length=64)
    expires_at: str = Field(..., max_length=64)
    previous_encryption_key_id: str | None = Field(default=None, max_length=128)
    signature: str = Field(..., max_length=2048)

    @model_serializer(mode="wrap")
    def serialize_without_null_optional_fields(self, handler):
        return {key: value for key, value in handler(self).items() if value is not None}


class IdTreeEnrollment(BaseModel):
    """Whether the did:aw is registered in an identity tree, and the domain fixed at its first enrollment.

    A revoked or root-replaced ID is still enrolled; its standing comes from
    the tree's status.
    """

    enrolled: bool
    domain: str | None = None

    @model_serializer(mode="wrap")
    def serialize_without_null_domain(self, handler):
        return {key: value for key, value in handler(self).items() if value is not None}


class DidKeyResponse(BaseModel):
    did_aw: str
    current_did_key: str
    log_head: DidKeyEvidence | None = None
    encryption_key: EncryptionKeyAssertion | None = None
    id_tree: IdTreeEnrollment


class DidHeadResponse(BaseModel):
    did_aw: str
    current_did_key: str
    seq: int
    entry_hash: str
    state_hash: str
    timestamp: str
    updated_at: datetime


class DidFullResponse(BaseModel):
    did_aw: str
    current_did_key: str
    created_at: datetime
    updated_at: datetime
    standing: MemberStandingStatement | None = Field(
        default=None, exclude_if=lambda statement: statement is None
    )


class DidUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operation: Literal["rotate_key"] = "rotate_key"
    new_did_key: str = Field(..., max_length=256)
    seq: int = Field(..., ge=1)
    prev_entry_hash: str = Field(..., max_length=128)
    state_hash: str = Field(..., max_length=128)
    authorized_by: str = Field(..., max_length=256)
    timestamp: str = Field(..., max_length=64)
    signature: str = Field(..., max_length=2048)


class DidLogEntry(BaseModel):
    did_aw: str
    seq: int
    operation: str
    previous_did_key: str | None
    new_did_key: str
    prev_entry_hash: str | None
    entry_hash: str
    state_hash: str
    authorized_by: str
    signature: str
    timestamp: str


async def _db(request: Request):
    return (await get_db_infra(request)).get_manager("aweb")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _validate_encryption_assertion(
    assertion: EncryptionKeyAssertion,
    *,
    did_aw: str,
    current_did_key: str,
    now: datetime,
) -> tuple[bytes, datetime, datetime, datetime]:
    return validate_encryption_key_assertion(
        assertion.model_dump(exclude_none=True),
        current_did_key=current_did_key,
        stable_id=did_aw,
        now=now,
    )


def _assertion_from_row(row) -> EncryptionKeyAssertion | None:
    if row is None:
        return None
    return EncryptionKeyAssertion(
        operation="publish_encryption_key",
        version="aweb-e2ee-key-v1",
        identity_did=row["identity_did"],
        identity_stable_id=row["identity_stable_id"],
        custody=row.get("assertion_custody") or None,
        encryption_key_id=row["encryption_key_id"],
        encryption_public_key=row["encryption_public_key"],
        algorithm=row["algorithm"],
        created_at=row["created_at_text"],
        not_before=row["not_before_text"],
        expires_at=row["expires_at_text"],
        previous_encryption_key_id=row["previous_encryption_key_id"],
        signature=row["assertion_signature"],
    )


async def _fetch_current_encryption_assertion(
    db,
    *,
    did_aw: str,
    current_did_key: str,
    now: datetime,
):
    return await db.fetch_one(
        """
        SELECT did_aw, encryption_key_id, encryption_public_key, algorithm,
               identity_did, identity_stable_id, assertion_signature,
               created_at_text, not_before_text, expires_at_text,
               previous_encryption_key_id, assertion_custody, published_at
        FROM {{tables.identity_encryption_keys}}
        WHERE did_aw = $1
          AND identity_did = $3
          AND identity_stable_id = $1
          AND revoked_at IS NULL
          AND not_before_at <= $2
          AND expires_at > $2
        ORDER BY assertion_created_at DESC, not_before_at DESC, encryption_key_id DESC
        LIMIT 1
        """,
        did_aw,
        now,
        current_did_key,
    )


@router.post(
    "",
    dependencies=[Depends(rate_limit_dep("did_register", allow_trusted_service=True))],
)
async def register_did(request: Request, req: DidRegisterRequest) -> dict:
    try:
        validate_stable_id(req.did_aw)
        enforce_timestamp_skew(req.timestamp)
        if req.prev_entry_hash is not None:
            raise ValueError("prev_entry_hash must be null on register_did")
        if req.authorized_by != req.new_did_key:
            raise ValueError("authorized_by must equal new_did_key on register_did")
        public_key = public_key_from_did(req.new_did_key)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    entry_payload = awid_log_entry_payload(
        did_aw=req.did_aw,
        seq=req.seq,
        operation=req.operation,
        previous_did_key=req.previous_did_key,
        new_did_key=req.new_did_key,
        prev_entry_hash=req.prev_entry_hash,
        state_hash=req.state_hash,
        authorized_by=req.authorized_by,
        timestamp=req.timestamp,
    )
    entry_hash = awid_sha256_hex(entry_payload)
    state_hash = awid_identity_state_hash(
        did_aw=req.did_aw, current_did_key=req.new_did_key
    )

    db = await _db(request)
    created_at = app_clock(request.app)()
    updated_at = created_at

    async with db.transaction() as tx:
        existing = await tx.fetch_one(
            """
            SELECT did_aw, current_did_key
            FROM {{tables.did_aw_mappings}}
            WHERE did_aw = $1
            """,
            req.did_aw,
        )
        if existing is not None:
            if existing["current_did_key"] == req.new_did_key:
                return {
                    "registered": True,
                    "did_aw": existing["did_aw"],
                    "current_did_key": existing["current_did_key"],
                }
            raise HTTPException(status_code=409, detail="did_aw already registered")

        derived = stable_id_from_public_key(public_key)
        if derived != req.did_aw:
            raise HTTPException(
                status_code=400, detail="did_aw does not match new_did_key derivation"
            )

        try:
            verify_did_key_signature(
                did_key=req.new_did_key, payload=entry_payload, signature_b64=req.proof
            )
        except Exception as exc:
            raise HTTPException(status_code=401, detail="invalid proof") from exc
        # The signed entry must commit to this did:aw and key's own state: the
        # row stores the canonical state_hash, and verifiers recompute
        # entry_hash from the stored fields, as update_did already requires.
        if req.state_hash != state_hash:
            raise HTTPException(status_code=400, detail="state_hash mismatch")
        await tx.execute(
            """
            INSERT INTO {{tables.did_aw_mappings}}
                (did_aw, current_did_key, created_at, updated_at)
            VALUES ($1, $2, $3, $4)
            """,
            req.did_aw,
            req.new_did_key,
            created_at,
            updated_at,
        )

        await tx.execute(
            """
            INSERT INTO {{tables.did_aw_log}}
                (did_aw, seq, operation, previous_did_key, new_did_key,
                 prev_entry_hash, entry_hash, state_hash, authorized_by, signature,
                 timestamp, created_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
            """,
            req.did_aw,
            1,
            "register_did",
            None,
            req.new_did_key,
            None,
            entry_hash,
            state_hash,
            req.new_did_key,
            req.proof,
            req.timestamp,
            created_at,
        )

    return {
        "registered": True,
        "did_aw": req.did_aw,
        "current_did_key": req.new_did_key,
    }


@router.get(
    "/{did_aw}/key",
    response_model=DidKeyResponse,
    dependencies=[Depends(rate_limit_dep("did_key", allow_trusted_service=True))],
)
async def get_key(request: Request, did_aw: str) -> DidKeyResponse:
    try:
        did_aw = validate_stable_id(did_aw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # The key and its identity-tree enrollment come from one snapshot.
    async with (await _db(request)).transaction() as tx:
        await tx.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        row = await tx.fetch_one(
            """
            SELECT did_aw, current_did_key
            FROM {{tables.did_aw_mappings}}
            WHERE did_aw = $1
            """,
            did_aw,
        )
        enrollment = await tx.fetch_one(
            "SELECT domain FROM {{tables.id_identities}} WHERE id = $1", did_aw
        )
        if row is None:
            # A missing key still states enrollment: an enrolled ID never reads as legacy.
            return JSONResponse(
                status_code=404,
                content={
                    "detail": "not found",
                    "id_tree": _id_tree_enrollment(enrollment).model_dump(),
                },
            )

        head = await tx.fetch_one(
            """
            SELECT seq, operation, previous_did_key, new_did_key,
                   prev_entry_hash, entry_hash, state_hash, authorized_by, signature,
                   timestamp
            FROM {{tables.did_aw_log}}
            WHERE did_aw = $1
            ORDER BY seq DESC
            LIMIT 1
            """,
            did_aw,
        )
        if head is None:
            raise HTTPException(status_code=500, detail="log missing for did_aw")
        if head["new_did_key"] != row["current_did_key"]:
            raise HTTPException(status_code=500, detail="mapping/log inconsistency")
        encryption_row = await _fetch_current_encryption_assertion(
            tx,
            did_aw=did_aw,
            current_did_key=row["current_did_key"],
            now=_now(),
        )

    return DidKeyResponse(
        did_aw=row["did_aw"],
        current_did_key=row["current_did_key"],
        log_head=DidKeyEvidence(
            seq=head["seq"],
            operation=head["operation"],
            previous_did_key=head["previous_did_key"],
            new_did_key=head["new_did_key"],
            prev_entry_hash=head["prev_entry_hash"],
            entry_hash=head["entry_hash"],
            state_hash=head["state_hash"],
            authorized_by=head["authorized_by"],
            signature=head["signature"],
            timestamp=head["timestamp"],
        ),
        encryption_key=_assertion_from_row(encryption_row),
        id_tree=_id_tree_enrollment(enrollment),
    )


def _id_tree_enrollment(enrollment) -> IdTreeEnrollment:
    if enrollment is None:
        return IdTreeEnrollment(enrolled=False)
    return IdTreeEnrollment(enrolled=True, domain=enrollment["domain"])


@router.post(
    "/{did_aw}/encryption-key",
    response_model=EncryptionKeyAssertion,
    response_model_exclude_none=True,
    dependencies=[
        Depends(
            rate_limit_dep("did_encryption_key_publish", allow_trusted_service=True)
        )
    ],
)
async def publish_encryption_key(
    request: Request,
    did_aw: str,
    assertion: EncryptionKeyAssertion,
) -> EncryptionKeyAssertion:
    try:
        did_aw = validate_stable_id(did_aw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db = await _db(request)

    async def write(charge: SignerCharge) -> EncryptionKeyAssertion:
        async with db.transaction() as tx:
            # Serialize the replay decision with other publishers and key rotations.
            row = await tx.fetch_one(
                """
                SELECT did_aw, current_did_key
                FROM {{tables.did_aw_mappings}}
                WHERE did_aw = $1
                FOR UPDATE
                """,
                did_aw,
            )
            if row is None:
                raise HTTPException(status_code=404, detail="did_aw not found")

            try:
                canonical, assertion_created_at, not_before_at, expires_at = (
                    _validate_encryption_assertion(
                        assertion,
                        did_aw=did_aw,
                        current_did_key=row["current_did_key"],
                        now=_now(),
                    )
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

            # Anyone can resend a published assertion, so only a key's first one is
            # the identity's. Neither its signature, its age nor the key ID it
            # gives says which it is: a signature and an ID have many spellings,
            # and an older assertion resent replaces a newer.
            if not await tx.fetch_value(
                """
                SELECT EXISTS (SELECT 1 FROM {{tables.identity_encryption_keys}}
                WHERE did_aw = $1 AND encryption_key_id = $2)
                """,
                did_aw,
                encryption_key_id(assertion.encryption_public_key),
            ):
                await charge(did_aw)

            await tx.execute(
                """
                INSERT INTO {{tables.identity_encryption_keys}}
                    (did_aw, encryption_key_id, encryption_public_key, algorithm,
                     identity_did, identity_stable_id, assertion_custody, assertion_signature,
                     assertion_canonical, created_at_text, not_before_text,
                     expires_at_text, assertion_created_at, not_before_at,
                     expires_at, previous_encryption_key_id, published_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,NOW())
                ON CONFLICT (did_aw, encryption_key_id) DO UPDATE SET
                    encryption_public_key = EXCLUDED.encryption_public_key,
                    algorithm = EXCLUDED.algorithm,
                    identity_did = EXCLUDED.identity_did,
                    identity_stable_id = EXCLUDED.identity_stable_id,
                    assertion_custody = EXCLUDED.assertion_custody,
                    assertion_signature = EXCLUDED.assertion_signature,
                    assertion_canonical = EXCLUDED.assertion_canonical,
                    created_at_text = EXCLUDED.created_at_text,
                    not_before_text = EXCLUDED.not_before_text,
                    expires_at_text = EXCLUDED.expires_at_text,
                    assertion_created_at = EXCLUDED.assertion_created_at,
                    not_before_at = EXCLUDED.not_before_at,
                    expires_at = EXCLUDED.expires_at,
                    previous_encryption_key_id = EXCLUDED.previous_encryption_key_id,
                    published_at = NOW(),
                    revoked_at = NULL
                """,
                did_aw,
                assertion.encryption_key_id,
                assertion.encryption_public_key,
                assertion.algorithm,
                assertion.identity_did,
                assertion.identity_stable_id,
                assertion.custody,
                assertion.signature,
                canonical.decode("utf-8"),
                assertion.created_at,
                assertion.not_before,
                assertion.expires_at,
                assertion_created_at,
                not_before_at,
                expires_at,
                assertion.previous_encryption_key_id,
            )

        return assertion

    return await write_with_signer_charge(request, write)


@router.get(
    "/{did_aw}/addresses",
    response_model=AddressListResponse,
    dependencies=[Depends(rate_limit_dep("did_addresses", allow_trusted_service=True))],
)
async def list_did_addresses(
    request: Request,
    did_aw: str,
    limit: int | None = Query(default=None, ge=1),
    cursor: str | None = Query(default=None),
) -> AddressListResponse:
    try:
        did_aw = validate_stable_id(did_aw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        validated_limit, decoded_cursor = validate_pagination_params(limit, cursor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db = await _db(request)
    params: list[object] = [did_aw]
    where_clauses = [
        "pa.did_aw = $1",
        "pa.deleted_at IS NULL",
        "ns.deleted_at IS NULL",
    ]
    if decoded_cursor is not None:
        cursor_domain = decoded_cursor.get("domain")
        cursor_name = decoded_cursor.get("name")
        if not isinstance(cursor_domain, str) or not isinstance(cursor_name, str):
            raise HTTPException(status_code=400, detail="Invalid cursor")
        params.append(cursor_domain)
        params.append(cursor_name)
        where_clauses.append(
            f"(ns.domain, pa.name) > (${len(params) - 1}, ${len(params)})"
        )
    params.append(validated_limit + 1)
    query = (
        "SELECT pa.address_id, ns.domain, pa.name, pa.did_aw, m.current_did_key,"
        " ns.default_delivery_origin, pa.created_at, pa.identity_custody"
        " FROM {{tables.public_addresses}} pa"
        " JOIN {{tables.did_aw_mappings}} m ON m.did_aw = pa.did_aw"
        " JOIN {{tables.dns_namespaces}} ns ON ns.namespace_id = pa.namespace_id"
        " WHERE "
        + " AND ".join(where_clauses)
        + f" ORDER BY ns.domain ASC, pa.name ASC LIMIT ${len(params)}"
    )
    rows = await db.fetch_all(query, *params)
    has_more = len(rows) > validated_limit
    page_rows = rows[:validated_limit]
    next_cursor = None
    if has_more and page_rows:
        next_cursor = encode_cursor(
            {"domain": page_rows[-1]["domain"], "name": page_rows[-1]["name"]}
        )
    return AddressListResponse(
        addresses=[
            AddressResponse(
                address_id=str(row["address_id"]),
                domain=row["domain"],
                name=row["name"],
                did_aw=row["did_aw"],
                current_did_key=row["current_did_key"],
                identity_custody=row["identity_custody"],
                delivery=AddressDeliveryResponse(
                    origin=row.get("default_delivery_origin"), source="namespace"
                ),
                created_at=row["created_at"].isoformat(),
            )
            for row in page_rows
        ],
        has_more=has_more,
        next_cursor=next_cursor,
    )


@router.get(
    "/{did_aw}/head",
    response_model=DidHeadResponse,
    dependencies=[Depends(rate_limit_dep("did_head", allow_trusted_service=True))],
)
async def get_head(request: Request, did_aw: str) -> DidHeadResponse:
    try:
        did_aw = validate_stable_id(did_aw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db = await _db(request)
    row = await db.fetch_one(
        """
        SELECT did_aw, current_did_key, updated_at
        FROM {{tables.did_aw_mappings}}
        WHERE did_aw = $1
        """,
        did_aw,
    )
    if row is None:
        raise HTTPException(status_code=404, detail="not found")

    head = await db.fetch_one(
        """
        SELECT seq, entry_hash, state_hash, timestamp, new_did_key
        FROM {{tables.did_aw_log}}
        WHERE did_aw = $1
        ORDER BY seq DESC
        LIMIT 1
        """,
        did_aw,
    )
    if head is None:
        raise HTTPException(status_code=500, detail="log missing for did_aw")
    if head["new_did_key"] != row["current_did_key"]:
        raise HTTPException(status_code=500, detail="mapping/log inconsistency")

    return DidHeadResponse(
        did_aw=row["did_aw"],
        current_did_key=row["current_did_key"],
        seq=head["seq"],
        entry_hash=head["entry_hash"],
        state_hash=head["state_hash"],
        timestamp=head["timestamp"],
        updated_at=row["updated_at"],
    )


@router.get(
    "/{did_aw}/full",
    response_model=DidFullResponse,
    dependencies=[Depends(rate_limit_dep("did_full", allow_trusted_service=True))],
)
async def get_full(
    request: Request,
    response: Response,
    did_aw: str,
    authorization: str | None = Header(default=None),
):
    try:
        did_aw = validate_stable_id(did_aw)
        did_key, sig = parse_didkey_auth(authorization)
        timestamp = require_timestamp(request)
        enforce_timestamp_skew(timestamp)
        signing_payload = f"{timestamp}\n{request.method}\n{request.url.path}".encode(
            "utf-8"
        )
        verify_did_key_signature(
            did_key=did_key, payload=signing_payload, signature_b64=sig
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    db = await _db(request)
    clock = app_clock(request.app)
    signer: StandingSigner | None = request.app.state.standing_signer
    observed = clock() if signer is not None else None
    # The mapping, the identity's current registered ID certificate with its
    # handle and revocation, its current chain's revocations and the feed head
    # share one snapshot. A statement under a revoked ancestor is not signed
    # (docs/awid-sot.md, the commit rule).
    row = await db.fetch_one(
        """
        WITH RECURSIVE chain(id, kind, registered_at, parent_kind, parent_id, depth) AS (
            SELECT c.id, c.kind, c.registered_at, c.parent_kind, c.parent_id, 0
            FROM {{tables.id_certificates}} c
            WHERE c.id = $1 AND c.superseded_at IS NULL
            UNION ALL
            SELECT p.id, p.kind, p.registered_at, p.parent_kind, p.parent_id,
                   ch.depth + 1
            FROM {{tables.id_certificates}} p
            JOIN chain ch ON p.id = ch.parent_id
            WHERE ch.parent_kind = 'identity' AND p.superseded_at IS NULL
              AND ch.depth < $2
        )
        SELECT m.did_aw, m.current_did_key, m.created_at, m.updated_at,
               c.signed_json, c.standing_handle, c.standing_handle_ended,
               i.revoked_at, feed.position AS standing_cut,
               chain_rows.kinds AS chain_kinds,
               chain_rows.registered AS chain_registered,
               chain_rows.cutoffs AS chain_cutoffs
        FROM {{tables.did_aw_mappings}} m
        LEFT JOIN {{tables.id_certificates}} c
            ON c.id = m.did_aw AND c.superseded_at IS NULL
        LEFT JOIN {{tables.id_identities}} i ON i.id = m.did_aw
        LEFT JOIN {{tables.standing_feed_head}} feed ON feed.singleton
        LEFT JOIN LATERAL (
            SELECT array_agg(ch.kind ORDER BY ch.depth) AS kinds,
                   array_agg(ch.registered_at ORDER BY ch.depth) AS registered,
                   array_agg(r.effective_from ORDER BY ch.depth) AS cutoffs
            FROM chain ch
            JOIN {{tables.id_identities}} r ON r.id = ch.id
        ) chain_rows ON TRUE
        WHERE m.did_aw = $1
        """,
        did_aw,
        ID_CHAIN_MAX_DEPTH,
    )
    if row is None:
        raise HTTPException(status_code=404, detail="not found")
    if did_key != row["current_did_key"]:
        raise HTTPException(status_code=403, detail="forbidden")

    standing = None
    if (
        signer is not None
        and observed is not None
        and row["signed_json"] is not None
        and row["revoked_at"] is None
        and not revoked_through_chain(_chain_path(row))
        and not row["standing_handle_ended"]
        and row["standing_cut"] is not None
    ):
        standing = sign_member_standing(
            signer,
            certificate_sha256=hashlib.sha256(
                row["signed_json"].encode("utf-8")
            ).hexdigest(),
            member_did_key=row["current_did_key"],
            handle=row["standing_handle"],
            cut=row["standing_cut"],
            observed=observed,
            clock=clock,
        )
    if standing is not None:
        response.headers["Cache-Control"] = "no-store"
    return DidFullResponse(
        did_aw=row["did_aw"],
        current_did_key=row["current_did_key"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        standing=standing,
    )


def _chain_path(row) -> list[dict]:
    """The /full row's current chain, from the ID up."""
    return [
        {"kind": kind, "registered_at": registered, "effective_from": cutoff}
        for kind, registered, cutoff in zip(
            row["chain_kinds"] or (),
            row["chain_registered"] or (),
            row["chain_cutoffs"] or (),
            strict=True,
        )
    ]


@router.get(
    "/{did_aw}/log",
    response_model=list[DidLogEntry],
    dependencies=[Depends(rate_limit_dep("did_log", allow_trusted_service=True))],
)
async def get_log(request: Request, did_aw: str) -> list[DidLogEntry]:
    try:
        did_aw = validate_stable_id(did_aw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db = await _db(request)
    rows = await db.fetch_all(
        """
        SELECT did_aw, seq, operation, previous_did_key, new_did_key,
               prev_entry_hash, entry_hash, state_hash, authorized_by, signature,
               timestamp
        FROM {{tables.did_aw_log}}
        WHERE did_aw = $1
        ORDER BY seq ASC
        """,
        did_aw,
    )
    return [
        DidLogEntry(
            did_aw=row["did_aw"],
            seq=row["seq"],
            operation=row["operation"],
            previous_did_key=row["previous_did_key"],
            new_did_key=row["new_did_key"],
            prev_entry_hash=row["prev_entry_hash"],
            entry_hash=row["entry_hash"],
            state_hash=row["state_hash"],
            authorized_by=row["authorized_by"],
            signature=row["signature"],
            timestamp=row["timestamp"],
        )
        for row in rows
    ]


@router.put(
    "/{did_aw}",
    dependencies=[Depends(rate_limit_dep("did_update", allow_trusted_service=True))],
)
async def update_mapping(request: Request, did_aw: str, req: DidUpdateRequest) -> dict:
    try:
        did_aw = validate_stable_id(did_aw)
        enforce_timestamp_skew(req.timestamp)
        public_key_from_did(req.new_did_key)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db = await _db(request)

    async def write(charge: SignerCharge) -> dict:
        async with db.transaction() as tx:
            # The mapping row serializes this rotation with registrations that
            # select this identity's current key as an issuer or subject key.
            row = await tx.fetch_one(
                """
                SELECT did_aw, current_did_key
                FROM {{tables.did_aw_mappings}}
                WHERE did_aw = $1
                FOR UPDATE
                """,
                did_aw,
            )
            if row is None:
                raise HTTPException(status_code=404, detail="not found")

            previous_did_key = row["current_did_key"]
            if req.new_did_key == previous_did_key:
                raise HTTPException(
                    status_code=400, detail="rotate_key requires a different did:key"
                )
            if req.authorized_by != previous_did_key:
                raise HTTPException(
                    status_code=401, detail="authorized_by must be current did:key"
                )

            last = await tx.fetch_one(
                """
                SELECT seq, entry_hash, created_at
                FROM {{tables.did_aw_log}}
                WHERE did_aw = $1
                ORDER BY seq DESC
                LIMIT 1
                """,
                did_aw,
            )
            if last is None:
                raise HTTPException(status_code=500, detail="missing audit log head")

            next_seq = last["seq"] + 1
            prev_entry_hash = last["entry_hash"]
            if req.seq != next_seq:
                raise HTTPException(status_code=409, detail="seq mismatch")
            if req.prev_entry_hash != prev_entry_hash:
                raise HTTPException(status_code=409, detail="prev_entry_hash mismatch")

            state_hash = awid_identity_state_hash(
                did_aw=did_aw, current_did_key=req.new_did_key
            )
            if state_hash != req.state_hash:
                raise HTTPException(status_code=400, detail="state_hash mismatch")

            entry_payload = awid_log_entry_payload(
                did_aw=did_aw,
                seq=next_seq,
                operation=req.operation,
                previous_did_key=previous_did_key,
                new_did_key=req.new_did_key,
                prev_entry_hash=prev_entry_hash,
                state_hash=state_hash,
                authorized_by=req.authorized_by,
                timestamp=req.timestamp,
            )
            entry_hash = awid_sha256_hex(entry_payload)

            try:
                verify_did_key_signature(
                    did_key=req.authorized_by,
                    payload=entry_payload,
                    signature_b64=req.signature,
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=401, detail="invalid signature"
                ) from exc
            await charge(did_aw)

            rotated_at = serialization_time(
                app_clock(request.app),
                last["created_at"],
                await _latest_tree_event_for_key_holder(tx, did_aw),
            )
            await tx.execute(
                """
                UPDATE {{tables.did_aw_mappings}}
                SET current_did_key = $2,
                    updated_at = $3
                WHERE did_aw = $1
                """,
                did_aw,
                req.new_did_key,
                rotated_at,
            )

            await tx.execute(
                """
                INSERT INTO {{tables.did_aw_log}}
                    (did_aw, seq, operation, previous_did_key, new_did_key,
                     prev_entry_hash, entry_hash, state_hash, authorized_by, signature,
                     timestamp, created_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
                """,
                did_aw,
                next_seq,
                req.operation,
                previous_did_key,
                req.new_did_key,
                prev_entry_hash,
                entry_hash,
                state_hash,
                req.authorized_by,
                req.signature,
                req.timestamp,
                rotated_at,
            )

        return {"updated": True}

    return await write_with_signer_charge(request, write)


async def _latest_tree_event_for_key_holder(tx, did_aw: str):
    """The latest identity-tree event that selected this identity's key.

    Its own registrations and revocation proved its current key, and its
    children's registrations selected that key as their issuer key.
    """
    return await tx.fetch_value(
        """
        SELECT GREATEST(
            (SELECT MAX(GREATEST(registered_at, COALESCE(superseded_at, registered_at)))
             FROM {{tables.id_certificates}} WHERE id = $1 OR parent_id = $1),
            (SELECT revoked_at FROM {{tables.id_identities}} WHERE id = $1)
        )
        """,
        did_aw,
    )
