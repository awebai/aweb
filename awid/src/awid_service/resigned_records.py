"""Atomic re-signing of the team-server record during a team-key rotation.

docs/awid-sot.md, "Team-key rotation and the team-server record": the rotate
request may carry the stored aweb.team-server/1 record re-signed with the new
team key. It must be unchanged apart from ``team_did_key`` and a newer
``issued_at``, and it is replaced in the rotation's own transaction.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from awid.signing import canonical_json_bytes
from awid.team_server_record import TeamServerRecordError, verify_team_server_record

DEFAULT_ROTATE_MAX_BODY_BYTES = 4 * 1024 * 1024


class SignedRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record: dict[str, Any]
    signature: str = Field(..., min_length=1, max_length=256)


class ResignedRecords(BaseModel):
    model_config = ConfigDict(extra="forbid")

    team_server: SignedRecord | None = None


def rotate_max_body_bytes_from_env() -> int:
    """The deploy-configured rotate body limit; never below the documented default."""
    raw = (os.getenv("AWID_ROTATE_MAX_BODY_BYTES") or "").strip()
    value = int(raw) if raw else DEFAULT_ROTATE_MAX_BODY_BYTES
    if value < DEFAULT_ROTATE_MAX_BODY_BYTES:
        raise ValueError(
            f"AWID_ROTATE_MAX_BODY_BYTES must be at least {DEFAULT_ROTATE_MAX_BODY_BYTES}, got {value}"
        )
    return value


def _comparable(record: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in record.items()
        if key not in ("team_did_key", "issued_at")
    }


def _incomplete(*, missing: bool = False, extra: bool = False, changed: bool = False):
    return HTTPException(
        status_code=409,
        detail={
            "code": "resigned_records_incomplete",
            "message": "resigned_records must re-sign exactly the stored team-server record",
            "missing": {"team_server": missing},
            "extra": {"team_server": extra},
            "changed": {"team_server": changed},
        },
    )


async def apply_resigned_records(
    tx,
    *,
    team_uuid,
    team_id: str,
    new_team_did_key: str,
    resigned: ResignedRecords | None,
) -> None:
    """Replace the stored team-server record with its re-signed form, or refuse
    with nothing changed.

    The re-signed record must verify exactly as PUT .../server would accept it
    under the new key, and be newer than the stored record with the same server.
    Without ``resigned`` this is the non-atomic path: the stored record keeps the
    old key and verifiers refuse it as stale until it is re-published.
    """
    if resigned is None:
        return
    stored = await tx.fetch_one(
        "SELECT record_json, issued_at FROM {{tables.team_server_records}} WHERE team_uuid = $1 FOR UPDATE",
        team_uuid,
    )
    entry = resigned.team_server
    if entry is None:
        if stored is not None:
            raise _incomplete(missing=True)
        return
    try:
        verified = verify_team_server_record(
            entry.record,
            entry.signature,
            team_id=team_id,
            current_team_did_key=new_team_did_key,
            now=datetime.now(timezone.utc),
        )
    except TeamServerRecordError as exc:
        raise HTTPException(
            status_code=422, detail={"code": exc.code, "message": f"team_server: {exc}"}
        ) from exc
    if stored is None:
        raise _incomplete(extra=True)
    unchanged = _comparable(entry.record) == _comparable(
        json.loads(stored["record_json"])
    )
    if not unchanged or verified.issued_at <= stored["issued_at"]:
        raise _incomplete(changed=True)
    await tx.execute(
        """
        UPDATE {{tables.team_server_records}}
        SET record_json = $2, signature = $3, team_did_key = $4, server_url = $5, issued_at = $6,
            updated_at = NOW()
        WHERE team_uuid = $1
        """,
        team_uuid,
        canonical_json_bytes(entry.record).decode("utf-8"),
        entry.signature,
        new_team_did_key,
        verified.server_url,
        verified.issued_at,
    )
