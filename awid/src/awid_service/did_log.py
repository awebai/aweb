"""Writing the DID log: only entries awid.identity_log_verify accepts."""

from __future__ import annotations

from datetime import datetime
from typing import Mapping

from fastapi import HTTPException

from awid.dns_auth import enforce_timestamp_skew
from awid.identity_log_verify import (
    IdentityLogEntryError,
    LogEntrySignatureError,
    MalformedLogEntryError,
    VerifiedIdentityLog,
    verify_log_entry,
)


def fresh_entry(*, did_aw: str, entry: Mapping[str, object]) -> VerifiedIdentityLog:
    """The verified form of an entry signed just now, or the refusal to answer."""
    try:
        verified = verify_log_entry(did_aw=did_aw, entry=entry)
    except MalformedLogEntryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except LogEntrySignatureError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except IdentityLogEntryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    enforce_timestamp_skew(entry["timestamp"])
    return verified


async def append_entry(
    tx,
    *,
    did_aw: str,
    entry: Mapping[str, object],
    verified: VerifiedIdentityLog,
    created_at: datetime,
) -> None:
    """Store ``entry``, which the caller verified as ``verified``."""
    await tx.execute(
        """
        INSERT INTO {{tables.did_aw_log}}
            (did_aw, seq, operation, previous_did_key, new_did_key,
             prev_entry_hash, entry_hash, state_hash, authorized_by, signature,
             timestamp, created_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
        """,
        did_aw,
        verified.seq,
        entry["operation"],
        entry["previous_did_key"],
        verified.current_did_key,
        entry["prev_entry_hash"],
        verified.entry_hash,
        verified.state_hash,
        entry["authorized_by"],
        entry["signature"],
        entry["timestamp"],
        created_at,
    )
