"""Signed member statements and committed registry revocation ranges."""

import base64
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from awid.did import did_key_from_signing_key
from awid.external_authority import canonical_registry_origin
from awid.signature_wire import sign_bytes
from awid.signing import canonical_json_bytes, load_signing_key_pem
from pydantic import BaseModel

from awid_service.id_tree_clock import Clock, system_clock


_MAX_POSITION = (1 << 63) - 1
_RANGE_PURPOSE = b"aweb.revocation-feed/1\n"
_MEMBER_PURPOSE = b"aweb.member-standing/1\n"
_MEMBER_LIFETIME = timedelta(minutes=30)


@dataclass(frozen=True)
class StandingSigner:
    issuer: str
    seed: bytes = field(repr=False)
    did_key: str


class MemberStandingStatement(BaseModel):
    certificate_sha256: str
    member_did_key: str
    issuer: str
    cut: str
    handle: str
    expires_at: str
    signature: str


def load_standing_signer(
    key_file: str | None, public_origins: tuple[str, ...]
) -> StandingSigner | None:
    if not key_file:
        return None
    issuer = public_origins[0] if len(public_origins) == 1 else ""
    if not issuer.startswith("https://") or canonical_registry_origin(issuer) != issuer:
        # The registry signs its feed and statements under this one name.
        raise ValueError(
            "A registry with a signing key (AWID_STANDING_SIGNING_KEY_FILE) takes "
            "exactly one origin in AWID_PUBLIC_ORIGINS, in HTTPS, lowercase and with "
            "nothing after the host but a port other than 443, for example "
            "https://registry.example.com."
        )
    seed = load_signing_key_pem(Path(key_file).read_bytes())
    return StandingSigner(issuer, seed, did_key_from_signing_key(seed))


def new_handle() -> bytes:
    return secrets.token_bytes(16)


class StandingFeedUnavailableError(RuntimeError):
    """A complete committed feed point cannot be written or read."""


async def append_invalidations(tx, handles: list[bytes]) -> None:
    """Append under the existing mutation transaction, after its object locks."""
    if not handles:
        return
    count = len(handles)
    position = await tx.fetch_value(
        """
        UPDATE {{tables.standing_feed_head}}
        SET position = position + $1
        WHERE singleton AND position <= $2
        RETURNING position
        """,
        count,
        _MAX_POSITION - count,
    )
    if position is None:
        raise StandingFeedUnavailableError("Cannot allocate a standing feed position")
    await tx.execute(
        """
        INSERT INTO {{tables.standing_feed_entries}} (position, handle)
        SELECT $1::bigint + inputs.ordinal, inputs.handle
        FROM unnest($2::bytea[]) WITH ORDINALITY AS inputs(handle, ordinal)
        """,
        position - count,
        handles,
    )


def _base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def sign_member_standing(
    signer: StandingSigner,
    *,
    certificate_sha256: str,
    member_did_key: str,
    handle: bytes,
    cut: int,
    observed: datetime,
    clock: Clock,
) -> MemberStandingStatement | None:
    """Sign one committed observation without extending its deadline."""
    if len(handle) != 16 or not 0 <= cut <= _MAX_POSITION:
        return None
    if observed.utcoffset() is None:
        return None
    try:
        deadline = observed.astimezone(timezone.utc).replace(microsecond=0)
        deadline += _MEMBER_LIFETIME
        claims = {
            "certificate_sha256": certificate_sha256,
            "member_did_key": member_did_key,
            "issuer": signer.issuer,
            "cut": str(cut),
            "handle": _base64url(handle),
            "expires_at": deadline.isoformat(timespec="seconds").replace("+00:00", "Z"),
        }
        signature = sign_bytes(
            key=signer.seed, payload=_MEMBER_PURPOSE + canonical_json_bytes(claims)
        )
    except (ValueError, OverflowError):
        return None
    finished = clock()
    if finished.utcoffset() is None or not observed <= finished < deadline:
        return None
    return MemberStandingStatement(**claims, signature=_base64url(signature))


async def read_signed_range(
    db,
    *,
    issuer: str,
    signing_key: bytes,
    after: int,
    limit: int,
    clock: Clock = system_clock,
) -> dict[str, str | list[str] | None]:
    """Sign a complete range from one primary snapshot, outside its transaction."""
    if type(after) is not int or not 0 <= after <= _MAX_POSITION:
        raise ValueError("Invalid after position")
    if type(limit) is not int or limit <= 0:
        raise ValueError("Feed range limit must be positive")
    if not issuer.startswith("https://") or canonical_registry_origin(issuer) != issuer:
        raise ValueError("Issuer must be a canonical registry origin")

    async with db.transaction() as tx:
        await tx.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        observed = clock()
        head = await tx.fetch_value(
            "SELECT position FROM {{tables.standing_feed_head}} WHERE singleton"
        )
        if head is None:
            raise StandingFeedUnavailableError("Missing committed feed head")
        if after > head:
            raise ValueError("after exceeds the committed feed head")
        cut = min(head, after + limit)
        rows = await tx.fetch_all(
            """
            SELECT position, handle FROM {{tables.standing_feed_entries}}
            WHERE position > $1 AND position <= $2
            ORDER BY position
            """,
            after,
            cut,
        )

    if len(rows) != cut - after or any(
        row["position"] != position
        for position, row in enumerate(rows, start=after + 1)
    ):
        raise StandingFeedUnavailableError("Incomplete committed feed range")
    observed_at = None
    if cut == head:
        if observed.utcoffset() is None:
            raise StandingFeedUnavailableError(
                "Feed observation clock has no UTC offset"
            )
        observed_at = (
            observed.astimezone(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
    claims: dict[str, str | list[str] | None] = {
        "issuer": issuer,
        "after": str(after),
        "cut": str(cut),
        "handles": [_base64url(row["handle"]) for row in rows],
        "observed_at": observed_at,
    }
    signature = sign_bytes(
        key=signing_key, payload=_RANGE_PURPOSE + canonical_json_bytes(claims)
    )
    return {**claims, "signature": _base64url(signature)}
