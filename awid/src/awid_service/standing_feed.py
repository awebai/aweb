"""Signed member statements and committed registry revocation ranges."""

import base64
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from awid.did import did_key_from_signing_key
from awid.external_authority import canonical_registry_origin
from awid.signature_wire import sign_bytes
from awid.signing import canonical_json_bytes, load_signing_key_pem
from pydantic import BaseModel

from awid_service.id_tree_clock import Clock, system_clock


_MAX_POSITION = (1 << 63) - 1
_RANGE_PURPOSE = b"aweb.revocation-feed/1\n"
_MARKED_RANGE_PURPOSE = b"aweb.revocation-feed/2\n"
_MEMBER_PURPOSE = b"aweb.member-standing/1\n"
_MEMBER_LIFETIME = timedelta(minutes=30)
# A server without a place in this feed begins with the ends of this time. A
# statement that it can still accept was issued within the last 30 minutes, for
# a member who had not ended then, so an end that matters to it is younger than
# the statement. The other half hour is for clocks and for long transactions.
_RECENT_ENDS = timedelta(hours=1)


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


@dataclass(frozen=True)
class FeedPlace:
    """A server's place in the feed: a position, and the mark that it had there.

    Position 0, the empty prefix, has no mark."""

    after: int
    mark: str | None


async def _mark_at(tx, position: int) -> str | None:
    mark = await tx.fetch_value(
        "SELECT mark FROM {{tables.standing_feed_entries}} WHERE position = $1",
        position,
    )
    return None if mark is None else str(mark)


async def _place_or_recent_ends(tx, asked: FeedPlace | None, head: int) -> int:
    """The position that ``asked`` names in this feed; for a place that the
    feed does not have, or none, the one before the ends of the last hour."""
    if (
        asked is not None
        and asked.after <= head
        and asked.mark == await _mark_at(tx, asked.after)
    ):
        return asked.after
    before = await tx.fetch_value(
        """
        SELECT position FROM {{tables.standing_feed_entries}}
        WHERE appended_at <= now() - $1::interval
        ORDER BY appended_at DESC, position DESC
        LIMIT 1
        """,
        _RECENT_ENDS,
    )
    return 0 if before is None else before


async def read_signed_range(
    db,
    *,
    issuer: str,
    signing_key: bytes,
    after: int,
    limit: int,
    clock: Clock = system_clock,
) -> dict[str, str | list[str] | None]:
    """Sign a complete range after a position, for a server without marks."""
    claims, _ = await _read_range(
        db, issuer=issuer, after=after, asked=None, limit=limit, clock=clock
    )
    return _signed(claims, signing_key, _RANGE_PURPOSE)


async def read_marked_range(
    db,
    *,
    issuer: str,
    signing_key: bytes,
    asked: FeedPlace | None,
    limit: int,
    clock: Clock = system_clock,
) -> dict[str, Any]:
    """Sign a complete range from the place that a server names; else, and for
    a server without one, from the ends of the last hour. The answer says what
    it was asked, and the mark of its cut."""
    claims, mark = await _read_range(
        db, issuer=issuer, after=None, asked=asked, limit=limit, clock=clock
    )
    named = None if asked is None else {"after": str(asked.after), "mark": asked.mark}
    return _signed(
        {**claims, "asked": named, "mark": mark}, signing_key, _MARKED_RANGE_PURPOSE
    )


def _signed(claims: dict[str, Any], signing_key: bytes, purpose: bytes) -> dict:
    signature = sign_bytes(
        key=signing_key, payload=purpose + canonical_json_bytes(claims)
    )
    return {**claims, "signature": _base64url(signature)}


async def _read_range(
    db,
    *,
    issuer: str,
    after: int | None,
    asked: FeedPlace | None,
    limit: int,
    clock: Clock,
) -> tuple[dict[str, Any], str | None]:
    """A complete range from one primary snapshot, and the mark of its cut.

    After ``after``, or, without it, from the place that ``asked`` names."""
    if after is not None and not 0 <= after <= _MAX_POSITION:
        raise ValueError("Invalid after position")
    if type(limit) is not int or limit <= 0:
        raise ValueError("Feed range limit must be positive")
    if not issuer.startswith("https://") or canonical_registry_origin(issuer) != issuer:
        raise ValueError("Issuer must be a canonical registry origin")

    observed = clock()
    head = await _head(db)
    if (head == asked) if after is None else (head.after == after):
        # Nothing ended since: one statement answers most polls.
        return _claims(issuer, head.after, head.after, [], observed), head.mark

    async with db.transaction() as tx:
        await tx.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        observed = clock()
        head = (await _head(tx)).after
        if after is None:
            after = await _place_or_recent_ends(tx, asked, head)
        if after > head:
            raise ValueError("after exceeds the committed feed head")
        cut = min(head, after + limit)
        rows = await tx.fetch_all(
            """
            SELECT position, handle, mark FROM {{tables.standing_feed_entries}}
            WHERE position > $1 AND position <= $2
            ORDER BY position
            """,
            after,
            cut,
        )
        mark = str(rows[-1]["mark"]) if rows else await _mark_at(tx, cut)

    if len(rows) != cut - after or any(
        row["position"] != position
        for position, row in enumerate(rows, start=after + 1)
    ):
        raise StandingFeedUnavailableError("Incomplete committed feed range")
    return _claims(issuer, after, cut, rows, observed if cut == head else None), mark


async def _head(db) -> FeedPlace:
    """The feed's last position, with its mark."""
    row = await db.fetch_one(
        """
        SELECT h.position, e.mark FROM {{tables.standing_feed_head}} h
        LEFT JOIN {{tables.standing_feed_entries}} e ON e.position = h.position
        WHERE h.singleton
        """
    )
    if row is None:
        raise StandingFeedUnavailableError("Missing committed feed head")
    return FeedPlace(row["position"], None if row["mark"] is None else str(row["mark"]))


def _claims(
    issuer: str, after: int, cut: int, rows: list, observed: datetime | None
) -> dict[str, Any]:
    """The range's claims; ``observed`` is when the feed ended at ``cut``."""
    observed_at = None
    if observed is not None:
        if observed.utcoffset() is None:
            raise StandingFeedUnavailableError(
                "Feed observation clock has no UTC offset"
            )
        observed_at = (
            observed.astimezone(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
    return {
        "issuer": issuer,
        "after": str(after),
        "cut": str(cut),
        "handles": [_base64url(row["handle"]) for row in rows],
        "observed_at": observed_at,
    }
