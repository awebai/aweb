"""Replacement announcements the service keeps for contacts to verify.

docs/trust-model.md, "Identity Key Loss": when a lost key is replaced, the
address controller reassigns the address and signs an announcement naming
the address, the old did:aw and the new did:key. The replacement key gives it
to its service. The service checks it against the address's current
resolution, and returns it as `replacement_announcement` on messages signed by
the new key. The receiving client verifies it again
(cli/go/awid/client.go verifyReplacementAnnouncement): the service's check
only decides what it is willing to carry.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from awid.signing import canonical_json_bytes, verify_did_key_signature

# The client's AnnouncementMaxAge (cli/go/awid/signing.go): an older or
# further-future announcement is refused there, so it is not kept here.
ANNOUNCEMENT_MAX_AGE = timedelta(days=7)


class ReplacementAnnouncementRefused(ValueError):
    """The announcement is not one the service will carry."""


def replacement_claims(announcement: dict) -> dict:
    return {
        "address": announcement["address"],
        "controller_did": announcement["controller_did"],
        "old_did": announcement["old_did"],
        "new_did": announcement["new_did"],
        "timestamp": announcement["timestamp"],
    }


def check_replacement_announcement(
    announcement: dict,
    *,
    caller_did_key: str,
    current_did_aw: str,
    current_did_key: str,
    controller_did: str,
    now: datetime,
) -> None:
    """Refuse an announcement that the address's current resolution does not support."""
    if announcement["new_did"] != caller_did_key:
        raise ReplacementAnnouncementRefused("replacement_not_caller")
    if announcement["new_did"] != current_did_key:
        raise ReplacementAnnouncementRefused("replacement_not_current")
    old = announcement["old_did"]
    if not old.startswith("did:aw:") or old == current_did_aw:
        raise ReplacementAnnouncementRefused("replacement_old_did_invalid")
    if announcement["controller_did"] != controller_did:
        raise ReplacementAnnouncementRefused("replacement_controller_mismatch")
    try:
        moment = datetime.fromisoformat(
            announcement["timestamp"].replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise ReplacementAnnouncementRefused("replacement_timestamp_invalid") from exc
    if moment.tzinfo is None:
        raise ReplacementAnnouncementRefused("replacement_timestamp_invalid")
    if abs(now - moment.astimezone(timezone.utc)) > ANNOUNCEMENT_MAX_AGE:
        raise ReplacementAnnouncementRefused("replacement_timestamp_stale")
    try:
        verify_did_key_signature(
            did_key=controller_did,
            payload=canonical_json_bytes(replacement_claims(announcement)),
            signature_b64=announcement["controller_signature"],
        )
    except Exception as exc:
        raise ReplacementAnnouncementRefused("replacement_signature_invalid") from exc


async def store_replacement_announcement(db, announcement: dict) -> None:
    await db.get_manager("aweb").execute(
        """
        INSERT INTO {{tables.replacement_announcements}}
            (address, new_did, old_did, controller_did, announced_at, controller_signature)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (address, new_did) DO UPDATE SET
            old_did = EXCLUDED.old_did,
            controller_did = EXCLUDED.controller_did,
            announced_at = EXCLUDED.announced_at,
            controller_signature = EXCLUDED.controller_signature,
            stored_at = clock_timestamp()
        """,
        announcement["address"],
        announcement["new_did"],
        announcement["old_did"],
        announcement["controller_did"],
        announcement["timestamp"],
        announcement["controller_signature"],
    )


async def replacement_announcements_for(
    db, senders: set[tuple[str, str]]
) -> dict[tuple[str, str], dict]:
    """The kept announcement for each (address, did:key) sender, by that pair."""
    if not senders:
        return {}
    addresses, keys = zip(*sorted(senders), strict=True)
    rows = await db.get_manager("aweb").fetch_all(
        """
        SELECT r.address, r.new_did, r.old_did, r.controller_did,
               r.announced_at, r.controller_signature
        FROM unnest($1::text[], $2::text[]) AS s(address, new_did)
        JOIN {{tables.replacement_announcements}} r
          ON r.address = s.address AND r.new_did = s.new_did
        """,
        list(addresses),
        list(keys),
    )
    return {
        (row["address"], row["new_did"]): {
            "address": row["address"],
            "old_did": row["old_did"],
            "new_did": row["new_did"],
            "controller_did": row["controller_did"],
            "timestamp": row["announced_at"],
            "controller_signature": row["controller_signature"],
        }
        for row in rows
    }
