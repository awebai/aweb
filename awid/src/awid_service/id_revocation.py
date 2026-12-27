"""Identity revocation (docs/id-certificates.md §"Revocation authority and cascade").

Revocation takes the registration gate's locks in the same order
(awid_service.id_tree_gate), so it serializes with registration,
re-parenting and rotation in the domain, and it times itself after its last
lock wait. The ID itself, its current parent while that parent is valid, and
the namespace root may revoke; only the root may name an earlier cutoff.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import datetime, timezone

from awid_service.id_tree_clock import Clock, serialization_time
from awid_service.id_tree_gate import (
    IdentityTreeRefusal,
    identity_parent_did,
    lock_domain,
    lock_keys_and_subject,
    current_root,
    wire_time,
)
from awid_service.id_status import verify_parent_chain
from awid_service.namespace_epochs import latest_domain_event
from awid_service.standing_feed import (
    StandingFeedUnavailableError,
    append_invalidations,
)

SELF = "self"
PARENT = "parent"
ROOT = "root"


async def revoke_identity(
    db,
    *,
    domain: str,
    subject_id: str,
    expected_head: str | None,
    effective_from: datetime | None,
    signer: str,
    dns_authority: DomainAuthority | None,
    clock: Clock,
    count_revoker: Callable[[str], Awaitable[None]],
) -> dict:
    """Revoke ``subject_id`` for ``signer``; return its ``{revoked_at, effective_from}``.

    ``count_revoker`` is called with the revoker once its authority is
    established, before anything is written.
    """
    async with db.transaction() as tx:
        namespace = await lock_domain(tx, domain)
        # Every writer of this domain's tree holds the domain lock, so the head
        # read here cannot be re-parented before the subject row is locked.
        head = await tx.fetch_one(
            """
            SELECT certificate_id, parent_kind, parent_id
            FROM {{tables.id_certificates}}
            WHERE id = $1 AND domain = $2 AND superseded_at IS NULL
            """,
            subject_id,
            domain,
        )
        parent_did = (
            None
            if head is None
            else identity_parent_did(head["parent_kind"], head["parent_id"])
        )
        keys, subject = await lock_keys_and_subject(
            tx,
            dids={subject_id, parent_did},
            subject_id=subject_id,
            parent_id=parent_did,
        )
        # The last lock wait is behind us: everything below reads the state
        # those locks hold still, and the witness time is sampled from here.

        if subject is None:
            raise IdentityTreeRefusal("unknown_id", 404)
        if subject["domain"] != domain:
            raise IdentityTreeRefusal("domain_mismatch")
        if head is None:
            # A registered ID always has a current head; without one the
            # registry cannot say what is being revoked.
            raise IdentityTreeRefusal("evidence_unavailable", 503)
        if expected_head != head["certificate_id"]:
            raise IdentityTreeRefusal("head_conflict", 409)

        root = await current_root(tx, domain, namespace, dns_authority)
        actor = await _actor(tx, root, subject_id, parent_did, keys, signer)
        if effective_from is not None and actor != ROOT:
            raise IdentityTreeRefusal("backdate_forbidden", 403)
        if actor == PARENT:
            # The parent may revoke only while its own whole current chain is valid.
            verdict = await verify_parent_chain(
                tx,
                domain=domain,
                parent=parent_did,
                parent_key=keys[parent_did],
                dns_authority=dns_authority,
                clock=clock,
            )
            if verdict["outcome"] == "unavailable":
                raise IdentityTreeRefusal("evidence_unavailable", 503)
            if verdict["identity_valid"] is not True:
                raise IdentityTreeRefusal("revocation_forbidden", 403)

        if actor == ROOT:
            await count_revoker(f"namespace:{domain}")
        else:
            await count_revoker(subject_id if actor == SELF else parent_did)

        signer_key_epoch = None
        if actor != ROOT:
            signer_key_epoch = await tx.fetch_value(
                "SELECT MAX(created_at) FROM {{tables.did_aw_log}} WHERE did_aw = $1",
                subject_id if actor == SELF else parent_did,
            )
        now = serialization_time(
            clock, await latest_domain_event(tx, domain), signer_key_epoch
        )
        cutoff = now if effective_from is None else effective_from
        if cutoff > now:
            raise IdentityTreeRefusal("invalid_cutoff")

        if subject["revoked_at"] is not None:
            # A repeat writes nothing; only the root corrects a cutoff, and
            # only to an earlier one.
            if effective_from is None or cutoff == subject["effective_from"]:
                return _revocation(subject["revoked_at"], subject["effective_from"])
            if cutoff > subject["effective_from"]:
                raise IdentityTreeRefusal("invalid_cutoff")
            await tx.execute(
                "UPDATE {{tables.id_identities}} SET effective_from = $2 WHERE id = $1",
                subject_id,
                cutoff,
            )
            # An earlier cutoff can reach humans registered since it.
            await end_affected_standing(tx, subject_id, cutoff)
            return _revocation(subject["revoked_at"], cutoff)

        await tx.execute(
            """
            UPDATE {{tables.id_identities}}
            SET revoked_at = $2, effective_from = $3, revoked_by = $4
            WHERE id = $1
            """,
            subject_id,
            now,
            cutoff,
            signer,
        )
        await end_affected_standing(tx, subject_id, cutoff)
    return _revocation(now, cutoff)


async def _actor(tx, root, subject_id, parent_did, keys, signer) -> str:
    """Which allowed revoker ``signer`` is; refuse any other signer.

    The current root key is the root even when it is also the subject's or
    the parent's current key, so it keeps the root's authority to name a
    cutoff.
    """
    if root is not None and root["did_key"] == signer:
        return ROOT
    if keys.get(subject_id) == signer:
        return SELF
    if parent_did is not None and keys.get(parent_did) == signer:
        return PARENT
    if root is None:
        raise IdentityTreeRefusal("evidence_unavailable", 503)
    raise IdentityTreeRefusal("revocation_forbidden", 403)


# Which current IDs a revocation breaks (docs/id-certificates.md:656-662). A
# node carries the time from which it is invalid. An agent edge needs a
# currently valid parent, so an agent child inherits its parent's time. A
# human edge checks its issuer at the child's registration: a human
# registered before that time survives and stops the walk; one registered at
# or after it was never valid ('-infinity'), and nor is anything under it.
# end_affected_standing walks this rule down from a revoked ID;
# revoked_through_chain applies it up an ID's current chain. Keep them alike.
# The same statement ends the live team certificates this registry holds for
# each affected ID (member_did_aw): a service admits a same-registry member on
# its team statement alone (docs/awid-sot.md:1470-1477).
_END_AFFECTED = """
WITH RECURSIVE affected(id, invalid_from) AS (
    SELECT $1::text, $2::timestamptz
    UNION
    SELECT c.id,
           CASE WHEN c.kind = 'agent' THEN a.invalid_from
                ELSE '-infinity'::timestamptz END
    FROM {{tables.id_certificates}} c
    JOIN affected a ON c.parent_id = a.id
    WHERE c.superseded_at IS NULL AND c.parent_kind = 'identity'
      AND (c.kind = 'agent' OR c.registered_at >= a.invalid_from)
),
ids AS (SELECT DISTINCT id FROM affected),
ended_ids AS (
    UPDATE {{tables.id_certificates}} c
    SET standing_handle_ended = TRUE
    FROM ids a
    WHERE c.id = a.id AND c.superseded_at IS NULL
      AND NOT c.standing_handle_ended
    RETURNING c.standing_handle
),
ended_members AS (
    UPDATE {{tables.team_certificates}} t
    SET standing_handle_ended = TRUE
    FROM ids a
    WHERE t.member_did_aw = a.id AND t.revoked_at IS NULL
      AND NOT t.standing_handle_ended AND t.standing_handle IS NOT NULL
    RETURNING t.standing_handle
),
held_keys AS (
    SELECT l.new_did_key AS did_key
    FROM {{tables.did_aw_log}} l JOIN ids a ON l.did_aw = a.id
    UNION
    SELECT l.previous_did_key
    FROM {{tables.did_aw_log}} l JOIN ids a ON l.did_aw = a.id
    WHERE l.previous_did_key IS NOT NULL
),
ended_key_members AS (
    UPDATE {{tables.team_certificates}} t
    SET standing_handle_ended = TRUE
    FROM held_keys k
    WHERE t.member_did_key = k.did_key
      AND (t.member_did_aw IS NULL OR t.member_did_aw = '')
      AND t.revoked_at IS NULL AND NOT t.standing_handle_ended
      AND t.standing_handle IS NOT NULL
    RETURNING t.standing_handle
)
SELECT standing_handle FROM ended_ids
UNION ALL
SELECT standing_handle FROM ended_members
UNION ALL
SELECT standing_handle FROM ended_key_members
"""


async def end_affected_standing(tx, subject_id: str, cutoff: datetime) -> None:
    """End the handles of ``subject_id`` and of the current IDs its cutoff breaks.

    The walk follows the current parent index from the subject, and the
    handles are appended after the caller's locks, in its transaction
    (docs/awid-sot.md, the commit rule). Handles already ended are not
    appended again. Besides each affected ID's own certificate and the team
    certificates bound to it by member_did_aw, it ends the live key-only team
    certificates (no member_did_aw) of every key in that ID's did:aw log
    (aweb-adyx.51; docs/id-certificates.md, "Revocation authority and
    cascade").
    """
    ended = await tx.fetch_all(_END_AFFECTED, subject_id, cutoff)
    try:
        await append_invalidations(tx, [row["standing_handle"] for row in ended])
    except StandingFeedUnavailableError as exc:
        raise IdentityTreeRefusal("evidence_unavailable", 503) from exc


def revoked_through_chain(path: list[dict]) -> bool:
    """Whether a revoked ancestor breaks the ID at ``path[0]``.

    ``path`` is the ID's current chain from the ID up, each entry with
    ``kind``, ``registered_at`` and the identity's ``effective_from`` when it
    is revoked. The ID's own revocation is not considered here.
    """
    invalid_from = None
    for parent, child in zip(reversed(path[1:]), reversed(path[:-1]), strict=True):
        cutoff = parent["effective_from"]
        if cutoff is not None:
            invalid_from = cutoff if invalid_from is None else min(invalid_from, cutoff)
        if invalid_from is None or child["kind"] == "agent":
            continue
        # A human child: never valid if registered at or after the time,
        # otherwise it survives and its own chain starts clean.
        invalid_from = (
            datetime.min.replace(tzinfo=timezone.utc)
            if child["registered_at"] >= invalid_from
            else None
        )
    return invalid_from is not None


def _revocation(revoked_at: datetime, effective_from: datetime) -> dict:
    return {
        "revoked_at": wire_time(revoked_at),
        "effective_from": wire_time(effective_from),
    }


from awid.dns_verify import DomainAuthority
