# Readmit a global team member after signing-key rotation

Proposed for aweb-aebe. The identity holder rotates the key, the team
controller authorizes continuation of the membership, and aweb updates the
member's existing projection. The fix targets the released native team path.
Each team decides separately.

[Certificate reissuance](../aweb-sot.md#certificate-reissuance) already calls
for a new team certificate when the member rotates. The released revoke,
add and fetch steps can leave the aweb projection on the old key. Fresh team
auth cannot find the new key and ordinary connect refuses the occupied alias
(`server/src/aweb/team_auth_deps.py:485-491`,
`server/src/aweb/routes/connect.py:284-306`). This was reproduced with
aw 1.36.59 and server 1.27.55.

## Controller authorizes continuity in AWID

After `aw id rotate-key`, the team controller uses a dedicated
`aw id team reissue-cert <alias> --after-rotation` mode. It signs a new
certificate with the current team key, keeping the team, alias, global scope,
stable DID and address claim, if present. Resolve the current identity
through the authoritative registry and verify its rotation history from the
predecessor key to the current key. Verify any address using the existing
identity rules. Regular `reissue-cert` keeps its same-key contract.

The proposed additive registry contract records an explicit controller act
to **retain the existing membership**. A controller-signed request binds
that intent, registry origin, exact live team incarnation, operation ID,
predecessor ID and canonical digest, and successor ID and canonical digest.
The certificate itself has the usual team signature. The team controller
authorizes membership and the identity authority establishes key continuity.
Both facts are required.

AWID checks current team authority and verifies the exact predecessor
and replacement. Under the team write fence it rechecks the incarnation,
team key and active predecessor. In one database transaction it revokes
the predecessor, inserts the new signed blob and retains the authorized
transition, including the signer and operation ID. AWID's existing team
key rotation uses a transaction for its certificate changes
(`awid/src/awid_service/routes/teams.py:1041-1124`). The unique active alias
stays occupied at every committed cut. An ordinary removal that wins the
race makes this swap refuse. An exact retry resolves to the retained
operation for that incarnation. A revoked or displaced successor is reported
as superseded and never made active again.

For a member already stranded by released revoke, add and fetch, provide a
controller-confirmation mode. The current team controller explicitly signs
the same intent and exact pair after inspecting both records in the live
incarnation. AWID records it under the same fence while the predecessor is
revoked and the successor is still active. This mode changes neither
certificate. Ordinary admission creates no continuity record. Revocation
followed by admission of the same stable DID and alias is insufficient to
inherit local membership. Disallow conflicting transitions for an exact
predecessor or successor.

Without explicit continuity the member uses separate team removal and
admission. If the old global projection still occupies the alias, archive
it through the deployment's authorized global lifecycle operation, where
available, before trying a fresh admission under that alias. A fresh
admission under a different available alias uses the existing native CLI.
Neither path inherits the old projection's state through this operation.

## Resume from disk

- The controller persists the operation ID, exact request content and signed
  replacement under the controller home before submit, using an atomic
  pending record as in `cli/go/cmd/aw/id_rotate_key.go:107-147`. Complete
  the durable write before sending the request. On timeout
  or restart, use the recorded operation under the same authority and
  incarnation. The transport request can be signed again with a fresh
  timestamp. Recover the outcome from the recorded AWID operation and
  verify its current state before reporting success. Clear the pending
  record only after persisting the definitive outcome. The handoff names
  the operation, incarnation and both certificate IDs. Retrying never
  mints a different certificate.
- The member's explicit reconnect flow persists a receipt with the projected
  predecessor ID, successor ID, operation ID, exact team and workspace
  target before it replaces the installed certificate. It fetches the
  successor by exact ID with the normal certificate checks and uses the
  receipt for reconnect. For a member who already fetched, the controller's
  confirmation names the projected predecessor. The service still checks
  it against the actual live row. The installed certificate alone never
  decides the predecessor.
- If the reconnect response was lost, replay the same receipt. The server
  compares its committed transition receipt and current member and workspace
  to the exact request, and verifies fresh successor standing before
  returning success. A newer transition, removal or detached workspace
  yields a conflict or refusal. The receipt grants no authority on its own.
- If the identity rotates again before reconnect, stop retrying the older
  successor. The controller swaps the current active certificate to the
  current identity key and hands off the new ID with the earlier receipt.
  Reconnect can advance directly from the actual projected predecessor
  along an unbroken sequence of recorded continuity acts in the same
  incarnation, with intervening certificates revoked. If the earlier
  reconnect actually committed, use that resulting projection as the
  predecessor after reconciling the service receipt. Ordinary removal or
  separate admission breaks the sequence.

## Member reconnects in place

The member invokes the explicit rotation mode of `aw workspace connect`.
It uses a distinct native operation, with no fallback to ordinary connect.
Require direct proof of the new member key using
[request-bound team auth v2](../team-auth-envelope-v2.md#verification). The
signed body binds the projected predecessor and final successor IDs, the
requested transition, and any client-selected workspace target. Compact v1
and grants cannot call this operation. The verifier matches the signed
successor ID to the presented certificate, then compares its canonical
signed digest with the authoritative record.

For the released path, a fresh exact AWID read returns the verified
continuity record or sequence, exact certificate digests, registration
status and current team key from one view of the live incarnation. The
reader supplies the exact certificate IDs. The read exposes no roster.
The current status read is by certificate ID alone
(`awid/src/awid_service/routes/teams.py:1497-1549`). The new read must also
prove the old record and new record belong to the same live incarnation.
For a pre-existing projection without an incarnation pin, accept only an
unambiguous exact predecessor registration in that incarnation under the
locally admitted team authority. An ID registered in multiple incarnations
or unproven old provenance refuses.

The fresh verified read authorizes the local compare-and-swap. Independently
verify the current identity key, required current chain and verified
rotation history from the projected key via the stable DID. Under the
admitted-team, workspace and member locks, compare the exact live projection
with the observed old certificate, key, verified stable DID and team
authority. Refuse if the workspace is detached, the new key is already bound
to another live member, or the binding changed. Refresh any evidence that
aged out while waiting and retry from the observed basis. The commit updates
the key, certificate and verified identity fields on the same rows and
records the completed transition. The member and workspace IDs, alias,
profile, claims and history stay intact.

The two stores commit separately. Until reconnect, the new credential
cannot send as a connected member. The old credential is subject to the
existing identity and revocation checks, including the released cache
policy. Revocation becomes effective for requests according to that policy
([membership revocation](../aweb-sot.md#agent-removed-from-team)). A local
projection update neither extends the cache window nor transfers old grants.

If AWID removes the successor after the read but before the local commit,
the commit can leave a projection whose credential is already revoked.
Refresh successor standing and its current identity binding before
returning success. If removal is
observed, return revoked and leave the row for the normal lifecycle. If
standing is unavailable, return a retryable result, with the exact operation
still recoverable. The write and its receipt never confer send or grant
authority on their own. Those paths check their exact current credential
and its standing under the existing revocation contract, including
`server/src/aweb/identity_grant_status.py:134-174` for grants. A fresh denial
must not be replaced by an older positive view or copied into a new cache
window. Removal after the final read is handled by the same standing rules.

## One-organisation integration

Use the same controller act and local transition through the organisation's
existing team-controller signer. The released CLI's local BYOT signing mode
is one caller. Rotation preserves the member's verified position in the
identity tree. The current leaf and chain must bind the new key wherever
admission requires them. For ordinary membership the destination team may
admit an eligible foreign-issuer human without changing their parent or
issuer. Apply the pilot's verified agent admission requirements
(aweb-adyx.4). An admin team uses the typed admin admission lane with current
designation, team incarnation and eligible same-organisation identity
evidence (aweb-adyz.4).
[Identity rules](../id-certificates.md#5-presentation-binding-and-verification-result) ·
[Organisation authority](../human-approval-architecture.md#the-rule-everything-rests-on)

The pilot obtains current membership and identity evidence from its
aweb-aeal standing and feed verifier (aweb-adyx.10). Bind the verified
controller act and exact predecessor and successor to that current team
incarnation and check the same invalidation dependencies used at admission.
The pilot uses its admission and request-proof lane at this boundary.
The live exact-read adapter and the confirmation for legacy revoke and
reissue are part of the released repair.

## Acceptance

- First show the real AWID, aweb and CLI stack refusing a fresh send after
  rotation. With the fix, deliver a fresh send, refuse the old credential,
  verify one active certificate for the alias, and retain the member,
  workspace and an existing claim.
- Drop each response across process restart. Check the exact certificate
  and successor remain recoverable. Exercise another rotation before
  reconnect, and use held events for removal before the AWID read,
  between the read and local commit, and after commit. Verify send and
  grant refusal when current standing has observed removal, including
  on replay.
- Refuse ordinary same-DID removal and separate admission without controller
  confirmation, a different-DID admission under the same alias, a recreated
  team, a changed signed ID or workspace, a different canonical certificate
  under the same ID, and compact v1. Include valid stranded-member
  confirmation and ordinary same-key reconnect as controls.
- Add a fresh-send phase to the journey and update the AWID and aweb
  reissuance contracts and CLI help. Deploy the new registry and server
  capabilities before enabling the CLI flow. An unsupported peer gets an
  explicit refusal.
