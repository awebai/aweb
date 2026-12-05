# Moving an organisation: object and authority boundaries

Status: design for review, aweb-adyx.32 (O14). No movement command, export
format, service deployment or key transfer is implemented by this document.

Goal 1: customers can change where their organisation runs without mistaking a
routing change, copied database or transferred key for verified continuity.

The approved three-profile proposal (c30d55e4-cee1-4aac-84d0-5e416a8f7836,
5 December 2026) separates changing servers, changing key custody and changing
domain. This design retains those distinctions. It does not implement the
parked registry-configuration redesign.

## Governing authorities

The [trust model](../trust-model.md#authority-graph) separates namespace,
team-controller and identity keys. A namespace controller can change a team's
registered key or an address. It cannot rotate another identity's key. A team
key signs membership, not identity continuity. Hosting gives neither authority.

The customer holds DNS, namespace and team keys on its own domain, whether it
runs the servers or uses another operator's servers. For a hosted child the
service holds the namespace and team keys; the parent retains its controller
replacement power. Obtaining the child's current key does not remove that
power. Member identity custody remains an independent decision in every case.

The hosted implementation owner must review its own storage and custody fit
against Cloud `docs/design/custody-and-bootstrap.md` sections 1 and 7.4 for
movement, and section 8 for creation of the two profiles. This public
design requires no particular hostname, database schema or deployment system.

The contracts for [namespace continuity](../id-certificates.md#namespace-continuity-and-replacement),
[registry facts](../awid-sot.md), [onboarding](../byot-onboarding-contract.md)
and [messaging](../identity-messaging-contract.md) continue to apply. A new
movement facility cannot narrow released readers or reinterpret an existing
rotation, recovery or retry as a different act.

## Four separately verified operations

1. **Same domain, new servers:** preserve the authorities and identifiers;
   establish destination service, transfer only authorized state, then change
   routing. Moving mail and moving the registry are separate operations.
2. **New key holder:** use the provider's supported custody operation for
   specifically named keys. A provider may offer rotation only: the hosted
   profile has no private-key export lane and rotates to a key the customer
   generated outside the service. Do not promise exclusive custody of a key
   another holder has known; rotation establishes a new signing boundary.
3. **New domain:** establish the destination namespace and teams. Registered
   identities retain their original issuing domain. New team IDs and address
   names are distinct from the old ones, even if the same identities join.
4. **History export/import:** copy specified records under their existing read
   and write authority. This neither establishes service routing nor grants
   membership or current identity authority.

A combined customer journey composes these operations explicitly; success in
one does not mark another complete. Until the required destination producer
and verifier exist, that operation remains unavailable rather than using a
database copy or a DNS change as substitute proof.

## Per-object contract

In this table, the source and destination are independently selected. A
destination key, registry pin or service URL is never taken on trust from an
unverified export. Existing authorization and visibility rules govern reads.

| Object | Same-domain server move | Custody change | Domain change | Authority, old access and completion |
|---|---|---|---|---|
| Namespace and root epochs | Preserve the namespace, current controller, epochs and delegation witnesses. A registry migration must retain the evidence needed to verify them. | Use two-key namespace rotation for continuity when both keys are available. New-key-only DNS/parent recovery opens a replacement epoch; do not label it rotation. | Create the new namespace under its own DNS or parent authority. Retain the old issuer's namespace and evidence for identities issued there. | Current controller proofs and exact DNS/parent checks are the existing owners. Read back current key, epoch kind/sequence and delegation witnesses independently. A hosted parent's replacement power persists on its child domain. |
| Namespace and team private keys | No transfer is implied. Customer keys remain at their customer holder even if the destination hosts messaging. | Inventory each key and holder separately. Destination proves possession through the existing role-specific act. The hosted profile exports no private key: it rotates to externally generated customer keys. A delegated child remains subject to its parent's replacement power after this same-domain custody change; only changing to a customer-controlled domain removes that dependency. | No old key automatically controls the new namespace. A deliberate reuse still requires the new domain's authority and does not merge the namespaces. | A reported erasure is not proof that no copy exists. Verify old-key refusals after rotation using that operation's existing semantics. Never export member keys merely because organisation keys move. |
| Registered person/agent IDs and key logs | Keep each did:aw, current did:key, log, enrollment domain, certificate revisions and revocations. A routing change does not enroll it again. | Identity-key custody requires that identity's separate authorization. If its key rotates, retain its stable-ID log and reissue affected memberships as required. Controller/team-key possession cannot replace it. | The registered ID keeps its original issuer domain. A new address may name that same ID; it is not a new issuer. | Verify current key and complete chain at the original issuer, including replacement/revocation evidence. If that evidence cannot be preserved or served, refuse continuity; do not reset the log or manufacture a fresh identity with the old name. |
| Local agents and carried chains | Retaining the local key retains its did:key; destination admission still verifies its carried chain and exact team credential. There is no new global identity from copying a home. | Transfer only explicitly authorized local identity custody; a new key is a new local identity unless an existing distinct replacement contract applies. | A new team needs its own admission. Do not infer a new-domain chain or global identity from the old local credential. | Independently verify the leaf key, verified issuer/human chain, team and credential at destination. Seat-start effect guards and receipts remain separate; a move does not bypass them. |
| Teams and team-key records | Same canonical team ID, current team key and visibility. Destination service admission must accept that current authority. | Team-key rotation retains the team record but invalidates old-key credentials under the existing contract; renew credentials explicitly. | A new name:domain is a different team. Same display name, controller or roster does not confer membership. | The namespace controller owns the registered team key; the team key signs membership and the service record. Read back key, visibility and service record. An old server is not made unable to serve historical data merely by changing that record. |
| Membership certificates, revocations and standing | Preserve exact certificate bytes/IDs and revocation history. Establish fresh destination admission and complete standing-feed state; do not copy verified:true or revive a revoked credential. | Existing current-team-key rules decide which certificates survive. Reissue under a changed team key; a copied home is not a new membership grant. | Admit to the new team through its existing authority. Old membership remains until explicitly revoked; neither a new address nor a file edit removes it. | Verify each affected credential at its selected team registry and current ID authority. Keep unrelated teams untouched. Refuse stale/gapped standing; never reset a feed checkpoint under an unchanged issuer to make an old statement usable. |
| Addresses and contacts | Preserve exact namespace/name to did:aw bindings. Update delivery origins with the existing authorized address/route operation. | Authority to reassign the address belongs to the namespace controller, separately from the identity key. | The new-domain address is a different name; it may bind the same verified identity. Old addresses need a separate retain, retire or reassign decision. | Resolve both old and new names independently. Contacts remain bound to the existing identity; address reassignment never transfers contact trust or old conversation participation. Do not silently forward to a replacement identity. |
| Service records and delivery routes | The team-key owner signs the destination team-server record. Address delivery origins and registry DNS/pins are separate facts; update and verify each required route independently. | A new holder still signs only within that key's authority. Operating the destination supplies no team key or member credential. | Establish destination service and new-domain routes under their respective authorities. | Verify signed server record, selected origin and pin, then exercise actual connect and delivery. A DNS answer alone proves neither imported registry state nor a working mailbox. A registry migration alone proves no mail move. |
| Grants, active sessions and pending acts | Do not treat imported sessions or cached success as destination authorization. Preserve only supported, scoped state with its original expiry and revocation/liveness checks. | Invalidate capabilities whose underlying signing authority ends; do not create a fresh expiry to hide the change. | No implicit widening to the new team, domain or audience. Use the existing grant/admission owners. | An uncertain dispatched act retains its original IDs and reconciliation receipt. Destination readiness does not authorize replaying it as a new act. Existing grants must still refuse revoked/expired authority. |
| Messages, conversations, events and receipts | Authorized import preserves signed envelopes, stable participants, message/conversation IDs, deduplication and effect receipts. It cannot turn stored signatures into current sender authority. | Message decryption keys belong to their identity/key holder, independently of organisation custody. Losing them may leave encrypted history unreadable. | Historical names and participants remain historical facts. New-domain membership does not rewrite authors or add participants. | Check manifest counts/digests and original signatures where available, plus exact-retry outcomes. Preserve already established remote effects; do not resend old messages or replay events as new deliveries. A storage copy without these invariants is not a qualified history import. |
| Configuration and provenance | Independently verify the current controller-signed record, not a repository checkout or cached plan. | Verify the record under the current authorized controller; signing a replacement record remains its own act. | Produce a new-domain record with its actual team IDs and separately authorized configuration. An old-domain record is not valid for the new domain. | Git provenance may be absent. A movement receipt or Git object ID is not a registry revision or permission. Current record readback and all membership-dependent reads remain separate. |

## Cutover, uncertainty and recovery

The movement coordinator is a caller, not a new signing authority. Its retained
operation record identifies the selected source/destination, authorized object
manifest and digest, expected current public authorities, original effect IDs,
and per-operation state. It contains no private keys. This is a requirement on
a future producer, not a new released wire format.

1. Inventory and review before dispatch. Establish destination authorization,
   capacity, verifier readiness and a bounded export/import mechanism. Show
   which objects remain at source and any periods of interruption.
2. Establish an authorized consistent snapshot plus a terminal cut or a
   supported delta catch-up. Do not claim zero loss from an unfenced copy.
   Quiescing a source is an operator effect with its own authority.
3. Verify imported state independently before changing routes. A manifest
   checksum proves integrity relative to that manifest, not authenticity or
   authorization. Preserve history needed for revocation, deduplication and
   issuer continuity, not only active rows.
4. Perform each authority/routing change through its existing owner. A
   registry origin change also needs a reviewed client-pin and standing-key
   transition. Do not clear explicit pins, accept keys asserted by the
   destination, reset feed positions or manufacture a fresh feed observation.
5. Exercise new destination requests and independent readback. Reconcile an
   ambiguous response under the original operation before any retry. A second
   import, issuance or send is not a substitute for a lost-response check.
6. Retire the source only after destination verification and the applicable
   freshness/cutover interval. Verify old-key/credential refusals where an
   authority ended. Source retention and destruction remain explicit,
   separately authorized operations; deletion is not a rollback strategy.

Before a routing effect, a failed move may leave source service active and the
destination quarantined. After a routing effect, read current authority and
both sides' receipts before rollback. After an irreversible rotation or
revocation, rollback cannot reinstall old authority. Use a new authorized
recovery act. If the old issuer is unavailable, do not make chain verification
pass by substituting the new domain or registry.

Same-domain registry migration needs a producer that preserves the complete
registry history and gives existing pinned clients a supported transition.
It is not qualified merely by changing `_awid` or copying a database. The
first hosted profile does not promise an arbitrary customer-selected registry
with the hosted mail service; qualifying that combination is separate scope.
The retained issuer is the identity's original issuing domain, not necessarily
one physical server forever: changing its registry still requires that
supported pin, standing-key and feed transition. Current native clients refuse
a DNS registry that differs from the recorded pin; omission preserves the pin.
Clearing a home or its pin is not a transition producer.

Likewise, new-domain admission is not a generally available cross-registry
first-admission path. A native home not yet admitted to the target team selects
its identity's recorded registry; same-registry new-team admission is the
supported neighbour. An unrelated target registry needs its own reviewed
admission/evidence producer, not fabricated installed membership or a replaced
identity issuer. Existing cross-registry memberships remain a distinct case.

## Privacy and history boundaries

Only data the exporter may read is eligible. The destination must separately
authorize the import and later readers. A move grants no cross-team roster or
conversation access. Credentials, private keys, account sessions and unrelated
tenant data are excluded unless their own explicit custody process applies.
Transport/storage confidentiality, expiry of staging exports and operator
access must be stated by the concrete format and operator lane.

Public controller/team/identity facts remain public as their contracts state.
Private message content does not become public through a migration manifest.
For encrypted messages, preserve ciphertext and original assertions without
promising recovery when the recipient's archived decryption keys are absent.
For server-readable messages, the destination operator can see the imported
plaintext; this is a different fact from permission to read as a member.

No portable history export/import interface is specified by today's message
read APIs. A future bounded format must enumerate supported object types,
integrity/signature checks, authorization, limits/paging, retention, errors,
deduplication and replay behavior before it can qualify a full move.

## Distinguishing journeys

Each journey records exact binaries/service versions, authorities and pins,
original operation IDs, source/destination observations and the tested fault.
Fixtures are labelled; a read-only plan is not a completed move.

| Journey | Positive and independent completion | Refusal or interrupted neighbour |
|---|---|---|
| Same domain, mail service only | Existing IDs, team and valid certificates connect at destination; verified mail/reply retains thread; registry key/epoch/history unchanged. | A signed server record with the wrong team key refuses; changing DNS without destination state does not qualify completion. |
| Same domain, registry only | Preserve key logs, enrollment, epochs, certificates/revocations and feed semantics; independent current reads agree; mail routes remain unchanged. | Missing historical revocation, regressed feed or unproven pin/key change refuses; old credential never becomes active through import. |
| Customer keys, different server operator | Customer signer publishes destination service record; destination independently accepts membership; no organisation or identity private key enters its storage. | Merely hosting a server or knowing the domain gives no controller/team signing authority. |
| Custody/rotation | Separate namespace two-key continuity from team rotation and identity rotation; read back exact surviving/reissued credentials and unaffected neighbours. | Old-holder signatures refuse where rotation ends authority; key-loss recovery is reported as replacement, not continuity. |
| Hosted child to customer domain | New namespace/team/address names; original registered IDs still verify at their original issuer; separately admitted new-team certificates work. | Taking the hosted child's key does not remove parent replacement power; old-team membership is not accepted as new-team membership. |
| History with a lost response | Manifest and imported signed objects agree; original-ID reconciliation returns the established outcome only after the operation's current signature, participant, encryption and admission checks, without another remote message/event. An unsettled or refused outcome stays with its reconciliation owner. | Partial/altered manifest, unauthorized team, changed participants and reused IDs with different payloads refuse without publishing partial imported history. |
| Failure during cutover | Original operation resumes from independent readback and receipts; source retention is still explicit. | Fail before routing, after routing and after rotation separately. Never recreate a revoked credential or retry an uncertain effect with new IDs. |

Use unaffected-person and unaffected-team controls beside each revocation or
access test. Freshness tests must exercise the owners' actual bounds, including
ordinary standing's exclusive 30-second complete-feed bound and the distinct
live checks for authority-creating acts. Do not use the 30-minute statement
signature lifetime as the revocation interval.

## Review and remaining decisions

Install reviews public/native producer availability, pin transition, evidence
and receipt consumption. Pilot reviews hosted custody, data inventory,
transaction/snapshot and operator boundaries. Protocol owns this object model.
This document is not evidence that any listed journey has run.

Before a history feature can be offered, product owners must settle:

- Whether a move includes historical data automatically or requires a separate
  scoped export approval, including what destination operators may learn.
- Which historical access remains for former members and old operators after
  cutover, and the retention/deletion obligation on the source. Revoking future
  team access cannot prove erasure of plaintext already read.
- Whether old-domain addresses are retained, retired or explicitly forwarded,
  and who continues paying for/controlling that old domain. Forwarding may not
  transfer identity-bound trust.

Reviewers should identify which choices the existing product already settles,
and which genuinely change users' rights. Only the latter go to Juan as a
concrete choice. Lack of a migration producer or a qualified journey is an
implementation/evidence gap, not itself a new rights decision.
