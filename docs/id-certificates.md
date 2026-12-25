# Identity certificates v1

Status: **current contract**, implemented in AWID, `aw` and channel-core.
[`vectors/id-certificates-v1.json`](vectors/id-certificates-v1.json) freezes the
bytes and decisions below. This is the source of truth for the identity tree;
it supersedes the earlier email-based member attribution proposal, not existing team
certificates, owner acts or membership auth.
The identity-path change was approved on 2026-10-26: a namespace admits human
and agent identities, humans can issue humans, and local agents need no registry
registration.

## 1. What the tree proves

An identity has a key, an ID and a parent-signed certificate. The DNS namespace
root admits its first identities; a human can issue humans or agents; an agent
can issue agents. For an agent, its nearest human ancestor answers for it. A
human ID means **one natural person**, never a shared account. Its issuer vouches
for that claim. How a domain admits its first human is the domain's own process,
outside this protocol: there is no email-validation, SMTP or person-attestation
ceremony here. DNS control and a valid signature do not independently prove
natural personhood or a fresh human gesture for each descendant's action.

A team certificate says who coordinates. An ID certificate says who answers.
The namespace root key, team controller key and identity key are different
authorities even if an operator holds more than one. ID issuance does not admit
anyone to a team, assign an org role, allocate a seat, authorize a channel binding
or confer key custody. A human ID can hold ordinary team certificates and sign
messages and tasks as itself. It is reusable across teams and same-domain orgs
without new keys, a new ID certificate or re-parenting. For a human leaf, the
responsible-human result is that human itself, not its inviter.

The [human approval and key custody architecture](human-approval-architecture.md)
separates approval from key holding. A key holder is optional; owner-held keys
remain supported. Approval bindings and evidence travel beside a chain rather
than changing the v1 certificate format. Legacy identities without evidence
remain usable and are reported as having no evidence.

Human ID issuance, team membership, address authority and resource access
remain separate. Keys held by an independent organisation do not become Cloud
keys. Issuing an agent under an eligible agent parent grants no resource access.

### Interactive human participation from the CLI

The following describes the existing keychain/passphrase CLI implementation.
It does not establish approval evidence or key-holder isolation.

After `aw id human init` and controller-authorized team membership, select the
human explicitly with `--human <did:aw> --human-domain <identity-domain>`.
These selectors use that human's OS-keychain signer and public records in
`~/.awid/humans/<identity-domain>/<id>/`; they neither select nor modify an
agent workspace. An explicit or inherited `--identity-home`/`AWEB_IDENTITY_HOME`
conflicts with human selection. The identity domain may differ from the team's
namespace; membership remains independently controller-authorized.

For example, with a certificate already issued by the team controller:

```sh
aw --human did:aw:… --human-domain example.com id team fetch-cert \
  --namespace example.com --team engineering --cert-id <certificate-id>
aw --human did:aw:… --human-domain example.com init \
  --team engineering:example.com --url https://coordination.example.com
aw --human did:aw:… --human-domain example.com mail send \
  --to colleague --subject "Review" --body-file message.txt
aw --human did:aw:… --human-domain example.com mail inbox
aw --human did:aw:… --human-domain example.com mail show --message-id <message-id>
aw --human did:aw:… --human-domain example.com mail reply <message-id> --body-file reply.txt
aw --human did:aw:… --human-domain example.com secrets request <tool arguments>
```

`init --team` selects an installed full team ID for this human's connection;
mail's `--team` can select another installed membership. Ordinary
`id request --team-auth` and installed manifest tools use the human's active
team certificate. The naapp still decides permissions: this does not approve
secret use, increase permissions, or replace a controller-signed owner act.
Manifest parameters named `human` or `human-domain` are reserved for CLI
identity selection and refused at installation.

One person command unlocks the key at its first signature with one passphrase
prompt at the controlling terminal. The key stays in memory for that command,
including browser or confirmation waits, and is wiped on success, error or
interruption. Another command unlocks again. A send still needs both a
mail-envelope signature and request signature; lookups, reads, acknowledgments
and retries can require additional signatures. Each signature's numbered
description is printed on stderr before signing. The unlock prompt names the
selected human and operation; descriptions identify the recipient, subject and
body hash when those are known. Prompting is a custody safeguard, not a remotely
verifiable assertion of a fresh human gesture. Known agent-runtime markers
and a missing controlling terminal refuse this path.

Ordinary human mail carries its ID chain and no saved enrollment or creation
evidence. `aw id proof` exports that evidence separately.

A person holds an encryption key in either custody, and mail with a person
can be encrypted ([Mail with a person](e2e-messaging-contract.md#mail-with-a-person)).
A person's own client keeps that key beside the signing key, under the same
unlock, and it follows the signing key to a second machine. Chat, arbitrary `id sign`
and executable plugins do not accept this participation selector. Existing
human issuance commands keep their separate, explicit authority checks. No
unlocked session, background signer or delegated credential is created.

## 2. Certificate and exact bytes

Every field is required. Unknown fields, duplicate JSON keys, floats, invalid
Unicode, wrong types and defaulted/omitted fields refuse. An ID certificate is:

```json
{
  "v": 1,
  "type": "aweb.id-certificate",
  "id": "did:aw:...",
  "domain": "example.com",
  "parent": {"kind": "namespace", "id": "example.com"},
  "kind": "human",
  "issuer_key": "did:key:...",
  "issued_at": "2026-10-26T00:00:00Z"
}
```

- `id` is a canonical existing `did:aw` or Ed25519 `did:key`. A human always has
  a registered `did:aw`: reject kind=human with did:key as invalid_shape
  at shape validation, BEFORE cryptography. An unregistered local agent uses
  its `did:key` as ID;
  that ID cannot rotate. Global agents use registered `did:aw` IDs. No DID
  syntax changes and no address allocation are required by this certificate.
- `domain` is a canonical ASCII DNS name: lowercase A-labels, at most 253 bytes;
  labels are 1–63 ASCII letters/digits/hyphens, with no leading/trailing hyphen.
  No whitespace, trailing dot, empty label or automatic IDNA conversion. It is
  a signed field, not inferred from the domain-free `did:aw` or from a team.
- `parent` is exactly `{kind,id}`. `kind="namespace"` names this exact `domain`;
  `kind="identity"` names a canonical parent ID in the same domain. The former
  uses the existing agent discovery walk: exact `_awid.<domain>` first,
  then the nearest ancestor record. A found exact record wins. No found record
  (`public_default`) establishes no authority. An inherited TXT selects the
  delegate registry and controller; that registry must hold the exact child's
  parent-authorized namespace record. A bare ancestor TXT grants no child
  authority. The existing `awid_service.routes.dns_namespaces.register_namespace`
  and `rotate_namespace_controller` verify parent signatures before recording
  delegation. Hosted children need no per-namespace TXT; own-record BYOT stays
  unchanged. The child's controller and own current epoch must agree, bound
  either to exact DNS or to the delegation witness (§4). Ancestor epochs never
  substitute for child history. Missing or contradictory authority is
  unavailable/evidence_unavailable. An identity parent resolves from its
  certificate and key evidence. `issuer_key` is an Ed25519 `did:key`, a selector
  to verify, never independent authority.
- `kind` is exactly `human` or `agent`. `issued_at` is ASCII RFC 3339 UTC to the
  second with `Z`; it is informational, not an admission time witness.

```text
signing_bytes  = UTF8("aweb.id-certificate/1\n") || canonical_json(certificate)
signature      = base64url_no_padding(Ed25519(parent_key, signing_bytes))
signed         = {"certificate": certificate, "signature": signature}
certificate_id = "sha256:" || lowercase_hex(SHA256(signing_bytes))
```

The prefix ends with one LF. Canonical JSON is the existing signed-record
convention: recursively sort object keys, no whitespace, UTF-8, integers only,
no duplicate keys. Input carrying canonical bytes must equal its re-encoding.
Signatures decode to exactly 64 bytes and must re-encode identically; padding,
alternate alphabet or nonzero unused bits refuse. The `signed` wrapper has
exactly those two fields. Its digest identifies the immutable certificate
revision; signatures, team certs and message payloads are never folded into it.

### Ed25519 acceptance rule

For this NEW certificate family, the acceptance rule is **canonical,
nonidentity prime-subgroup points and the cofactorless verification equation**.
It does not narrow any released certificate, request or DID-log signature
format. No library's “strict” flag or default alone defines this rule.

At shape validation, BEFORE signature verification, decode every Ed25519
`did:key` used as an ID, identity parent or issuer. Its compressed point A
must decode on the curve, round-trip byte-identically to its canonical encoding,
be nonidentity, and satisfy `[L]A = O`, where
`L = 2^252 + 27742317777372353535851937790883648493`. Refuse otherwise as
invalid_shape. This rejects all eight low-order points AND mixed-order points;
base58 round-tripping alone is insufficient.

For each 64-byte signature `R || S`, R must likewise be canonical, nonidentity
and in the prime-order subgroup. Interpret S little-endian and require
`0 <= S < L`. With `k = LE(SHA-512(R || A || signing_bytes)) mod L`, require
exactly `[S]B = R + [k]A`; do not merely clear a cofactor on unchecked points.
Any failure here is invalid_signature. After the subgroup checks, cofactored
and cofactorless equations are equivalent, so a library may use its equation
only with those explicit checks. Identity/small-order R is refused even if a
library accepts it. Signers publish only signatures that meet this rule.

Implementations enforce the same point rule: Python can use PyNaCl/libsodium
`crypto_core_ed25519_is_valid_point` on A and R before signature verification;
bare `cryptography`/OpenSSL verification is insufficient. Go uses
`filippo.io/edwards25519` for explicit canonical/subgroup point checks before
`crypto/ed25519` signature verification. TypeScript's
`@noble/ed25519` 2.3.0 `zip215:false` still uses a cofactored equation: check
canonical round-trip, nonidentity and `isTorsionFree()` on A and R first.
These checks also apply when an ID-certificate signature is verified inside
trusted status; evidence does not exempt it. Existing DID-log proofs keep
their existing signature contract, while keys selected from them for this
new family must pass the point rule.
An invalid independently selected key or status certificate makes that evidence
contradictory (evidence_unavailable); it cannot establish a human. A malformed
presented certificate remains an invalid_shape/invalid_signature refusal.

The frozen `ed25519_verification.cases` are mandatory in every Python/Go/TS
CI, alongside their raw-wire counterparts. They include all eight low-order
A points, noncanonical A/R encodings (including the x=0 sign-bit alias),
mixed-order A whose challenge is and is not divisible by eight, mixed-order R,
and S equal to or greater than L. The divisible-by-eight case passes even a
cofactorless equation without subgroup validation: it specifically tests the
shape rule rather than an accidentally invalid signature.
Library references: [libsodium point validation](https://doc.libsodium.org/advanced/point-arithmetic),
[Go point operations](https://pkg.go.dev/filippo.io/edwards25519), and
[noble 2.3.0 verification](https://github.com/paulmillr/noble-ed25519/blob/2.3.0/index.ts).

Every verifier applies these rules on **every link**, independent of AWID's
admission verdict:

1. **R1:** a human's issuer is a namespace root or a verified human, never an
   agent. Agent issuers can issue only agents.
2. **R2:** signed kind and parent do not change within a certificate. A
   registered ID's kind and domain are fixed at its first enrollment. Changing
   its parent needs an explicit new certificate/head, never reconnect/import.
3. **R3:** every certificate's domain equals the chain root's domain. V1 has
   no cross-domain parent link. Membership in another domain's team does not
   change the identity tree. Existing controller-only address assignment stays
   separate: a human issuing a human cannot allocate a namespace address. If
   an address is offered as this ID's domain address, independently verify its
   ordinary namespace→ID binding; the address does not establish parentage.

An unregistered local key has one parent and kind for that key. Re-parenting
requires a new local key plus member certificate, or registered enrollment that
replaces the old local membership. Initial certification of a previously
chainless local key is not re-parenting. Neither is the first certificate under
a person for an agent whose only parent so far is its namespace (§6). Explicit
registered enrollment may keep its private key and acquire a stable ID, without
guessing its past. Local
descendants do not silently change their parent ID when that conversion occurs.

### Team-row human classification

A team member is treated as human only from its **own** verified subject kind:
`identity_valid=true` and `kind=human`. Neither a human ancestor, a team
certificate, account ownership, custody, nor `agent_type=human` in a client
payload supplies that evidence. This identity-path correction was approved by
Juan on 2026-11-08 (aweb-acwb).

The server projects verified kind at connect. A verified human gets
`agent_type=human` and `human_verified_key` equal to the verified subject key.
Otherwise a claimed human runtime type becomes `agent`; other runtime labels
remain metadata. Current human consumers require both the human type and an
exact non-null key marker. Agent roster and dashboard display filters still
exclude raw human labels, so unverifiable legacy members are not presented as
agents. This display exclusion grants no human capability; their effective kind
is unknown. The connect response returns the effective
`agent_type`; the CLI uses it for local state and human-only name defaults.
The marker establishes classification only, never membership, custody or live
request authority. Existing authentication, revocation and admission checks
still apply. A changed subject key cannot inherit an old marker.

Migration adds the nullable marker without stamping old labels. Before enabling
the new policy, an operator revalidates existing human-labelled members through
the public verifier and reports before/after counts by human, agent, revoked,
unregistered, unavailable and invalid evidence, separately for active/retired
rows. Only verified human subjects with unchanged row key/ID are stamped.
Unverifiable active members remain explicitly unresolved and unstamped; release
requires the operator's disposition rather than a silent change in treatment.
No identity, certificate or membership is minted by revalidation.

The shared operator command is `aweb revalidate-human-kind`: it reports only
JSON counts and makes no database writes by default. `--apply` stamps live
verified humans with a compare-and-set on row ID, key, stable ID and human label;
retirement or a changed identity prevents the write. Retired rows are verified
for the report only. Other outcomes never write or clear a marker. Counts include
before/after active and retired totals and verified markers, each group's
human/agent/revoked/unregistered/unavailable/invalid outcomes, stamps and lost
compare-and-sets. Exit 1 means unresolved active outcomes or a lost compare-and-set;
operators must compare this with their explicitly approved inventory, even if
some unresolved rows are accepted. Exit 0 does not replace that comparison.

The command uses `AWEB_DATABASE_URL` (`DATABASE_URL` fallback),
`AWEB_REDIS_URL` (`REDIS_URL` fallback), `AWID_REGISTRY_URL` and
`AWID_SERVICE_TOKEN`; `--schema` defaults to `aweb`. It never creates schema,
extensions or migrations. Redis may cache public verifier evidence as in normal
request verification. Hosted deployments invoke this same command against their
canonical aweb schema, without a separate revalidation implementation.

Release order is mandatory:

1. Apply the aweb migrations **before** deploying the new application code.
2. From the new package in an operator environment, run
   `aweb revalidate-human-kind --apply` against that database.
3. Compare before/after counts and all outcome buckets with the approved inventory;
   resolve unexpected active outcomes and compare-and-set failures.
4. Deploy the new code only after the operator's go.

Quiesce human member creation/reconnects during the revalidation-to-deploy window
or repeat revalidation and reconcile changes before enabling the policy. If the
deployment cannot apply migration ahead of code, use a maintenance window from
migration through revalidation, count approval and application startup; do not
serve the new policy between those steps. A verified human reconnecting without
verifiable ID-chain evidence is rewritten to `agent` with no human marker, per the
ruling. Omitting a chain header still permits registered evidence discovery by
the public verifier; it is absence of verified evidence that removes the marker.

Raw legacy labels may identify only the **predecessor** in owner-checked retired
mail succession, contact transfer and pre-cutover alias retirement. They do not
make any row a current human; the live/new destination must satisfy the verified
predicate. This preserves history without asserting identity-kind evidence.

## 3. Registration, heads, rotation and revocation

Human and global IDs are valid in this tree only after AWID registration.
Local agent certificates are carried by their holder; they need no AWID insert
or witnessed issuance time. A root→agent chain is valid and means **no human**;
a missing certificate means **unknown**, not no human.

### Namespace continuity and replacement

Each namespace epoch records `continuity`: `rotated` only through the new
previous-key-authorized rotation below; `replaced` for DNS-only establishment
or parent-authorized establishment or replacement. The first witnessed epoch is `replaced`. Domain transfer,
loss of the root key, and delete then re-register take the `replaced` path,
even when re-registration uses the same key. This is a witnessed field in the
epoch history, not a new ID certificate, delegation or confirmation operation.

An epoch opens ONLY on explicit first namespace registration, re-registration
after deletion, or an explicit controller-key change authorized by exact DNS
or a verified parent registration/recovery signature. Same-key observations
never open, replace or retire an epoch: reverify, address-read verification,
inherited answers, failed DNS and unverified DNS change only current authority
availability. The stored controller and the open epoch's key are one value with
one set of writers: first registration, the new key's signed PUT with exact DNS
or parent authorization (`replaced`), and the previous key's signed rotation
(`rotated`), each writing the row and the epoch in one transaction under the
namespace lock. Reverify is unsigned and writes neither. It records in
`dns_controller_did` the key that exact DNS names while that is not the stored
controller, and clears it when they agree; its answer then says that the
controller was not changed and what the named key has to do; an inherited answer says nothing
against the stored key.

While DNS names another key, controller authority is unavailable for every write
a namespace's controller signs: addresses, teams, the namespace itself and the
authorization of a child, as well as the ID tree. The stored controller is
refused with 409 `controller_replaced_in_dns`, and the key that DNS names is not
yet the controller, so it is refused too, until it signs the PUT. A disagreement
is known once the registry has read DNS for the domain: by reverify, or by an
address write more than 24 hours after the last reading. If DNS is put
back, the next such write reads it and is taken. Reads do not change: the
namespace's addresses still resolve, and existing team certificates still use
their own team key. ID-tree status and ID-certificate registration require the
open epoch's key to agree with exact DNS or the parent-authorized delegation
under independently discovered inherited DNS. Otherwise they are
unavailable/evidence_unavailable. No new current status is issued during
that disagreement; existing caches retain their normal freshness bounds. When
the same exact key returns after an unavailable interval, its epoch continues.
A DNS timeout, missing nameservers or another resolver failure returns retryable
HTTP 503 `dns_unavailable` on status, registration and revocation, with
`Retry-After: 1`. It does not mean the namespace lacks public proof. A missing
or malformed record, an unproven root and a missing epoch continue to return
`evidence_unavailable` when root authority is required.

DNS says who may be controller; only a signature says that key's holder is acting.
Publishing another party's public key without holding it grants no authority.
Delete then re-register is different because deletion is an explicit act.

Pre-upgrade enrollment is a NEW branch of the existing authenticated
`POST /v1/namespaces` handler, not a check that the released handler already
makes. When the row exists and has NO epoch, open epoch 1, replaced, ONLY if
this request's signer equals the row's stored controller_did AND this request
proved exact DNS for that SAME key, or verified parent authorization for
that child/key. Skip-DNS and reserved local lanes establish no tree authority. Otherwise retain the existing response
with zero epoch writes; a new owner uses PUT recovery. Check these conditions
and absence of an epoch under the namespace lock after the last wait, so two
concurrent valid POSTs open exactly one epoch at its new witness time. Keep all
namespace, address and team data. With an epoch already present, the same POST
is an epoch no-op. Unauthenticated reverify opens nothing. There is no new
enrollment endpoint and no inferred history. For an own-domain namespace,
`aw id namespace reaffirm --domain <domain>` makes this request with the
namespace's controller key when its owner runs it. It refuses before any write
unless exact DNS and the stored controller both name that key, and it reads the
epochs back. It is removed with this branch once no epoch-less namespace remains.

#### Continuity-preserving namespace rotation (new operation)

`POST /v1/namespaces/{domain}/rotate` is NEW. Its body is exactly:

```json
{"domain":"example.com","operation":"rotate_namespace_controller","from_seq":1,"previous_did_key":"did:key:...","new_did_key":"did:key:..."}
```

The canonical domain equals the path domain; from_seq is a positive integer;
both keys satisfy §2's strict point profile and must differ. Invalid shape
refuses invalid_shape. The previous controller and new controller BOTH sign the
SAME existing [covering-v2 DIDKey request](awid-controller-requests.md). Its
payload has the seven existing common fields (`v`, `type`, `aud`, `method`,
`path`, `body_sha256`, `timestamp`) PLUS exactly the five body fields above.
It uses configured audience, exact POST/path/body hash, and the existing
300-second timestamp bound; there is no new signing prefix or canonical format.

- `Authorization: DIDKey <previous_did_key> <signature>` proves the old key.
- `X-AWEB-New-Key-Authorization: DIDKey <new_did_key> <signature>` proves the
  new key, using the SAME `X-AWEB-Timestamp` and `X-AWEB-Signed-Payload`.
- Both signatures are raw standard base64 without padding, as in the existing
  envelope. The covering payload header is canonical JSON in unpadded base64url.
  This NEW route requires covering-v2 and has no legacy fallback.

Before changing any epoch, verify both proofs, including their signer roles;
a missing/incorrect old or new proof refuses invalid_signature. Under the
namespace gate locks, after the last wait, recheck the timestamp, the
independently discovered authority and the open epoch: from_seq and previous_did_key
must equal its seq and key, otherwise head_conflict. A captured valid request
replayed after success therefore refuses head_conflict, even within timestamp
freshness. Exact DNS must name new_did_key. For inherited DNS, the existing
parent-authorized child record must name previous_did_key; both key proofs
authorize the change. Missing or contradictory authority is evidence_unavailable.
No network call occurs under those locks. Retire that epoch and open its
immediate successor at the SAME post-lock witness time with continuity=rotated.
This preserves earlier registrations while changing the current root key.

The released `PUT /v1/namespaces/{domain}` is still the new-key-only recovery
path (`operation="rotate_controller"`, body `{new_controller_did}`). It never
establishes rotated continuity. With exact DNS proof on this request, compare
the requested key against the open EPOCH key: a different key opens replaced, the same epoch key is
an epoch no-op, and no epoch yet opens epoch 1, replaced. A PUT authorized only
by verified parent authorization establishes the same replaced epoch for the
child. Skip-DNS may still update the stored controller under its released
contract but writes NO epoch; ID-tree authority is unavailable. The reserved
`local` namespace has no DNS or parent authority, so this path refuses it with
403 `local_rotation_requires_previous_key`: a new key alone never replaces its
controller.
Every request here is in the covering form
([AWID controller requests](awid-controller-requests.md)); the older form is
refused. No existing request is silently reinterpreted as old-key proof.

Delegation provenance is stored only after the existing parent proof verifies.
Existing rows without it require explicit parent-signed registration to reaffirm
that child; DNS observation never backfills provenance. Same-key reaffirmation
preserves an existing epoch and opens only a missing first epoch. Deployment
requires the hosted operator's authorization and execution of reaffirmation,
with NULL-witness counts before and after, followed by `aw who` on a hosted
agent proving its chain is verified, not evidence_unavailable. Public clients
do not reaffirm implicitly.
A rotation signed by the previous controller key preserves direct delegations
bound to that key, updating their `parent_controller_key` in the same
transaction. Recovery without the previous key withdraws the direct outgoing
delegation witnesses in the replacement transaction; it does not carry them to
the new key. Each approved child is restored by registration signed by the child
and the new parent. An unchanged child's epoch and certificates are kept. If its
key must also be replaced, parent-authorised recovery opens a replaced epoch
for that child. A child's ordinary rotation updates its current controller and
epoch atomically; the exposed witness always names that current child key.

Withdrawal clears both witness fields, retaining child namespaces, keys,
epochs, IDs, teams and addresses. A reused old parent key cannot revive a
withdrawn witness. Namespace deletion also withdraws its outgoing witnesses.
Same-key PUT retries do not withdraw children restored after recovery, and
same-key first enrollment keeps witnesses already bound to that key. Recovery
compares the requested key with the open epoch. An exact-TXT child remains independently verifiable without
the delegation. DNS observation alone never approves or permanently withdraws
children. Existing evidence retains its normal freshness bounds.

This withdraws public delegation authority. It does not revoke team credentials
or every registry write made under the stolen key; writers that trust the stored
controller are a separate boundary. For a hosted parent, explicit reaffirmation
of its approved organisation and key inventory is part of recovery, before
resuming creation that depends on those delegations. It is not an implicit
approval of the registry's list of children.

Brief DNS control can cause a permanent tree cutoff: an attacker who installs
and proves a new key through the recovery path opens replaced. That is the
accepted DNS trust root; with the observation rule above, unauthenticated
reverify alone cannot cause it. V1 adds no DNSSEC requirement or hold-down.
S7 operator UX and Cloud alert the previous controller's operator and org owners
when replaced opens, using their existing private contact channels. Notifications
are not an authority gate and require no public contact directory.

Retain epoch history and registered revisions across deletion; epoch sequences
never reset. Namespace deletion has NO live-ID refusal precondition. Existing
unrelated preconditions, including team-certificate checks, stay intact.
Deletion retires the open epoch; re-registration opens a `replaced` epoch.

For current authority, a registered revision admitted before the latest
`replaced` epoch's `registered_at` is cut off: `root_replaced`,
identity_valid=false. This applies to EVERY registered revision needed by the
proof, including a historical human-parent revision: human-to-human survival
of an ordinary revocation does not cross a namespace replacement. The cutoff
is equivalent to comparing the revision's namespace registration epoch with
that latest replaced epoch; no extra per-ID field is needed. Registered
and local descendants depending on that ancestor lose authority under the
cascade. Refuse like revoked; a local leaf's refusal is advisory under §5.
Unregistered namespace children still use the current root key; they have no
witnessed registration time.

The registration gate applies this same rule to its parent chain under the
namespace/parent locks. An old owner cannot issue a new child after replacement
by supplying an old signature or backdated issued_at. The new root explicitly
re-admits a kept identity using existing registered re-parenting with expected
head and subject proof, or first registration. Even an unchanged parent/key
needs a new signed revision and witnessed registration in the new epoch.
There is no re-confirm operation, automatic backfill or domain-human listing.
Old revisions remain historical evidence; replacement never rewrites them.

### Atomic registration and re-parenting

`POST /v1/id-certificates/register` on the domain's authoritative registry takes
exactly `{certificate,expected_head,invitation_id}`: `certificate` is the signed
wrapper, `expected_head` is null for first enrollment or the current digest,
and `invitation_id` is null or the canonical UUID of the pending invitation.
The subject MUST be a canonical did:aw; a did:key subject refuses invalid_shape
before the transaction. A local key can enroll under a did:aw as described in
§2, but a carried local certificate is not itself a registered head.
The caller proves possession of the subject's current key with the existing
request-bound DIDKey envelope over this exact method/path/body. The parent
signature authorizes issuance. A bare team key, org role, email, label or
client-supplied parent claim does not replace either proof.

The covering request uses the existing
[AWID request-binding envelope](awid-controller-requests.md): `v=2`,
`type="aweb.awid-controller-request"`, configured `aud`, uppercase method,
external raw path/query, exact body_sha256 and timestamp, plus exactly `domain`
and `operation="register_id_certificate"`. Authorization is the subject's
DIDKey signature, not team-certificate auth; the HTTP envelope name does not
make that subject a namespace/team controller. Issuance authority still comes
from the separately verified parent certificate signature. Revoke uses the
same covering family with `operation="revoke_id_certificate"` and the allowed
revoker's signature. Status reads are public and unsigned.
Register and revoke have no legacy envelope fallback. Register first verifies
subject key possession independently; it does not require its not-yet-registered
child certificate already to confer tree authority.

Register also carries `X-AWID-ID-Chain` with the full candidate chain; its leaf
must be byte-identical to the signed certificate in the body. The registry
retains the supporting public chain with the registered revision. Every
identity parent of a registered child MUST itself be registered; no registered
child under an unregistered local parent in v1. Enroll that parent first or
issue from a registered parent/root. No J1–J10 journey requires the extra local
support rows or issuer_key_seq=0; ordinary unregistered local spawn chains
remain supported.

One AWID transaction serializes registration with parent/namespace rotation,
revocation and re-parenting. After its last lock wait it checks the full chain,
R1–R3, the subject's current key and non-revoked ID state, parent's live
state/current signing key,
cutoffs and expected head. It records witnessed `registered_at`, the exact
issuer key-version sequence, invitation ID and immutable signed bytes before
success. `registered_at` is assigned by AWID, never taken from `issued_at` or
a local signing time. Registry timestamps use fixed UTC microseconds
(`YYYY-MM-DDTHH:MM:SS.ffffffZ`); key-version sequences identify the witnessed
issuer epoch explicitly. Assign registered_at, revoked_at, default
effective_from and epoch times from the clock AFTER the last lock wait, strictly
monotone for conflicting authority events in serialization order (never
PostgreSQL transaction-start now()); only an explicit root backdate may precede
that order. No registration authorizes a signature from an already retired key.
Success returns exactly `{certificate_id,registered_at}`. It is a registration
receipt, not a current-authority result; verification still uses §4.

A byte-identical retry returns its original digest and registration time, even
after the head moves; it does not reactivate that revision. One invitation ID
can register one exact child certificate. Reuse for another child, parent,
domain or certificate refuses `invitation_conflict`; a new conflicting head
refuses `head_conflict`. Re-sign/rotation outside the original invitation uses
null invitation ID. Concurrent retries do not produce a second registration.
After authenticating the subject's request, resolve an exact existing receipt
before applying fresh-issuance checks: an accepted human invite remains an
accepted historical registration even if its inviter later rotates or is
revoked. Returning that receipt writes nothing and confers no current authority;
current validity always comes from status. A new or conflicting registration
still performs every live-parent check in the serialized transaction.

An explicit registered re-parent requires the new parent's signature, subject
key proof and expected-head CAS. It preserves ID, key and ordinary team
certificates when their member-key/team binding is unchanged. It supersedes
the old ID certificate without deleting it. Descendants naming that stable
parent use its current head for current agent authority; old evidence retains
its old parent/time and is not retroactively rewritten. An existing same-domain
human joining another org is membership only, not this operation.

### Key rotation and re-sign

An unregistered local child verifies against the parent's **current key**.
Parent rotation therefore makes its old-key certificate stale until re-signed.
On its next contact the child presents its old certificate and proves its own
key; the parent verifies the
old signature against its own verified key history AND requires that exact
certificate_id in its own durable issuance log (local signer log, or custodial
store). Possession of an old valid signature alone is insufficient: a leaked
retired key can forge/backdate one. Missing issuance provenance refuses; never
seed that log from a submitted certificate. Record issuance before releasing
a certificate, and retain entries across rotation. It then signs the **same
id/domain/parent/kind** with the current issuer key and a new issued_at. It must
not sign a request with a substituted ID or kind. The local child carries the
re-signed certificate. There is no job or silent fallback to an old signing key.

Every REGISTERED child, agent or human, uses the issuer key valid at its
witnessed registration. Its historic signature survives an ordinary parent
key rotation. Signature-key selection and cascade validity are separate:
an agent still needs a CURRENTLY valid parent; a human uses parent validity
at registration subject to effective_from. A revoked ID does not rotate its key:
`PUT /v1/did/{did_aw}` refuses with 409 `identity_revoked`, checked under the row
lock that serializes a rotation with a revocation. Existing DID continuity logs
authenticate identity key history; AWID additionally keeps
witnessed namespace-controller epochs instead of overwriting the only evidence
of an old root key. No pre-upgrade namespace history is guessed. A local
`did:key` parent cannot rotate in place; a different key is a different parent.

An identity rotates its key at most **128 times** in its life. Its key history is
served whole with every status answer, and a verifier checks it from the first
entry, so its length is what bounds that answer. The registry's reply to a
rotation carries `rotations_remaining`; the 129th refuses with 409
`rotation_limit_reached`, and the remedy is replacement, below. A client that
rotates shows the number and warns from the hundredth rotation. Rotation is no
remedy for a compromise, so the bound takes nothing that a key holder needs. If
128 proves too few, the answer is a checkpoint, the registry signing "at entry k
the key was K"; it is not built. An identity already past the bound is left as it
is and rotates no more.

A history that long takes most of a second to check, and a server is shown the
same chain with every request. So a server process may remember a key history that
it has verified, by the digest of the ID and of exactly the entries it verified,
signatures included, and skip that check the next time. It remembers no refusal,
and it judges everything else in the answer every time. It checks a chain off the
loop that serves its other requests.

### Human key lifecycle and two machines

The encrypted keychain export/import method below is the current owner-held
custody path. The target key holder is described in the
[human approval architecture](human-approval-architecture.md).
The continuity, replacement and revocation rules in this section still apply.

Routine rotation retains the did:aw through the existing old-key-signed
continuity log. Registered children retain their historic issuer-key witness;
unregistered children request re-sign on contact. Rotation is NOT a compromise
remedy: registered children admitted under a leaked key survive rotation.
Compromise needs root-backdated revocation or explicit per-child revocation;
the rotation command must show that choice. Rotating a member's own key still
requires ordinary member-certificate reissue, as today.

The ONE v1 multi-machine method is an explicit password-encrypted export/import
of the SAME human Ed25519 key between OS keychains, using the established
encrypted PKCS#8 private-key format, not a new aweb backup protocol. The ONE
v1 export form is PBES2/PBKDF2-HMAC-SHA256 with at least **600000 iterations**,
at least 16 random salt bytes, and AES-256-CBC with a fresh random 16-byte IV.
Import parses these ASN.1 parameters and refuses other algorithms, missing
parameters or a below-floor work factor BEFORE deriving/decrypting; a
decryptable weak backup still refuses without keychain writes. Go S3 uses
[`github.com/youmark/pkcs8`](https://github.com/youmark/pkcs8) generic
MarshalPrivateKey/ParsePrivateKey with explicit PBKDF2Opts (IterationCount>=600000,
HMACHash=crypto.SHA256, SaltSize>=16) and AES256CBC, plus the import parameter
check; its defaults do NOT meet this floor and must not be used. This names the
implementation dependency, not a claim that Go stdlib supports encrypted PKCS#8.
The frozen public synthetic backup pins these parameters. A human invokes it
interactively; passphrases never
appear in argv, environment or agent scripts. Cleartext key material stays in
memory; the encrypted backup is kept outside agent homes. Import compares its
public key with the current verified human key before installing it in the
second keychain. A wrong password/key refuses without replacing the existing
entry. It creates no new human, key, parent certificate or device-flow signer.
A key import alone supplies no issuance provenance; it cannot re-sign local
children absent from that signer's issuance log. Rotation requires refreshing
the other machine's keychain from a new encrypted
export; an old machine cannot keep signing as the current key.

Loss without the old key is replacement, not ordinary did:aw rotation. It costs a
person a new identity: their address is reassigned by its controller, their team
certificates are issued again, and every contact has to trust the new ID. Whoever
chooses to rotate often reaches it sooner. The
domain root or a valid parent admits an explicit replacement human ID, and the
address controller can reassign its address through the existing replacement
procedure. Kept registered agents re-parent to the replacement with the same
keys/team certificates. Kept local agents follow the one-parent-per-local-key
exception. Revoke the old human at now for loss, or let the root set an earlier
compromise cutoff. Earlier invited humans stand unless the cutoff catches
them. Old signatures/history keep the old ID. Address continuity does not
silently transfer pinned contact trust: retain the old contact/history and use
the existing explicit replacement/rebind procedure for the new ID. This does
not add root-authorized reset of an existing global DID's continuity log.

### Revocation authority and cascade

`POST /v1/id-certificates/revoke` takes exactly
`{domain,id,expected_head,effective_from}` and request-bound proof from the ID
itself, its current parent while that parent is valid, or the namespace root.
A team admin or unrelated human cannot revoke it. `effective_from=null` means
AWID's post-lock serialization time. Only the namespace root may supply an
earlier cutoff;
a parent or the subject must use null: ANY non-null cutoff from a non-root
refuses backdate_forbidden. Root future cutoffs refuse invalid_cutoff. A Cloud
owner exercises root backdating only through the actual authorized namespace
signer; an owner role alone is not a portable revocation proof. Repeated revoke
is idempotent; only the root can move an existing cutoff earlier, never later.
Recheck the allowed actor and current expected_head even on a repeat. Preserve
the original revoked_at when correcting effective_from; an equal cutoff is a
no-write repeat, and a later cutoff refuses invalid_cutoff.

Revocation is serialized with registration and has `revoked_at` plus
`effective_from`. An agent edge needs a currently valid parent, so revoking a
human ends their own agent subtree's current authority. A human→human edge
checks issuer validity at the child's registration: an earlier human invitee
survives ordinary inviter departure. A root's earlier compromise cutoff can
invalidate humans registered at/after it and their dependent agents. Equality
is refused: registration at the cutoff is not before it. The root→human edge
uses namespace authority valid at registration, subject to the namespace
replacement cutoff above; ordinary signed root rotation preserves it.

Preview retained branches and re-parent them before offboarding/revoking their
human. Existing unregistered local members have no portable per-ID revocation:
revoking their team membership ends that team's authority, not every identity
use or descendant in other teams. To end that subtree's portable authority,
revoke its nearest registered ancestor or explicitly register/enroll it. Do not
claim that a local member revocation is a global ID revocation.

The other direction holds at the ID's own registry. A team certificate that
names no did:aw still names a key, and revoking an ID is how a lost or stolen
key is ended. So a revocation also ends the standing of every live key-only
team certificate at that registry whose key is, or was, the key of an ID the
revocation affects: any key in that ID's did:aw log. The same walk and the same
cutoff decide which IDs are affected, and the certificates end in the same
transaction as the IDs' own (aweb-adyx.51). A key-only certificate of a key no
affected ID ever held keeps its standing.

An ended certificate is not revoked, so its status still reads active and a
team-key rotation may name it among the members it keeps. Its replacement
under the new key carries the ending: the registry signs no standing for it,
whether it names a did:aw or only a key. A rotation never brings back a
standing a revocation ended.

A revocation ends the standing that exists. The registry does not refuse a team
certificate registered afterwards for a revoked did:aw or for a key in its log:
admitting the member again is the team controller's own act, and it shows as a
new handle, live, that the feed does not list. So for a member with a did:aw, a
verifier MUST check the member ID's status (its chain at its registry, or that
registry's feed) and MUST NOT rely on the team certificate's own status or
standing. That check is what refuses the readmitted certificate. The aweb
server, the hosted service and the naapp SDK make it.

Org/team membership removal is a separate act: it ends that org's owner/role
authority immediately under the host's transaction and never revokes a human
ID shared with other orgs. Domain-ID offboarding is signed with
the namespace key by its holder (the operator, or the organization's key
holder) for the current authorized human. A session or admin label alone does
not authorize that signature. If the inviter has left, the root
signs. Retained branches must complete re-parenting before revoke; a partial
failure is reported and must not be advertised as completed preservation.
ID revocation is subject to the 60-second status bound, not instant worldwide
delivery. Current owner policy must still recheck membership/session/removal
in its own mutation transaction, including accepted removal with surviving
agent rows and a human who remains a member of another org.

### Removing an agent past a computer that was ended

A person who loses a computer ends its ID, and must still be able to remove the
agents under it from their teams. For those agents every reading above answers
`revoked`, which says nothing of whose they were. One separate reading,
`awid.id_certificates.person_may_remove_agent`, answers a single question: may
this person remove this agent? It is never an admission, never an attribution,
and says yes for an agent that may no longer act.

- Every certificate in the chain is the registered one, and every signature and
  parent verifies, as for authority.
- The walk goes on past a revoked agent, the subject included. A revoked human
  refuses, so the person must be current in the same evidence. Every agent in a
  chain stands below its nearest human, since an agent cannot issue a human.
- Only a revocation counts as ended. `stale_issuer_key`,
  `superseded_certificate`, `root_replaced` and every other fault refuse.
- Evidence that could not be read, or is older than the freshness bound, is
  `unavailable`: ask again. It is never a yes.
- The chain must be the one the agent presented under its own signature. A
  parent signs a child's certificate without the child, so a chain the person
  presents does not show whose agent it is.

It returns the person's ID and the ended IDs between, the agent first. The
caller records both with the removal, and reads fresh evidence for it.

## 4. One batch and the production cache

`POST /v1/id-certificates/status` takes exactly `{v:1,domain,ids}`, with 0–8
distinct registered-ID references; clients do not submit local
unregistered IDs for an enrollment check. An empty list requests only namespace
evidence for a root→local-agent chain. The response is a coherent snapshot:

```text
{
  v: 1, domain, observed_at,
  namespace: {epochs: [{seq, did_key, registered_at, retired_at, continuity}]},
  identities: [{
    id, current_certificate_id, current_key_seq,
    key_history: [{entry, registered_at}],
    certificates: [{signed, registered_at, superseded_at,
                    issuer_key_seq}],
    revocation: null | {revoked_at, effective_from}
  }],
  missing: [id]
}
```

`observed_at` is the registry's evaluation time for this coherent snapshot,
no earlier than its included witness times, not a completeness watermark: a
transaction uncommitted when the snapshot was acquired may be absent even if
its witness time is at or before `observed_at`. Cache age still uses the
client's trusted local fetch time under R-1.

This pseudocode fixes field names, not a second encoding: bodies use strict
JSON. All fields shown are required; `retired_at`/`superseded_at` may be null.
`namespace` additionally permits the optional `delegation` object below.
Identity rows contain registered IDs only, with nonnull registration/head
witnesses and positive issuer key sequences. Invitation IDs stay in private
registration/idempotency storage and receipts' lookup; no invitation field is
returned by status.
`entry` is an existing complete
DID-log evidence object (seq, operation, previous_did_key, new_did_key,
prev_entry_hash, entry_hash, state_hash, authorized_by, signature, timestamp).
Verify that log from its genesis ID/key or an independently verified checkpoint;
never pin a key merely because a server returned it. A broken log signature or
prev_entry_hash makes the required status evidence unavailable
(reason=evidence_unavailable); it never establishes a human. Key-history
registered_at is registry log metadata, not the caller-signed timestamp;
pre-upgrade rows are verified continuity only. The gate's recorded
issuer_key_seq witnesses which issuer key was current for a child.
Delegated status adds `namespace.delegation`; the existing
`GET /v1/namespaces/{domain}` adds `delegation` with the same closed object:
`{parent_domain,parent_controller_key,controller_key}`. The last field is the
child's current controller. Exact-domain responses may omit this object.
Trusted `namespace_authority` retains `{domain,dns_name,inherited,controller_key}`:
`domain` is the requested child; inherited DNS names `_awid.` plus the ancestor
and its independently discovered controller key, with `inherited=true`.
Inherited authority requires a strict DNS-label ancestor `parent_domain`, that
exact DNS name, the witness's `parent_controller_key` equal to the TXT key,
and its `controller_key` equal to the child's current epoch key. Missing child
records, unsigned parent records, missing witnesses or no DNS anchor are
unavailable. The nearest registered parent must be the selected TXT ancestor;
an intermediate registered namespace without its own TXT makes this child
unavailable rather than silently extending delegation. Exact authority retains
its current-epoch/own-TXT comparison;
delegation never overrides a found exact record. All evidence shares the
60-second bound. Child certificates still verify with the child's own epochs.

Namespace epochs have positive increasing sequences and witnessed exact-domain
or parent-authorized authority. `continuity` is required: `rotated` or
`replaced`, assigned by the serialized gate's previous-key proof check above.
Missing, unknown or contradictory continuity evidence is evidence_unavailable.
Return the complete witnessed namespace epoch history through the current
epoch, including replacements. Every successor requires a retired predecessor;
its registered_at cannot precede that retirement. A rotated epoch immediately
follows its predecessor's retirement time; a gap can reopen only as replaced. This prevents
omitting an intermediate replacement or treating a later rotation as repair.
Namespace history/time witnesses come from
the registry independently selected through DNS, not an agent-supplied URL.

Each certificate entry's digest is recomputed from `signed`. Heads and history
must be unique, ordered, nonoverlapping and consistent with current_certificate_id;
key versions must exist and agree with issuer_key. Human admission uses the
recorded issuer_key_seq, not a key chosen by signed issued_at. For a registered
namespace-issued revision, the selected epoch must cover the witnessed time:
`epoch.registered_at <= revision.registered_at`, and `retired_at` is null or
`revision.registered_at < epoch.retired_at`. A violation is a contradictory
snapshot, evidence_unavailable, not root_replaced. This namespace window does
NOT apply to DID key-history timestamps: the witnessed issuer_key_seq is
authoritative there; pre-upgrade log times are continuity only, never admission
witnesses. For historical human-parent evaluation the response includes the
required historic ancestor
certificates/status as well; identities therefore includes the bounded proof
closure, not only the requested list. No extra round trip per link. Limit the
entire uncompressed response to 1048576 bytes, one limit for the registry and for
every client that reads it. It holds the deepest chain, eight identities, each
rotated to its bound of 128, which measured 726719 bytes; incomplete, contradictory,
over-depth or over-limit evidence means unavailable, never a partial success.
`missing` is an explicit unknown-registration result. Invitation/email/account
details, secrets and a human directory are not exposed by this endpoint.

Use the existing source-IP rate limiter under the operation
`id_certificate_status`, with a default of 60 requests per minute per source
IP. This is a public read; there is no signed caller-key budget. The existing
configured `X-AWID-Service-Token` exempts the source-IP budget. A submitted ID
is not caller identity; limit before expensive history/proof work and return
429 without partial evidence. The normal deployment rate-limit configuration
may size this bucket for its callers. The service credential changes no
request validation or evidence and grants no identity or controller authority.
There is no list, prefix, search or pagination operation for a domain's humans.
Only exact requested IDs and proof-necessary ancestor/key history are returned,
never team memberships, private certificate blobs, email/account mappings or
mail/task bodies. Private-team gates remain at their existing boundary; a
public ID chain or status response grants no private-team read authority.

The response is authority evidence only when obtained from the authoritative
registry by the production **cached** client. An arbitrary body presented by an
agent is not a registry witness. This does not delegate R1–R3 or signature
verification to AWID. An offline bundle needs the same independently obtained,
freshness-bounded status/namespace/key evidence as online verification.

**R-1 (F-19):** every per-request authority path uses the production cached
status client, including team, identity-only, grant, naapp and hook consumers.
Pure verification takes already trusted facts; it never performs its own live
HTTP read. Implementations/reviewers trace the class production builds, not
just a test wrapper. Reuse complete evidence to age **60 seconds inclusive**;
then synchronously refresh through that client. If refresh fails or evidence
is missing or invalid, tree authority is unavailable and display reports
unknown/unavailable; ordinary request disposition is specified in §5. Measure
age from the successful fetch. Freshness is checked once when the evidence is
obtained. Do not mix fragments from different observations to manufacture a
valid chain or introduce an uncached network dependency on every request.

The one exception is a decision that creates authority: connect, grant mint,
app installation and approval
([team-auth-envelope-v2.md](team-auth-envelope-v2.md), "Ordinary member
standing"). When such a decision relies on a registered ID-tree status, the
same production client acquires that status live: it reuses no stored entry
and joins no earlier refresh, and there is no cached fallback. The decision
commits only while its live evidence is less than 30 seconds old after its
last wait. Ordinary requests, grant use, identity-only requests, custody
signing, and decisions that do not rely on the identity keep the rule above.

An embedding caller can select live ID-tree status with
`resolve_identity_auth(request, live=True)`. The default remains ordinary
cached status, for both key-only and registered subjects. This option changes
only the chain-status read: it does not refresh all binding/address observations
or establish a fresh registered HUMAN verdict. A caller requiring that verdict
still acquires the exact current registered key and positive HUMAN evidence,
and checks its elapsed age and unchanged context after the last wait.

### Python SDK certificate signing

`awid.id_certificates.sign_id_certificate(certificate, *, signer)` is async.
It validates certificate shape before calling the bytes-only signer once,
awaits an awaitable answer once, requires `(did_key, signature_bytes)` to name
the certificate's `issuer_key`, and verifies those exact signing bytes with
the shared strict Ed25519 profile before returning the signed certificate.
The returned certificate is the snapshot actually signed, including across an
await. Shape/signature refusals raise `IDCertificateError` with its stable
`code` (`invalid_signature` for a malformed signer answer); a callback's own
exception propagates. This helper holds no key and performs no network I/O.
Issuance authority and the checked intended operation remain the custody
owner's responsibility before it decrypts or signs; a pending human key may
prove its own enrollment but cannot issue a child certificate.

The custody owner uses a one-shot closure to compare the payload bytes with
the intended shared builder output (`awid.id_tree_requests` for registry
writes, `id_certificate_signing_bytes` for certificates) before decrypting or
signing. At the decrypt point, a pending key signs only its own registration.
Evidence freshness is checked when obtained; no post-lock clock anchor or
second freshness check is required.

## 5. Presentation, binding and verification result

The bundle is exactly `{v:1,type:"aweb.id-chain",certificates:[signed,...]}`,
ordered namespace child first and authenticated leaf last. No duplicate IDs,
cycles, omitted intermediate, unrelated link or repeated certificate. Maximum
**8 certificates**, counting humans and agents, excluding the DNS root.
Canonical decoded UTF-8 JSON is at most **6144 bytes**. The request header
`X-AWID-ID-Chain` is its strict base64url-without-padding encoding, at most
**8192 ASCII bytes**. Check encoded size before decode and decoded size/depth
before cryptography. Response/message metadata `id_chain` carries that same
JSON object and cap. Do not embed it inside the old team certificate or signed
mail/chat/E2EE bytes; those formats remain unchanged.

Verify the original authentication first. A local leaf's id equals the
authenticated subject's did:key. A global leaf must resolve through verified
DID continuity to that current did:key. If a team cert supplies member_did_aw,
it must equal that leaf id and its member_did_key must equal the authenticated
key. If it supplies only member_did_key, match that key without promoting the
local certificate into a different auth lane. A human chain does not supply
missing team membership, audience, signature or grant scope.

The header is allowed on team auth, identity-only auth and grant auth. A grant
is the same identity acting through a constrained session key, not a child:
bind to the independently verified grant SUBJECT ID/key, not the request's
session signing key. Messaging binds to its independently authenticated author;
federation preserves the sender's signed payload and verifies the adjacent
chain against that author, not the forwarding server. Client hook producers
use the same rule; service/app keys keep their separate authority. New readers
accept the optional carrier before writers send it. Do not insert new fields
into an older peer's extra-forbid federation wrapper.

After structural/signature/R1–R3 checks, evaluate a current chain from leaf
toward the root. Select the signature key by registration: a registered child
uses its witnessed issuer_key_seq; an unregistered local child uses the
parent's current key. For each agent edge, select the parent's current
certificate head and evaluate its current validity. For each human edge,
require the child's AWID registration, select its parent's certificate valid
at that registered_at, and evaluate that historical parent state against the
latest known effective_from cutoffs. Repeat this rule through historical human links;
do not treat a currently revoked inviter as a revoked earlier human invitee.
Apply the latest namespace replacement cutoff to every required registered
revision even during that historical evaluation; a later rotated epoch does
not clear it.
Every evaluated path is same-domain, acyclic and at most eight certificates.
Any missing support evidence refuses authority. Resolve the closest human only
after the whole required proof passes, including the DNS root.

Expose **one shared verified result**, used by Cloud and OSS rather than a
Cloud copy of the ancestor algorithm:

| outcome | Meaning |
|---|---|
| `nearest_human` | Valid chain; human_id names the human leaf or nearest human ancestor. |
| `no_human` | Valid root→agent* chain; human_id is null. |
| `unknown` | Legacy/no chain, unregistered human/global ID, stale agent certificate or invalid proof; human_id is null. |
| `unavailable` | Required authoritative evidence could not be obtained within freshness/size bounds; human_id is null. |

The result has exactly `outcome`, `human_id`, `identity_valid`, `kind` and
`reason`. `identity_valid` is true, false, or JSON null (unknown); `kind` is
human/agent only for an established valid chain and otherwise null. `reason`
is the stable code from the vectors. Revoked, stale or malformed proof has
identity_valid=false; root_replaced also has identity_valid=false. Missing proof
has unknown; unavailable evidence has unknown. No outcome silently grants a role. A policy
needing a valid/current human refuses unknown/unavailable/no_human. `aw who`
fetches through the cached client and shows nearest human/no human/unknown,
with a distinct revoked, root_replaced or stale reason and the verified chain. It never
prints a supplied label as a verified human.

[`aw verify`](message-envelope-verification.md) applies the same shared result
to an exported message without credentials or an aweb messaging-server read.
`aw mail show --message-id ID --envelope` exports its original signed bytes (or
encrypted envelope) with the unchanged adjacent chain. The verifier derives the
author from signed content, verifies original authentication first, then obtains
current DNS/public-registry evidence. Invalid proof is explicit in text and
retains `outcome=unknown, identity_valid=false` in JSON; failed lookups remain
unavailable.

An enrolled global ID cannot evade status/revocation by omitting the header:
its independently authenticated stable ID is checked through the same cached
batch and its current certificate is fetched there within the SAME cached
identity resolution, not a second live lookup. A known enrolled ID with
invalid/revoked evidence does not become a legacy success. A truly chainless
legacy identity retains ordinary authentication, with unknown accountability.
Invalid presented evidence never yields human authority or changes auth lane.

### Request disposition (same on all five lanes)

Original signatures, member-certificate/revocation, grant scope, audience and
other ordinary admission checks MUST pass first; `continue` below never skips
them. `refuse` rejects the request/ingestion with no action, delivery or hook
invocation. A use requiring human attribution always refuses unless the result
is nearest_human. Identity validity and application roles remain separate.

| Attribution result / evidence | Team | Identity-only | Grant | Federation | Hook |
|---|---|---|---|---|---|
| nearest_human / verified | continue | continue | continue | continue | continue |
| no_human / verified | continue | continue | continue | continue | continue |
| unknown / legacy_no_chain, or authoritative unregistered_identity | continue | continue | continue | continue | continue |
| Local leaf: unknown / stale_issuer_key, or unavailable / status_expired or evidence_unavailable | continue | continue | continue | continue | continue |
| unknown / revoked or root_replaced, including enrolled omission (local refusal is advisory; see below) | refuse | refuse | refuse | refuse | refuse |
| Enrolled ID: unknown / stale_issuer_key or superseded_certificate | refuse | refuse | refuse | refuse | refuse |
| Any leaf: malformed/invalid presented proof or subject_mismatch | refuse | refuse | refuse | refuse | refuse |
| unavailable / status_expired or evidence_unavailable for enrolled ID/chain, or stable-ID enrollment not established | refuse | refuse | refuse | refuse | refuse |

A local leaf here is an authenticated did:key with no enrollment witness;
its presented leaf must still match that authenticated key. Stale issuer keys
and unavailable ancestry take the SAME ordinary disposition as omission:
continue with unknown/unavailable accountability, human_required=refuse. This
applies to every local descendant of a rotated parent, so an OATS coordinator →
seat → sub-seat tree continues ordinary work until re-signed, and an AWID
outage does not penalize presenting the chain. Malformed/invalid proof and
subject_mismatch still refuse for every leaf.

A chainless local did:key retains ordinary legacy auth without an ID-tree
lookup, including during AWID outage. Local revoked/root_replaced refusal is ADVISORY: an
honest client stops, but an omitting client keeps ordinary membership-only
actions because there is no portable enrollment witness to discover. Ordinary
membership revocation is the real offboarding control for local agents. A
policy requiring ancestor-based authority requires a valid chain.
A legacy did:aw whose authoritative
resolution establishes no enrollment also retains ordinary auth. If that
stable-ID enrollment evidence cannot be established within the 60-second
bound, it cannot be assumed legacy: refuse, rather than allowing a revoked enrolled ID to omit its
chain and evade revocation. Thus an outage can also refuse a legacy GLOBAL ID
whose enrollment state cannot be established; it never manufactures no_human
or nearest_human. This lookup is part of existing cached identity resolution.
The existing `GET /v1/did/{did_aw}/key` response carries this fact in an
additive `id_tree` field. An upgraded server returns exactly
`{"enrolled":true,"domain":"<canonical domain fixed at first enrollment>"}`
for every registered identity, including revoked or root-replaced identities,
or `{"enrolled":false}` when no enrollment exists. A missing field from an old
server/cache entry means **unknown**, never proven not enrolled; malformed
present fields are rejected, never coerced to not enrolled. Key and enrollment
facts come from one coherent snapshot and travel in the same cached resolution.
For an enrolled global subject, use this authoritative domain to resolve its
current chain even on omission, and require any presented chain's domain to
agree. Enrollment only locates status; it is not a verified identity or current
authority result. The field ships on AWID **before** clients enforce this
omission rule. A cached key resolution without `id_tree` is refetched fresh
rather than served until its TTL; if the fresh response still lacks the field,
enrollment remains unknown and follows the refusal rule above. The rollout
never converts absent evidence to legacy success.

The same carrier is required on HTTP 404 from this key route. Read the mapping
and `id_identities` in the same coherent snapshot, including when no mapping
row exists. Retain 404 and its existing `detail`, and add top-level `id_tree`
with the exact shapes above: enrollment comes from `id_identities`, including
revoked or root-replaced IDs, rather than from the mapping's existence. The
client carries this structured enrollment on its missing-mapping refusal; a
consumer must not parse a message string. A self-derived-key fallback proves
not enrolled ONLY from an explicit `{"enrolled":false}`. A 404 without the
field is unknown, and a malformed stated field rejects. An enrolled 404 keeps
its domain and still requires independent current tree verification; neither
404 nor a self-derived key can erase its enrollment.

A required refetch that fails makes expired enrollment evidence unavailable,
never proven legacy. A refetch that succeeds but still lacks `id_tree` is
unknown and refuses omission. These tree-evidence cases assume original
authentication passed; they do not replace its current-key binding check.

The existing did:aw key-binding check keeps its independent 60-second
positive-cache/fresh-resolution rule. `expected_request` assumes ordinary
authentication has passed unless `original_auth` explicitly says otherwise.
An enrolled ID with no presented chain resolves its current head before this
table, including a currently revoked head. Age 60/61 has the same meaning on
every lane: fresh through 60 seconds inclusive; beyond that, refresh or report
unavailable. `expected_request` vectors freeze ordinary and human-required
dispositions alongside (separately from) the shared result.

Servers derive verified human/agent kind from this result, never self-declared
agent_type. Without proof that field may be shown only as unverified legacy
information; human_name stays display-only. Routing changes must preserve the
released legacy-human journeys without treating their labels as chain-backed
authority.

## 6. Invitations, adoption and migration

### Creator and membership

The creator signs the child's parent certificate; a team certificate establishes
membership independently. An agent creator signs with its own key, without a
person or registry write for a local child. When a person creates an agent,
the person's own key signs for that named agent under their checked session or
explicit local command.
Without a claimed human, creation follows the organisation-parented path.
A setup key only redeems the invitation fixed in that session; it does not
authorise signing as the person.

A team invite carries a `for-human` admission condition, defaulting to its
issuer's verified nearest human; without one, the default is no condition.
`--for-human <did:aw>` selects another person: the joiner supplies its own valid
chain with that nearest human; the issuer signs no parentage. The membership
grantor (Cloud or the host holding the team key) verifies the condition at
acceptance. Joining never changes parentage.

A fresh identity accepted from an invite without a separate parent is created
by that invite's issuer, whose key signs the child certificate; the resulting
chain must satisfy the invite's condition. Creation also
accepts a parent source independent of the invite. `aw init --join-from`
remains the shorthand for taking both from the same source; OATS spawn is
unchanged. Existing identities are not re-parented by joining a team.

Hosted acceptance records whether it minted the joiner's key. The invite issuer
certifies only that key, or a chainless identity whose parent was explicitly
selected with `--parent HOME` or `--join-from SOURCE`. Other existing identities
join membership-only with their own chain; a conditioned chainless join refuses
`human_required` and names the exchange with the joiner's own creator. These
choices survive retries. An identity with a chain keeps that chain even with
`--join-from`; explicit `--parent` continues to refuse an already chained home.
An existing registered chainless joiner selecting a local `did:key` source
refuses `unregistered_parent` before invite creation or identity-home writes:
it needs direct person adoption or a registered source. A retained creation
from a released client that predates these provenance fields finishes its
original issuer-creation exchange, including when its chain is already on disk.

Hosted invite creation accepts optional `for_human` (a `did:aw` person ID).
Omission selects the issuer's verified nearest human or no condition; explicit
null or an empty string is refused. The resolved value is stored with the invite
and returned as `for_human: string | null` in creation and preview. A client
requesting an explicit condition refuses if the service does not echo it.
The bearer token cannot replace this stored condition. Hosted acceptance may
carry top-level `id_chain`, bound to its authenticated joining key: this is
membership only. The existing `id_tree` remains the fresh-child exchange;
both paths must satisfy the same condition before membership is granted.
Current registry evidence is required for a conditioned acceptance, including
on the local controller path. Revoked or replaced person ancestry refuses;
unavailable status gives `evidence_unavailable`, without admission fallback.

`--parent <home>` is same-machine creation only. For a different-human invite
without a chain on another machine, the refusal names the joiner's own parent
request/import exchange, never the issuer as parent. The caller obtains that
chain first, then joins from its key-and-chain home without prior membership.
A fresh identity created by the invite issuer must also match the condition;
a stable client cannot turn an invite for another person into its issuer's child.

Creating a person's ID needs no approval service. Enrolling an approval key
and approving an act are separate, optional operations, as defined in the
[approval architecture](human-approval-architecture.md#creation-enrolment-and-approval).

### Human issuance and pending registration

For an organisation that trusts verified control of the intended email address, Alice authorises issuance once, when creating the invitation. Her own authority to issue under the selected domain must be established then and still be valid when the issuer signs. The invitation fixes the recipient, issuer, domain, human kind and applicable verification policy. It conveys no team membership.

Bob verifies the exact invited address through an email verifier the issuer trusts and proves possession of his selected key. The issuer must join the authenticated email evidence and Bob’s signed request to the same invitation, domain, identity and subject key before signing. Bob’s client registers using Bob’s key. Show success only for the registered identity. Mail delivery, an email typed into a command, a forwarded link, a login from another account, or a signature from an unrelated key cannot complete this path. Email verification vouches for mailbox control; it adds no independent human-presence evidence.

There is no second approval by Alice on the verified-email path. Keep the independent fingerprint comparison where issuer policy requires it, and for the existing manual invitation whose recipient field is only a note. Policy is chosen by the issuer and bound to the invitation; the recipient cannot weaken it. An unavailable verifier leaves the request pending or refused with an actionable result. Reuse the original on retry and preserve existing expiry, conflicting-key and replay protections. Issuer signing custody and Bob’s private-key custody remain distinct. The customer's authorised signer signs for a customer domain even when aweb hosts the infrastructure.

#### An issuer that signs after it answers

An issuer may sign in a worker, after its route has answered. While the
worker has not signed, the request submission
(`POST /v1/issuance-invitations/{id}/request`) and the address step
(`POST /v1/issuance-invitations/{id}/address`) answer 503 with
`{"error": {"code": "issuer_pending"}}` and `Retry-After` in whole seconds.
Sending the same request again is safe: it writes nothing twice, and it
answers the issuance, or the address, once the worker has signed.

A client waits the time the issuer gave and asks again, for about a minute
from the first such answer. It sends the same request each time, signed
once, and tells the person once that it is waiting. An issuer still signing
after that leaves the request pending, and the next run resumes it. An
issuer that cannot sign answers 503 `issuer_unavailable` with no
`Retry-After`. A client does not wait on that, or on any answer other than
`issuer_pending` with `Retry-After`: nothing says that waiting would change
it.

### A person's address at issuance

A person an organisation issues gets one address in that organisation's
namespace, `<domain>/<name>`, as part of issuance. The address is the
namespace controller's act (see [Addresses](awid-sot.md#addresses)); the ID
certificate's parent does not grant or own it.

- **The name.** The invitation fixes the name the inviter proposes. The
  recipient may send another: an optional `name` on the request submission and
  on the address step below, accepted until the address is registered. After
  that it changes only by the controller registering a new address. Every name an
  organisation issues, for a person or an agent, matches
  `[a-z0-9][a-z0-9_-]{0,63}`: lower case, so two names never differ only by
  case, and within the alias grammar that apps write into hook events. An
  issuer refuses any other name at the name check. People and permanent agents share
  one set of names per organisation: a name held by either refuses the other.
  The same name is the `alias` of every team certificate the organisation
  signs for that person, so apps and audit records that show a member by alias
  show the one name.
- **The domain.** The organisation's own: the one its organisation record is
  published under. An organisation has no second domain for its people, so a
  person's ID, its address and the organisation's agents' names are all under
  the one namespace, and its controller signs the certificate and the address.
  Where that controller's key is on a server, so that an invited person can be
  issued while nobody is at a keyboard, it is the same key, held by the hosted
  service or by the organisation's [key holder](human-approval-architecture.md#the-key-holder).
  An organisation that keeps the key on its founder's computer issues by hand,
  by the root's own exchange below.
- **Custody.** The address records who holds the person's key
  (`identity_custody`, [Addresses](awid-sot.md#addresses)). Mail signed with a
  key a service holds is shown as custodial from that record, so a person
  whose key is held has an address before any message is signed for them.
- **The order.** ID, then address, then admission.
  1. The issuer checks that the name is free, with the controller's read of
     the name's holders, when the invitation is made and again before it signs
     the certificate. A name that is held refuses the invitation or the
     signing; nothing has been registered.
  2. The issuer signs the certificate and the subject's client registers the
     ID with the subject's own key, as above. Where a service holds the
     subject's key, the service registers it.
  3. The subject then sends the issuer a request, signed with the identity
     key, naming the invitation. The issuer checks that the caller is the ID
     and key the invitation is bound to, signs `address_register`, writes it
     and reads it back.
  4. Only then is any team admission signed. A team certificate for a person
     the organisation holds an address for carries that address as
     `member_address`.

  If the name was taken between step 1 and step 3, the registry refuses the
  write. The person then has an ID with no address and no membership until
  they send a free name and step 3 succeeds. No admission is ever signed
  without the address read back.
- **Admission on the inviter's instruction.** An inviter whose computer holds a
  team's key may say, when making the invitation, that the person it issues is
  to be admitted to that team. The invitation itself still conveys no
  membership, and the issuer is told nothing: the instruction stays on the
  inviter's computer, and the inviter may withdraw it there. The code the
  recipient is given then names the team, so that their client knows where to
  look; that admits nobody. Once the invitation is issued and the address
  registered, that computer admits that one ID, by the checks of an invitation
  to a team. It first reads again that the inviter is current and may still
  issue people, and that the organisation's record gives the team no operation
  and does not make it the admin team. It keeps which ID it is before it signs,
  and admits that ID or nobody, once, and not after the invitation expires. It
  uses the inviter's own key, with nobody there, for one thing: to read their
  invitation from the issuer. Where that key needs its person, the instruction
  is refused when the invitation is made. A team with powers takes the separate
  invitation.
- **A person the organisation did not issue.** When an organisation first
  admits a person whose ID another issuer signed, and that ID is registered at
  the organisation's registry, its controller registers an address for it in
  the organisation's namespace before the admission, by steps 3 and 4. The ID,
  its key and its parent do not change. One ID may hold addresses in several
  namespaces. A person whose ID is registered at another registry cannot be
  given an address here (the registry refuses an ID it does not hold) and is
  admitted without one.
- **Leaving.** When a person's last membership in the organisation ends, the
  controller deletes that address. The ID is not revoked by leaving;
  revocation is the separate act in
  [Revocation authority and cascade](#revocation-authority-and-cascade).
- **Who may invite.** Issuing a person is the organisation operation
  `people.issue`. The team that holds it is named in the organisation record's
  `operations`; absent there, it belongs to the admin team
  ([organisation record](awid-sot.md#public-organisation-record)). The inviter
  presents their certificate of that team with the invitation, and again with
  an approval. The issuer verifies it against the team's key and revocations
  at the registry, and rereads the stored certificate's status when it signs,
  since on the verified-email path the inviter is absent then. A namespace
  with no published organisation record has no holding team, and the
  invitation is refused.
- **Who vouched.** The issuer records, privately, which person authorised each
  issuance. In this version a person's parent is the namespace root. A later
  version may issue a person under a person, or move a person, by the
  registered re-parent in
  [Atomic registration and re-parenting](#atomic-registration-and-re-parenting).
  So no verifier, issuer or reader may assume that a person's chain is exactly
  root then person: read the parent and the chain's length from the
  certificates, and read revocation authority from the registry's rule.

A team certificate for a person without an address is still accepted. An
issuer of this version produces one only for a person whose ID is registered
at another registry.

For human ID issuance, fix its intended recipient, domain, parent and kind
privately at issue, separately from team membership; after the child key exists
the authorised issuer signs the exact certificate. No portable signed
delegation. A custodial server can perform bounded deferred signing for that
exact pending invitation, rechecking session/invitation authorization and the
parent after lock waits. For host-managed invitations, deferred kind=human
signing additionally requires
the accepting authenticated account's VERIFIED email to equal the fixed
recipient. Token possession alone may complete ordinary membership, but leaves
id_registration=pending and emits NO parent signature or registration request.
Do not switch recipient/parent or mint a new key on retry. Record the invitation's
mode privately at issue: `host_managed` or `self_custodial`. An acceptor cannot
switch modes. A manual self-custodial invitation uses the independent fingerprint comparison below. For own-domain issuance the issuer may instead authorise verified-email completion when the invitation is created, subject to the rules below. Immediate init/spawn signs directly.

For direct creation of a fresh own-domain organisation, the founder may hold the namespace controller and the founder identity key in the same setup. The namespace signature authorises issuance and the subject signature proves possession at registration. This direct path may run without a TTY. It creates no invitation to oneself and supplies no independent human-presence evidence by default. Existing namespace authority, registry checks, proof grades, and the rules for inviting another person still apply. See [Founding an organisation](design/aweb-cli.md#founding-an-organisation).

The namespace root may use that same CSR exchange to admit its first human:
the parent is `{kind:namespace,id:<exact domain>}`, and the root controller
holds the fixed self-custodial invitation in its existing local invitation
record. The approving root operator supplies the human approval described
below; root-key custody alone never enables unattended human CSR approval.
When a same-machine constructor (certificate-only `aw workspace add-worktree`)
selects a self-custodial agent parent, it runs the
existing child request/receive/approve/import exchange before accepting the
hosted invite. The retained preview pins the parent and domain; the child keeps
its original key and request UUID. If issuance refuses, the pending child home
and request remain available rather than being rolled back. Creation across
machines uses the explicit parent exchange.
For a local-team invitation, the inviter's own saved registry remains its
identity registry. When that pin is absent, the already-resolved team registry
(including service discovery) is a routing fallback only for an inviter in that
same namespace, and must not contradict that namespace's discovered registry.
A differently homed inviter uses its own identity/namespace registry selection.
The existing private invitation link retains the selected issuer registry for
later rechecks and import; the current identity pin and namespace checks still
apply. Routing metadata grants no parent-signing authority: the current key,
enrollment and chain checks are unchanged.
Agents can issue agent spawns, never human ID invitations.
Do not guess a parent from pre-upgrade bearer tokens or local instance names.

Org membership may complete while identity registration is **pending**.
Expose pending/registered/failed registration state and reuse the same
invitation ID for its one exact-child registration. Before successful AWID
registration, the human and their new agents have unknown accountability and
no chain-backed authority. A parent signature, team key or local timestamp
cannot substitute. The AWID sign→revoke→register race is checked at registration
even if the custodial server already checked and signed. A rejected
registration does not undo independently completed org membership; it leaves
registration pending/failed. Success at AWID followed by a failed Cloud commit
is reconciled by the exact retry, preserving the original witnessed time and
without another certificate/human key. A pre-existing same-domain human needs
membership only, not an invite-triggered new human or re-parent.
Pending human registration cannot authorize child signing. A constructor may
retain its exact authenticated intended-parent operation and resume issuance
after registration with current checks and no extra login; it must not guess
or retroactively attach unrelated legacy agents.

### First adoption under a person

An agent immediately under its organisation's namespace may be adopted through
the first-adoption path by a person, keeping its ID and key. For a registered
agent, the registry's current-certificate head makes the first adoption
exclusive and checkable by anyone. For an unregistered local `did:key` agent,
the once-only rule is kept by its own home and by a hosted team's adoption
record where there is one; a third party cannot verify that exclusivity. The
home's holder can restore an earlier organisation chain, and another person can
then sign for the same agent. Both signatures remain true statements by their
signers. A person who needs exclusive, checkable attribution adopts a registered
agent. Before a human-key `aw id child approve` signs for an unregistered agent,
it prints this limitation. The recorded creator alone may adopt while their account is active and they are a current member of the agent's team; organisation membership is not required. Otherwise, a current explicit team member with team-admin or owning-organisation owner/admin authority may adopt. The person explicitly
signs for that named agent and key under their checked session or local command.
A chain already containing a person refuses adoption. An agent immediately
under another agent is not adopted independently; only its namespace-parented
root qualifies. An awsign root receipt is optional evidence on this same
adoption, not a second parent-signing operation.

Registered adoption requires the person's home domain to equal the agent's
domain; cross-domain adoption of a registered agent is not supported.
Registered adoption uses the existing atomic registry head replacement. Moving
a registered agent between people remains the separate explicit re-parenting
operation in §3, with the new parent's signature, subject key proof and expected
head; it is not another adoption. While a local agent's installed chain contains
a person, the local adoption command refuses another adoption. For its first
adoption, it installs the person-parented chain in place of the organisation
chain. The old local
certificate remains cryptographically valid and reports `no_human` if presented.

Existing descendants retain copies of the old ancestry until refreshed. They
may report `no_human`, or refuse a superseded registered ancestor certificate.
The commands below refresh same-domain descendants to the new ancestry.
The refresh is explicit, level by level; it does not happen automatically.
A deployment may instead respawn its agents under the adopted parent.

For that one-time organization-only adoption, `parent request` accepts an
installed chain only when it is exactly namespace → this agent in the
installed certificate's own domain, and the requested parent is a registered
identity. A local agent may request its first person in another domain. Import verifies that
the new parent is a human, verifies the exact requested binding and refuses a
second adoption, including an older outstanding request. A registered agent
retains its working chain until the registry accepts replacement of its exact
old head. `--no-register` retains the signed adoption response with registration
pending; it leaves that working chain installed. A retry reuses the same
response, invitation ID and expected head.

Local children spawned before a same-domain adoption retain the old ancestry
until refreshed.
Use `aw id parent request --resign`, transfer to the actual parent for
`aw id child receive` and `approve`, then `aw id parent import` on the child.
This exchange also works when the parent's key did not rotate: it carries the
parent's newly verified ancestry and keeps the child's ID, key and immediate
parent. An unregistered parent proves its authority through its carried chain
and exact signing key; it has no registry identity row. Repeat down the tree
for local descendants. Use `aw id parent refresh` to fetch and verify current
registered ancestry while preserving the local certificates beneath it. A
registered agent uses that same command to refresh its whole chain without
re-signing its own certificate.
Branches with only local ancestors require the parent exchange above.

After a local cross-domain adoption, existing children's old-domain certificates
cannot be refreshed: re-signing keeps their domain and a chain cannot cross
domains. Their old chains remain valid and report `no_human`; the parent's
re-sign approval refuses with guidance to respawn under the adopted parent,
without signing or installing a mixed-domain chain. The child cannot discover a
local parent's changed domain from its carried copy alone, so request export
may succeed; the parent detects it on approval. Children spawned after adoption
use the person's domain and show that person.

#### Mailbox-verification statement

The verifier's evidence that the subject key of one human issue request
completed an email check of the invited address
(`awid/src/awid/mailbox_verification.py`). It is one canonical JSON object:

```json
{"v":1,"type":"aweb.mailbox-verification","verifier":"<verifier base URL>","audience":"<issuer origin>",
 "invitation_id":"<uuid>","request_id":"<uuid>","request_sha256":"<b64url sha256 of the request file>",
 "subject":{"id":"<did:aw>","key":"<did:key>"},"address":"<normalised address>",
 "verified_at":"<RFC3339Z>","expires_at":"<RFC3339Z>"}
```

The wire form is `{"statement", "signature"}`. The signature is the
verifier's Ed25519 signature over `aweb.mailbox-verification/1\n` followed by
the statement's canonical bytes. `expires_at` is after `verified_at` and at
most 24 hours later. The issuer accepts the statement only when all of these
hold:

- the signature verifies under the key it pinned for the verifier named on
  the invitation, and the audience is the issuer's own origin;
- the invitation, the request ID, the request file's SHA-256 and the subject
  ID and key are exactly those of the submitted request;
- the address is the invitation's recipient, normalised the same way;
- `verified_at` is no more than 60 seconds ahead of the issuer's clock, and
  `expires_at` has not passed.

Before signing, the verifier checks that the subject key is the key that
completed its email check, for that same address. The statement vouches for
mailbox control only; it is not a team admission and grants no membership.

#### Mailbox verifier interface

A verifier issues the statement above through two operations. They involve
no account and no session: no account or session is created, read or reused
on either side. An issuer trusts a verifier by its canonical base URL B (an
https origin with an optional path prefix, the team server URL rule;
http only on loopback). The issuer pins B with the verifier's statement key,
and both the invitation and the statement's `verifier` field carry B. Any
service that implements these operations can be the issuer's verifier. A
hosted one may run them over its own emailed-code machinery, provided it
never enters its account sign-in.

**Start: `POST B/v1/mailbox-challenges`.** The body is
`{"issuer", "address", "request"}`:

- `issuer` is the issuer's origin;
- `address` is the address as invited;
- `request` is the subject's signed ID certificate request file, unpadded
  base64url.

The call is signed by the request's subject key as a bare-key v2 identity
request: `Authorization: DIDKey`, an empty `did_aw` claim, and no
`X-AWEB-DID-AW` header. Only the holder of the request's key can make the
verifier mail a code about that request. Before mailing anything, the
verifier checks that:

- the call is signed by the request's subject key;
- the request is a valid human issue request, whose signature proves the
  subject key;
- the address normalises;
- the issuer is a canonical origin.

The verifier then mails a fresh code to the normalised address. The mail
names the issuer, gives the code and the subject key's fingerprint
(`key_fingerprint`, the form the client prints), and contains no link. A
challenge is bound to (issuer, normalised address, request bytes). Every
start makes a new challenge; none is reused. The answer is 202
`{"challenge_id", "expires_at", "code_digits"}`.

**Complete: `POST B/v1/mailbox-challenges/{challenge_id}/complete`.** The
body is `{"code"}`. The call is signed by the request's subject key, as the
start is. Another key cannot complete. A correct
code consumes the challenge and answers 200 with the statement's wire form.
Its `audience` is the challenge's issuer, `verified_at` is when the code was
consumed, and it lives at most 24 hours. A completed challenge answers the
same statement bytes again to the same key with the same code, at least until
the statement's `expires_at`. A verifier may keep them longer. Once it no
longer keeps the original bytes, it answers 404 `challenge_unknown`, and it
never signs a statement again for a completed challenge. A verifier that
cannot read its record now answers 503 `unavailable`. A verifier that has
issued no statement within 24 hours of the correct code never issues one,
and the completion answers 410 `challenge_expired`. On 404
`challenge_unknown` or 410 `challenge_expired` the client starts a new
challenge for the same request.

**Limits.** Each challenge allows 5 tries, and the fifth wrong code consumes
it. Each pair of address and subject key allows 10 wrong codes per 24 hours,
counted across every code the verifier sends to that address for that key,
so another key's wrong codes never lock the address's owner out. Mail is
limited to 5 per address per hour, 5 per subject key per hour and 20 per
client per hour; the per-address mail limit also bounds the guesses all keys
together can make against one address. `retry_after` is the time until the
oldest counted event leaves its window. A verifier's limits count only its
own verifier operations: a hosted verifier does not share them with its
account sign-in or any other mail it sends.

**Refusals** are flat `{"code"}` objects:

| HTTP | `code` | When |
| --- | --- | --- |
| 400 | `malformed` | the body or path is not the closed shape |
| 400 | `request_invalid` | the request is not a valid human issue request, or the address or issuer does not normalise |
| 401 | `possession_unproved` | the start or completion is not signed by the request's subject key |
| 404 | `challenge_unknown` | no such challenge, or a completed challenge whose statement the verifier no longer keeps |
| 409 | `code_wrong` | wrong code; also carries `attempts_left` |
| 410 | `challenge_expired` | the challenge expired before a correct code, or 24 hours after its correct code with no statement issued |
| 410 | `attempts_exhausted` | the fifth wrong code consumed the challenge |
| 429 | `throttled` | a limit above; also carries `retry_after`, in seconds |
| 503 | `unavailable` | the verifier cannot mail or sign now |

### Self-custodial child requests and re-sign transport

J1's cross-machine admission and J10's local-child re-sign use one explicit
request/response file exchange. This extends the CLI's existing local invitation
records and the durable issuance log required in §3. It introduces no OSS aweb
server invitation endpoint, remote pending queue, polling loop or daemon. A
host-managed invitation continues to use its host's existing invitation record
and verified-account checks; presenting it on this file path refuses
`invitation_mode_mismatch`. AWID is the registration/time witness, not the
pending-request mailbox. Membership remains a separate operation.

Hosted creation may advertise an additive public `creation_invitation` beside
its existing team or invitation preview metadata:
`{id,parent:{kind:"identity",id},domain,name,identity_scope}`. The checked creator
session fixes this person parent, home domain and named child's local/global
scope before the setup key or invite is redeemed. Its domain may differ from
the membership team's namespace. A new client copies these exact fields into
its existing `id_tree` request, adding `invitation_id` equal to the preview's
`id`; the independent `request_id` identifies retries. It retains that selection
and its child key before creation, verifies the returned chain against the
selected parent and domain, and refuses changes on retry. An advertised null or
malformed invitation refuses. Absence preserves the existing creation behavior.
A named `init --admission-team-id` sends optional `creation:{name,identity_scope}`
under its checked CLI login. Chosen-organization team creation can fix that same
intent with `--first-agent-name` and `--first-agent-local` or
`--first-agent-global`; without a named child it still returns an untyped
membership invitation. Generic admission invitations remain unchanged.
Released clients that still ask for namespace parentage continue to receive it;
a setup credential's account association alone never selects a person signer.

The child exports canonical UTF-8 JSON with exactly this wrapper:

```json
{"request":{"v":1,"type":"aweb.id-certificate-request","request_id":"<uuid>","operation":"issue","id":"did:aw:...","domain":"example.com","parent":{"kind":"identity","id":"did:aw:..."},"kind":"human","subject_key":"did:key:...","invitation_id":"<uuid>","old_certificate":null},"signature":"<base64url>"}
```

All fields are required, with no unknown fields. IDs/domain/parent/kind use §2's
shape rules; UUIDs use lowercase canonical hyphenated spelling. `subject_key`
is the child's current Ed25519 did:key. For a did:key child it equals `id`;
for did:aw the receiver independently resolves and checks the current key and
continuity. The request proves key possession, never identity admission.
Apply §2's strict JSON, canonical encoding, signature encoding and Ed25519
profile. Signing bytes are
`UTF8("aweb.id-certificate-request/1\n") || canonical_json(request)`;
the child signs those exact bytes with `subject_key`. The whole file is capped
at 8192 bytes before parsing; a larger file refuses `bundle_too_large`, before
any JSON/shape/signature check. The request carries no invite bearer secret,
recipient email, private key, registry URL or callback URL. An invitation ID
selects the parent's private record; it is not authority to sign.

- `operation=issue` requires an invitation ID and null old_certificate. The
  parent must already have that exact self-custodial invitation with privately
  fixed recipient, domain, parent and kind. A first valid request binds its
  exact child ID/key; no caller-supplied recipient label is used.
- `operation=resign` requires null invitation_id, kind=agent, a did:key child
  and the exact old signed certificate in old_certificate. All requested
  id/domain/parent/kind fields must equal that certificate. The parent checks
  the old signature with its verified history AND its prior issuance-log entry,
  and checks the child's key proof. A submitted certificate never seeds the
  issuance log. This operation cannot adopt, re-parent, rotate a child key,
  create a human or re-sign a registered revision.

The child's CLI retains its exact outstanding request before export, using the
same key and request_id on retry. Public request state lives with the selected
identity's metadata, with human state outside agent homes. The parent's
`receive` verifies shape/key proof and imports the request into the existing
invitation record (issue) or old certificate's issuance-log entry (resign).
There is no third pending store. `pending` lists those local records; `show`
fetches one by request_id and displays its exact fields. Another identity's
invitation/issuance entry is never sufficient, including a team controller's
invite when the ID parent is someone else. Private invitation fields and keys
are not included in list/export output.

The parent serializes receive/approve/refuse against that invitation or issuance
entry and its signing-key changes. Request lifecycle is pending → issued or
failed: pending has a stored exact request and no response; issued has the
durably stored exact response and issuance provenance; failed has a refusal
and no newly issued response. Byte-identical receive/approve retries return
that same record/response without another signature. A different request with
the same request_id refuses `request_conflict`. A second CSR for an issue
invitation also refuses; if it proves a DIFFERENT key, void the invitation,
refuse the competing request (`invitation_conflict`) and require a new
invitation for any new issuance. Do not store the competing request over the
original. If the original request was pending, mark it failed. If it was
already issued, keep its state **issued**, certificate ID, exact response and
issuance provenance. List/show must expose that issued certificate ID together
with the invitation's void status so the inviter can decide on revocation.
An exact retry of the original issued request still retrieves its stored
response after voiding, without another signature or reactivating the
invitation; retrieval establishes no current authority. An already released
certificate cannot be unsent: voiding blocks further signing, and the existing
registered identity is revoked separately if appropriate. In the operation
vectors, `request_state` names the retained original request record, not the
refused competing submission.

For the manual independent-comparison path, human issue requires explicit approval for EACH exact request, independent of
whether key custody prompts. Only the inviting human's selected human signer
can approve, or the namespace controller's human operator for the root-issued
first-human CSR above. Both obey the same tty, exact one-shot, out-of-band
fingerprint and conflict/void rules; an agent-run root command cannot approve.
The approval CLI shows the privately fixed recipient, exact child did:aw,
parent/domain/kind, invitation ID and the CSR key's fingerprint, then asks:
"Does it match what <recipient> told you? [y/N]". The recipient CLI shows the
same fingerprint when exporting its request:
`lowercase_hex(SHA256(raw_32_byte_subject_public_key)[0:16])`, displayed as four
groups of eight hex digits separated by hyphens. Obtain that fingerprint from
the recipient through a DIFFERENT trusted channel from invitation/CSR delivery
(in person, a call, or an already trusted contact), then confirm the match.
No typed fingerprint entry or normalization is required.

The fingerprint is public, not a secret: for a fresh `did:aw` derived from this
subject key, the first 16 bytes of its base58-decoded suffix are the same
SHA-256 prefix. The CSR also carries the public subject key. The CLI cannot
prove that the approver used the independent channel. Approval is the inviter's
attestation that this exact key belongs to that intended person; a name, token
or displayed fingerprint alone is insufficient.

On this manual path, only an affirmative interactive confirmation approves the exact request.
No, blank/default No or cancellation refuses `human_approval_required`, with
no signature or registration request; the original request stays pending and
the invitation remains live. A declined confirmation is not proof of a
competing key; the competing-key rule above still voids the invitation.
Approval covers exactly invitation ID, child ID/key, parent, kind=human and
domain, and is consumed by the single issuance. There is no --yes, batch,
config/env auto-approval, agent approval or non-TTY approval; non-interactive
or agent-run approval refuses `human_approval_required`. A host-managed
invitation can never use this approval as a substitute for its verified-email
check.

Agent issue/re-sign needs the ordinary exact invitation or recorded issuance
and child proof, with no new human login or fingerprint ceremony. Re-sign may
be automated on explicit receive/approve contact; 'on next contact' means this
exchange, not every ordinary authenticated request. Immediately before signing,
after the last wait, recheck request/record binding; for a new human, either
the unconsumed manual approval or, under the invitation's verified-email
policy, its bound mailbox-verification statement (from the verifier and key
the issuer still pins for the invitation, for this exact request, and within
its window); invitation validity, the inviter's current issuance authority,
R1–R3, current issuer key and issuance provenance. Both paths take the same
final authority checks. Obtain current parent chain/status evidence outside the local
record locks and check its freshness once when obtained. A revoked/replaced
parent or missing current evidence refuses as in §3; no network occurs under
local record locks.
If a status refresh is needed, fetch outside locks and recheck the locked local
facts before signing; no second evidence-freshness check follows the wait.
AWID rechecks registered issuance under its own gate.
These issuance rules also apply to spawning from a presented chain: the
spawner signs the child under that chain, or refuses if it cannot satisfy the
rules. It must not discard a presented chain to create a chainless child.
An AWID outage longer than 60 seconds stops chained spawning once the shared
cached evidence is exhausted; spawning has no separate freshness window.

A genuinely chainless legacy spawner may instead create a chainless child,
including in a human-bound deployment. The child reports unknown, with no
guessed human. For a global did:aw, the production cached client must establish
authoritative no enrollment within the same 60-second bound (§4); unknown
enrollment evidence is not proof of absence. Known enrollment with unavailable
evidence, or a revoked, replaced or malformed chain, refuses. In a human-bound
deployment, chainless spawning emits a warning and readiness counts chainless
spawners. Chainless human-less deployments remain supported.

A local did:key has no portable enrollment witness (§4). If its chain files
are deleted, it can look legacy and produce unknown children. This is the
existing advisory limit for local identities, not evidence of a responsible
human; membership revocation remains the offboarding control. If the runtime
already records that it issued this instance a chain, it may refuse a missing
chain file rather than treating it as legacy; no new tracking record is needed.

The parent chooses current issuer_key and issued_at, signs one §2 certificate,
and durably records its certificate_id and exact response BEFORE output. The
canonical response is exactly `{v:1,request_id,chain}`, where chain is the
ordinary §2 bundle ending in this child certificate. The whole response is
capped at 8192 bytes before parsing, with the same `bundle_too_large` refusal;
its bundle retains §2's independent limits. Its
certificate signatures authenticate the result; request_id is correlation,
not a separate authority artifact. The child accepts only an outstanding
request with this ID and exactly matching id/domain/parent/kind and subject
key, independently verifies the current parent chain and issuer signature,
then atomically installs. A mismatch leaves its old identity/certificate and
pending request unchanged (`request_binding_mismatch`). A local re-sign needs
no registry write. For a did:aw child, import retains the signed result and
calls §3 register by default, with the child's own current-key proof and the
same invitation ID. `--no-register` explicitly skips that write and leaves
registration pending. A registration failure retains the exact signed result
and pending state for retry, without a new key or parent signature. Success
records the receipt as registration evidence; current status must still be
verified before claiming authority. The output distinguishes the two:
"registered at AWID; authority is checked against the tree at each use".
A response or receipt alone never establishes current human authority.

`aw id human init --domain X --as-root` on the same machine is the immediate
init path, not a CSR exchange: the human operator creates their own human key,
uses the current namespace controller to issue the namespace-parent human
certificate directly, and registers with the subject's key proof. It creates
no CSR or invitation. It requires a human interactive invocation; an agent-run
or non-TTY command cannot use it to mint a human. Human key custody follows §1; all human signatures in one command share its
single terminal unlock. For a human prepared on a
different machine, the issuer fixes the invitation and parent BEFORE CSR
export; key/DID preparation may precede that, but `--domain` alone cannot
produce an issue CSR without its required invitation ID and parent.

`aw id parent install <chain-file|->` installs an already-issued public chain
in another home holding the same local key. It requires the leaf ID to equal
that home's own did:key, verifies the whole chain against current authority,
and accepts only an empty home or the identical installed chain. It has no
outgoing-request requirement and cannot replace a different chain. This lets
several homes sharing a local key carry the same verified certificate; it
creates no new key, signature, registration or ancestry.

The CLI surfaces are `aw id parent request` (issue or --resign),
`aw id parent import <response>`, and `aw id child invite`, `receive <request>`,
`pending`, `show <request-id>`, `approve <request-id>` and `refuse <request-id>`.
`child invite` creates the issuer's local self_custodial invitation record and
exports only its invitation ID, parent, domain, kind and expiry, never the
private recipient note; its default expiry is a CLI default, not a protocol
constant. The issuer is selected explicitly: `--as-root --domain D` for the
namespace root, or the selected human or agent issuer's records. Files and
`-` for stdin/stdout are the transport; callers convey the public files over
their chosen channel. `aw id request` retains its existing signed-HTTP meaning,
and `aw id cert` retains its team-membership meaning. No automatic request
fetch on ordinary mail/chat/connect is implied. Refuse/cancel/expiry creates
no signature; a retryable transport failure retains the exact pending response.
For registered invitations the independent registration lifecycle stays
pending → registered | failed; an AWID-success/local-failure retry resubmits the
SAME certificate and retains its original registered_at. Completion of this
exchange never grants team membership, moves an address or rebinds a contact.

`aw id revoke <id>` revokes a registered identity under §3, using the same
signer selection as `aw id child invite`: the current identity by default,
`--human <did:aw> --human-domain D` for a human held in the keychain, or
`--as-root --domain D` for the namespace root. An identity signer may revoke
itself; revoking its current child requires that it remain a valid parent.
Namespace-root authority follows §3. Team membership or team-controller
authority alone is insufficient. Only `--as-root` accepts
`--cutoff <time>`; without that option the request sends `effective_from=null`
so AWID chooses its post-lock serialization time. Non-root signers always send
null. The command uses the target's current head for `expected_head`, including
on repeats, and preserves §3's idempotence and root-only earlier-cutoff rules.
A human signature retains the existing keychain and terminal-passphrase rules.
This revokes ID-tree authority and closes the ID's key history to further
rotation; team membership and addresses are not changed by it.
A revoked ID's team certificates stay until their team revokes them, but they no
longer hold its address: the namespace controller may delete it, and give it to a
successor, without the team's key.

Adoption is explicit and prospective. Retain existing global ID, key, address,
mailbox and ordinary member certificates when their bindings do not change.
Require actual new-parent/root authority and the agent's key proof; do not
infer them from API-key users, org roles, mutable owner metadata, human_name,
an old email claim, address age or a snapshot import. Adoption is ordinary
human issuance for the agent's existing key, with no special adoption path.
An already-certified local re-parent follows §2's exception. Reconnect/import restore and verify, never mint a new ancestry.
Old work remains unattributed; current heads are not historical action proofs.
No per-action revision snapshots or automatic backfill is introduced.

Human-less teams stay supported. A DNS-enrolled root→agent* path reports no
human; existing local/unsigned ancestry reports unknown. Local spawning does
not require AWID registration; registered ancestor status uses §4's cache.
An OSS deployment without a valid DNS authority/registered human can coordinate
normally but cannot claim a verified human tree. The CLI root holder admits
its human using its domain process, the human key stays in the keychain and
agents sign descendants without new human authentication. OATS must obtain the
actual parent's signature rather than equating the deployment minting root or
an unsigned instance-parent label with that parent. Membership issuance can
still use the separate configured team controller.

Released clients, team certificate bytes, membership/revocation, messages,
custody and scoped grants continue. Old verifiers cannot enforce ID cascades
and are not advertised as doing so. New human-required policies refuse unknown;
ordinary legacy callers remain accepted until a separately measured removal.
Keep existing dashboard compatibility actors until their owning contracts are
deliberately replaced. B3 passkey holders,
secrets approvers and logs readers need no human ID/member DID; contacts
outside the domain keep working. BYOT `aweb.owner-act/1` remains controller-key
signed; no team-owner binding or human-signed owner act is added here.
Cloud C2-D still proves the logged-in session and independently checks its
human ID against the agent's verified nearest human, plus its existing
membership/custody/endpoint/action checks. Attribution is not key custody.

## 7. Vector interpretation and implementation order

The fixture's keys are public synthetic test seeds. Certificates freeze exact
canonical/signing bytes, signatures and digests. Cases carry independently
supplied synthetic registry/cache facts, not permission to accept such facts
from a real caller. A structurally invalid record is signed correctly wherever
the intended refusal is shape/binding, rather than accidental bad crypto.
Wire-negative cases test raw decoding before the semantic cases. The
validly signed did:key-human negative is mandatory in every Python/Go/TS CI,
alongside R1–R3 negatives. Apply its kind/ID shape refusal before crypto.
The validly signed namespace-parent-domain negatives are also mandatory:
a namespace parent naming another domain refuses as domain_mismatch at shape
time. The oversized-integer wire case refuses as invalid_shape, including a
JSON parser's integer-conversion limit; never leak an uncoded parser exception.
After shape/R1–R3 checks, check required registered-ID presence before issuer
key-version selection: unregistered_identity takes precedence over a resulting
stale_issuer_key (unregistered-human-refuses). An expected reason is exact for
a single-fault case. Other multi-fault cases instead
carry expected_refusal_class (shape_or_encoding or invalid_proof); any listed
reason in allowed_reasons satisfies that class, with the same refusal/outcome
and no human authority. Do not make cross-language JSON re-encoding or check
ordering a security requirement.
Deep JSON may refuse as invalid_json at the parser limit or invalid_shape at
the object-shape check; the frozen shape_or_encoding class allows both.
Ordered operation cases test effects and atomicity; S2 tests consume the frozen
cases by NAME, so a dropped/renamed scenario fails CI. They are not substitutes
for real Postgres/concurrency and released-client journeys in later slices.
S4 acceptance includes bounded refresh timeouts, per-domain isolation, and 429
treated as refresh failure (expired evidence is unavailable), so an
attacker-selected DNS registry cannot stall other domains.

Freeze docs/vectors first; then shared Python/Go/TS verification, AWID history/
registration/cache, CLI/keychain, transport and creation adapters. Publish OSS
RC artifacts before Cloud integration; no source overlays. All runtimes consume
these same root vector bytes. Only docs/vectors are delivered by this slice.
