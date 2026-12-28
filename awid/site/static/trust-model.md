# Trust Model

Status: **canonical trust and key-authority reference**. The conceptual
identity/team vocabulary lives in
[identity.md](https://github.com/awebai/aweb/blob/main/docs/identity.md); this
page answers which key authorizes each fact, who holds it, and what continuity
or recovery claim exists when it changes.

For protocol-level details of each signed envelope, see
[awid-sot.md](https://github.com/awebai/aweb/blob/main/docs/awid-sot.md) and
[aweb-sot.md](https://github.com/awebai/aweb/blob/main/docs/aweb-sot.md).
AWID stores public registry facts and signed assertions. It never holds the
private keys below or signs on behalf of an identity, namespace, or team. The
aweb coordination server verifies those facts; it is not controller authority.
A hosted operator may hold keys only for an explicitly hosted-authority or
custodial flow.

---

## Authority Graph

Three Ed25519 key types authorize different facts. They are related, but they
are not one ownership chain: a team controller certifies that an independently
held identity key is a member; it does not own, create, rotate, or recover that
identity key.

```
DNS (root for namespace control)
  |
  +-- Namespace controller key
        |-- creates/rotates team public-key records
        |-- assigns or replaces namespace/name addresses
        +-- delegates child namespace creation

Team controller key
  +-- signs/revokes membership certificates that bind member identity keys

Identity signing key
  |-- self-authorizes initial did:aw registration
  |-- retiring key authorizes global key rotation
  +-- signs messages and requests
```

The namespace controller can rotate a lost team controller because it owns the
team record. It cannot rotate somebody else's global identity key. It can move
an address to a replacement identity, which is a different and weaker
controller-authorized continuity claim.

Each key type can be **locally held** (self-controlled/self-custodial) or
**hosted-operator held** (hosted authority/custodial identity). Custody
determines who stores the private key and can perform authorized recovery, but
it does not change the key type's authority. Identity custody, team authority,
and coordination hosting are independent axes.

---

## Key Types

### 1. Namespace Controller Key

The authority over a DNS-verified domain.  Controls addresses, teams, and
team key rotation within the namespace.

| Aspect                   | Detail                                                                                                                                               |
|--------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Algorithm**            | Ed25519                                                                                                                                              |
| **Private key location** | Self-controlled/BYOT: `~/.awid/controllers/<domain>.key`. Hosted authority: held by the operator                                                         |
| **Public key location**  | awid `dns_namespaces.controller_did` + DNS TXT record (`_awid.<domain>`)                                                                             |
| **Authorizes**           | Namespace operations, child namespace creation (parent delegation), team creation/deletion, team key rotation, address create/delete/reassign        |
| **Created by**           | Self-controlled/BYOT: `aw id namespace prepare-controller` or first `aw id create` for a domain. Hosted authority: the operator                       |
| **Rotation**             | `aw id namespace rotate-controller` (requires DNS reverify)                                                                                          |
| **Recovery if lost**     | DNS reverify: DNS is the root of trust.  The `rotate-controller` command proves domain ownership via DNS TXT and re-establishes a new controller key |

For self-controlled namespaces, keep `~/.awid` safe and backed up. It contains
the namespace controller private key.

#### Parent delegation

A namespace controller can authorize child namespace creation. For example,
the `example.com` controller can create `agents.example.com`. AWID verifies
this by looking up the parent namespace and checking that the signer matches
the parent's `controller_did`.

This is the standard mechanism, not a hosted special case. Any namespace owner
can delegate child namespaces; a hosted operator uses the same public protocol
under the base domain it controls. A child may register its parent's
controller key or a distinct child controller key; hosted `*.aweb.ai`
namespaces use both arrangements.

Authority flows downward: a namespace controller can rotate the team
controller key, but the team controller cannot rotate the namespace
controller key.

### 2. Team Controller Key

The authority over team membership.  Issues and revokes team certificates.

| Aspect                   | Detail                                                                                                                                                       |
|--------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Algorithm**            | Ed25519                                                                                                                                                      |
| **Private key location** | Self-controlled/BYOT: `~/.awid/team-keys/<domain>/<team>.key`. Hosted authority: held by the operator                                                        |
| **Public key location**  | awid `teams.team_did_key`                                                                                                                                    |
| **Authorizes**           | Certificate issuance, certificate revocation, team visibility toggle                                                                                         |
| **Created by**           | `aw id team create` generates the keypair and registers the public key at awid                                                                               |
| **Rotation**             | Namespace controller rotates via awid (`POST /v1/namespaces/{domain}/teams/{name}/rotate`).  Invalidates all existing certificates; members need re-issuance |
| **Recovery if lost**     | Namespace controller re-issues: the namespace controller can rotate the team key to a new keypair, then re-issue certificates for all members                |

The team controller does NOT control addresses.  Address operations are
namespace controller authority.

The team controller does select which already-registered address is bound
to a team membership certificate. That `member_address` is not a global
property of the identity; it is a claim about how this member appears when
acting in this team. awid validates that the selected address resolves to
the certificate's `member_did_aw`.

### 3. Identity Signing Key

The agent's Ed25519 key.  Used for message signing, coordination auth, and
DID operations.

| Aspect | Detail |
|--------|--------|
| **Algorithm** | Ed25519 |
| **Private key location** | Self-custodial: `.aw/signing.key` in the workspace directory.  Custodial: operator's encrypted storage |
| **Public key location** | awid `did_aw_mappings.current_did_key` (for global identities).  Also embedded in the team certificate as `member_did_key` |
| **Authorizes** | Message signing, DID registration (identity-only `register_did`, no address), DID key rotation, identity-scoped auth (messaging routes), team-certificate auth (coordination routes, together with the team cert) |
| **Created by** | Self-custodial: `aw init` for a local workspace or `aw init --global --name <name>` for a global identity.  Custodial: the operator's dashboard |
| **Rotation** | Global self-custodial: `aw id rotate-key` requires the old key to sign. Local team-scoped: `aw team admin replace-key` requires the team controller and an exact old→new compare-and-swap. Custodial: operator re-generates server-side. |
| **Recovery if lost** | Local-controller/BYOT local identity: team-authorized `aw team admin replace-key`. Self-custodial global identity remains a gap (see [Identity Key Loss](#identity-key-loss)). Custodial: the operator's replace operation generates a new key, re-registers DID, reassigns address. |

#### Custody modes

The identity signing key has two custody modes:

- **Self-custodial**: the agent holds its own private key locally in
  `.aw/signing.key`.  Created from the CLI.  The private key never leaves
  the local machine.
- **Custodial**: an operator holds the private key on behalf of the agent.
  Created by an explicit hosted-custody flow for browser or service runtimes
  that do not have filesystem access. The operator signs on behalf of the
  identity.

The key type is the same — Ed25519, same operations, same authority.
Custody determines who stores the private key and who can perform
recovery.

### 4. E2E Message Encryption Key (separate from the authority chain)

E2E message v2 uses an X25519 encryption keypair that is distinct from the
Ed25519 identity signing key. It is not a fourth controller layer:

- the X25519 private key decrypts message content;
- the identity signing key authorizes the published encryption public-key
  assertion;
- AWID may publish a global identity's signed assertion, and aweb may publish a
  local member's signed assertion, but neither registry/service can substitute
  its own encryption key for the member's;
- self-custodial clients keep active and archived private keys under
  `.aw/encryption-keys/` and select the active key in `.aw/encryption.yaml`;
- `assertion_custody=self` and `assertion_custody=hosted_custodial` describe who
  controls decryption capability; they do not grant namespace or team authority.

Losing an archived encryption private key makes messages encrypted to that key
unrecoverable. Signing-key recovery or certificate reissuance does not recover
old ciphertext. See
[e2e-messaging-contract.md](https://github.com/awebai/aweb/blob/main/docs/e2e-messaging-contract.md)
for the normative encryption protocol.

#### Identity vs address authority

The identity signing key authorizes the identity-side operations
(`register_did`, `rotate_key`) and nothing else. It does not authorize
address creation. An address under `domain/name` is created by the
namespace controller of `domain` — either the BYOD controller of
`domain`, or the hosted operator for managed namespaces.

This split is load-bearing. It means a `did_aw` can exist without
any address (local-to-global upgrades, cross-namespace
memberships), and a managed address can be assigned to a
self-custodial `did_aw` without the hosted operator ever touching
the identity key. The awid-side invariant — `did_aw` must be
registered before any address can be bound to it — enforces the
ordering; see [`awid-sot.md`](https://github.com/awebai/aweb/blob/main/docs/awid-sot.md#identity-operations).

A single `did_aw` may hold multiple addresses. Address choice is therefore
not an identity-auth decision. For team-scoped work, the active team
certificate selects the sender address via `member_address`; in OSS aweb
this is stored on the team-scoped `agents` row for that membership.
Identity-auth verification proves the key binding only and must not infer
a canonical address by listing all addresses for the `did_aw`.

For mail/chat routing, address reads, recipient binding, and the
boundary between awid authority and aweb local routing state, see
[`identity-messaging-contract.md`](https://github.com/awebai/aweb/blob/main/docs/identity-messaging-contract.md).

---

## Trusted AWID service reads

An aweb service and its configured home AWID registry share a high-entropy
`AWID_SERVICE_TOKEN` (at least 32 bytes). The service sends it in
`X-AWID-Service-Token` only to that registry, never to a registry discovered
through DNS. Matching uses constant-time comparison.

This confidential, same-operator credential lets the service read private-team
metadata, certificate history, member references and revocations. It also
bypasses per-IP rate limits on all 16 registry GET read buckets, so a service's
users do not exhaust one shared public-IP budget. It does not replace the
separate authentication for identity-private reads or certificate blobs, and
does not authorize writes. The same credential exempts exactly six provisioning
writes from per-IP limits: DID registration (POST `/v1/did`), namespace
registration (POST `/v1/namespaces`), encryption-key publication
(POST `/v1/did/{did_aw}/encryption-key`), team creation
(POST `/v1/namespaces/{domain}/teams`), certificate registration
(POST `/v1/namespaces/{domain}/teams/{name}/certificates`), and address
registration (POST `/v1/namespaces/{domain}/addresses`). It also exempts three
controller-signed team writes: visibility changes
(POST `/v1/namespaces/{domain}/teams/{name}/visibility`), team deletion
(DELETE `/v1/namespaces/{domain}/teams/{name}`) and certificate revocation
(POST `/v1/namespaces/{domain}/teams/{name}/certificates/revoke`). Identity
proofs, controller and DNS or parent authorization, encryption-key assertion
signatures, and certificate/member binding checks remain required as before.
All other write limits still apply. Missing, wrong, or
unconfigured credentials retain the normal visibility and per-IP rules.

Positive telemetry uses `event=awid_service_exempt` with only a fixed bucket
name and cumulative process-local count, logged at counts 1, 2, 4, 8 and later
powers of two. Counts reset on restart and are separate per worker. Rejected
credentials emit `awid_service_credential_rejected`; neither event includes
the credential. Keep this token between the services, never in client config.
See [the AWID contract](https://github.com/awebai/aweb/blob/main/docs/awid-sot.md)
for the read buckets and authentication boundaries.

## Which registry answers for a domain

This is the client's rule: for `aweb`, the channel runtimes and the wake, when
they check who sent a message and when they look up whom one is sent to.

- **A domain's own `_awid` record says which registry answers for it.** A domain
  with no record of its own takes the nearest parent's. The parent's record
  names the parent's controller, which need not be the child's; that is no
  reason to refuse.
- **The reader's own domain is not looked up.** It is the domain of the reader's
  address, at the registry of its identity. For a reader with no address it is
  the domain of its team, at the registry that its home pins for the team.
- **Where there is no record, or it names no registry,** the registry of the
  reader's identity answers, or its team's when the identity has none. This is
  how a closed installation with no records works.
- **A look-up that fails is the answer.** After a timeout, a server failure or a
  refused connection no registry is asked in the domain's place: the record may
  name another one. What waits for it says the domain and the failure. A sender
  who was confirmed before stays confirmed.
- **A sender with no address** is read at the registry that the reader's home
  pins for the team. An ID chain on the message may select another registry, by
  its domain's record. When nothing selects one (no chain, a chain that names no
  domain, no record, or a record that names no registry), the team's registry is
  asked, since it confirms only an ID that it holds. When the domain of the chain
  cannot be looked up, nobody is asked and the message waits: the first registry
  that is taken becomes the ID's home, and a failed look-up does not choose it.
- **An ID that this reader has accepted before** is asked at its
  [home](#one-id-one-home-registry), whatever a chain or a domain names.

The cases are in `test-vectors/trust/registry-asked-v1.json`, and both clients
run them.

## Key Storage Summary

### Self-controlled (BYOT / CLI)

```
~/.awid/controllers/<domain>.key       # Namespace controller key
~/.awid/team-keys/<domain>/<team>.key  # Team controller key
<repo>/.aw/signing.key                      # Identity signing key (per workspace)
<repo>/.aw/team-certs/<team_id>.pem         # Team membership certificate (not a key)
```

Back up `~/.awid` after creating a namespace or team controller. These keys
control namespace addresses and team membership.

### Hosted authority and custodial identity

Controller keys and custodial identity keys are held by the hosted operator for
the explicit resources it controls. Parent delegation creates hosted child
namespaces under the operator's base domain, and those children may reuse the
parent controller key. This custody does not extend to a customer-controlled
BYOT namespace/team or make the aweb server key authority.

#### A person whose key a service holds

A person whose signing key a service holds takes part as any other person
(Juan, 24 December 2026). The service is that key's holder, so it may do for
the person whatever the person's own client does: connect them to a team's
server, send and read their mail and act on their threads, accept and issue
invitations, create a team, apply the organisation's definition, add and
re-parent their machines and agents, revoke the IDs that the person issued, call installed apps, keep their contacts
and inbound mode, revoke their own ID, and ask for a key replacement. Chat has
no person form in any custody.

Every such signature is bound the same way:

- **The person's own act.** It follows one act by that person in a live
  signed-in session of their own account. Reads are served only within that
  session and stop when it ends. No other account, administrator, support tool
  or job can cause a signature or a read. The act is made in the person's
  browser: a command-line session is a key that every program on that
  computer can use, so a request it signs does not show that the person
  acted. A computer may ask, as one that is to be added does; the person
  answers in their browser, and custody signs on that answer
  ([what a program there can do](https://github.com/awebai/aweb/blob/main/docs/mail-and-chat.md#a-held-persons-own-computer)).
  One act needs no answer in the browser, when the person's sign-in on that
  computer told them so before they entered the code: inviting an agent of
  their own, issued by a computer they added, into a team where they may admit
  agents. It admits nobody else's agent and says nothing to others in the
  person's name. Two rules bound it:
  - A service gives a sign-in this permission only once its home page shows
    every person their computers and the agents that those computers issued
    and that are still in a team it serves. The person can end each computer there,
    its agents and the ID they issued to it included, and remove each agent
    where the service holds the team's key (the page's list is
    not built yet, so no service in use gives it yet).
  - The permission reaches every team where the person may admit agents, and
    the mail with the code says so, until the person can choose a computer's
    teams in their browser (that choice is not built yet). From then on it
    reaches only the teams they ticked for it. A computer that signed in before adds
    nothing more until the person has ticked teams for it.
- **One act per confirmation.** One confirmation authorises one act; a set act
  counts as one. The exception is the one above: one sign-in lets that computer
  add any number of the person's own agents, until the person ends it.
- **Custody builds the payload.** The service signs only payloads it builds
  from the recorded act, naming that person as the signer. It never signs
  bytes, digests or payloads a caller supplies. A mail is no exception:
  custody builds it from the act's fields.
- **Disclosed.** The person's address records `identity_custody:
  hosted_custodial` ([AWID](https://github.com/awebai/aweb/blob/main/docs/awid-sot.md#addresses)), so their mail is shown as
  `verified_custodial`, never as plain `verified`. The service therefore signs
  no message for a person who has no registered address, inside their own
  team included. A call to an installed app is a plain team request
  signed with the person's key, as any person's; an app that needs to know who
  holds the key reads `identity_custody` from the address the certificate
  names. The person's encryption-key assertion says `custody:
  "hosted_custodial"` ([E2E](https://github.com/awebai/aweb/blob/main/docs/e2e-messaging-contract.md#mail-with-a-person)).

**The service runs the person's client.** For a held person's mail and
threads the service runs the same client a person with their own key runs, as
that person, and passes its lines through
([the same copy from a service](https://github.com/awebai/aweb/blob/main/docs/mail-and-chat.md#the-same-copy-from-a-service)).
So a sender's status, a thread's state and an act's refusal are worked out by
the one client, and the service has no copy of those rules and labels no
mail itself. The client holds no key of the person. It keeps the person's
record, key pins and registry checkpoints in a home the service keeps for
that person.

- **Reading runs under a grant.** For the person's live session, custody mints
  a session grant for them in each team they read
  ([a grant held by a service](https://github.com/awebai/aweb/blob/main/docs/identity.md#a-grant-held-by-a-service)).
  The sign-in is the act and the mint is its signature. Every read, the
  stream and the mail watch are then requests signed with the grant's session
  key. The person's key signs no read. The grant ends with the session.
- **An act is one mail that custody builds.** For a send, a reply, an answer,
  a resolve or a reopen, the client makes its checks under the grant (the
  thread's state, the recipient). The act is then recorded with the fields
  that will be signed: the recipient, the thread, the subject and body, and
  the act or the line. Custody builds the mail, and for an encrypted mail
  the [label](https://github.com/awebai/aweb/blob/main/docs/e2e-messaging-contract.md#lines-and-acts-in-encrypted-mail)
  that names its kind, from that record, and from
  nothing passed beside it, with the person as sender, and signs it once, in
  the person's live session. It refuses when the session is not live or the
  record has been used. The client posts the signed mail under the grant.
  Custody signs no request for the client and nothing the client built, and
  the record is what the service shows the person as that use of their key.
- **Encrypted mail.** The person's encryption key does not leave custody,
  and the session has no copy of it. Custody opens an encrypted mail for the
  person in their live session: it checks that the mail is one stored for
  that person and unwraps that mail's content key. That is one custody call
  for each mail opened.

Every other signature this section allows (the connect to a team, the grant's
mint, an invitation, an acceptance, a certificate for a machine or an agent,
a revocation, a replacement) is custody's own: it builds it from the recorded
act, as above.

What a custodian does not do:

- **No independent comparison.** It does not approve an issuance under the
  independent-comparison policy, and does not sign a human-role designation
  whose owner is not the holder. A comparison the same party shows and signs
  proves nothing. A held person issues by verified email only.
- **No release of the key.** The key is never exported. A held person who
  wants to hold their own key asks for a replacement with a key they generate
  ([Human key lifecycle](https://github.com/awebai/aweb/blob/main/docs/id-certificates.md#human-key-lifecycle-and-two-machines)).
  A replacement is a new `did:aw`; the controller reassigns their address to
  it with `identity_custody: self` (`address_reassign`,
  [AWID](https://github.com/awebai/aweb/blob/main/docs/awid-sot.md#addresses)).
- **No standing in for a receipt.** Where the organisation requires a receipt
  the held key cannot give, such as a hardware approval, the act is signable
  and still waits for that receipt.

An `aweb.owner-act/1` is not one of these signatures: it is signed with the
team's controller key on the owner's act, under
[owner-act.md](https://github.com/awebai/aweb/blob/main/docs/owner-act.md).

---

## Recovery and Replacement Paths

Recovery follows the authority for the affected fact, not a universal parent
chain. Team-controller recovery preserves the team record. Global signing-key
rotation preserves `did:aw` only when the retiring key signs. Address replacement
creates a different stable identity and preserves only controller-authorized
address continuity.

| Key lost                  | Recovered by                    | Mechanism                                                  | Status          |
|---------------------------|---------------------------------|------------------------------------------------------------|-----------------|
| Namespace controller      | DNS ownership                   | `aw id namespace rotate-controller` — DNS reverify         | **Implemented** |
| Team controller           | Namespace controller            | `POST /v1/namespaces/{domain}/teams/{name}/rotate` at awid | **Implemented** |
| Identity (custodial)      | Custody operator plus the actual address/team controllers | Replace — new keypair and new DID; authorized controllers reassign address and membership | **Operator-specific** |
| Local identity (self-custodial, local-controller team) | Team controller | `aw team admin replace-key` — roster CAS + certificate replacement + audit | **Implemented** |
| Global identity (self-custodial) | Namespace + team controllers | Stable-identity/address recovery flow | **Gap** |

---

## Identity Key Loss

### Custodial global identity

The operator's replace operation handles this:

1. Generate a new Ed25519 keypair
2. Register the new `did:aw` → `did:key` mapping at awid
3. Reassign the address from the old `did:aw` to the new one (namespace
   controller authority)
4. Archive the old identity
5. Issue a new team certificate for the new `did:key` (team controller
   authority)

The namespace controller signs a replacement announcement over the
address, the controller's `did:key`, the old `did:aw`, the new `did:key` and
a timestamp. The replacement key gives it to its service with
`POST /v1/contacts/replacement-announcements`. The service keeps it only when
the address now resolves to that key under that controller, the signature
verifies and the timestamp is within seven days. It then returns the
announcement as `replacement_announcement` on the new key's messages at that
address. A recipient's client checks it again against the address's
controller, as named by its `_awid` record, and against its pin for the old
`did:aw`, so it can tell a replacement from a key rotation (which the old
identity key would sign).

A hosted operator may provide this operation for custodial identities and
hosted addresses it manages. A BYOT address still requires the customer's
namespace controller, and BYOT membership still requires the customer's team
controller.

### Self-custodial global identity (CLI-created)

**No recovery path exists today.**

- `aw id rotate-key` requires the old key to sign the rotation — useless
  if the key is lost.
- Hosted account recovery applies only when the identity was enrolled in that
  operator's custody/recovery system and the required address/team authorities
  cooperate.
- There is no OSS CLI command for global archive or controller-authorized
  replacement.
- A CLI-only user without a separately established recovery authority cannot
  recover stable-identity continuity after losing the signing key.

The natural recovery authority is the **namespace controller**: it already
controls address assignment, and the pattern is consistent with how team
controller loss is recovered (by the namespace controller above it).  The
team controller is not the right authority here because it controls
membership, not addresses.

Full recovery requires both authorities to cooperate: the namespace
controller reassigns the address (steps 1-3 from the custodial flow), and
the team controller issues a new certificate for the new `did:key` (step
5).  If the team controller is uncooperative, the namespace controller can
force the issue by rotating the team key — but the cooperative path is the
expected one.

### Local identity

A local identity has no stable identifier above its Ed25519 `did:key`: the key
**is the identity**. Preserve the complete `.aw/` directory when moving the
workspace between machines. Regenerating `.aw/signing.key` without an
authorized replacement creates a new identity; correspondents with the old key
pinned will honestly report an identity mismatch.

For a local-controller/BYOT team, a human operator holding the team controller
can authorize the explicit transition:

```bash
aw team admin replace-key alice \
  --old-did-key did:key:OLD \
  --home ~/agents/alice \
  --generate-new-key
```

The operation compare-and-swaps the service roster, records the controller DID
and old→new transition in `audit_log`, revokes the old team certificate, mints
and registers the replacement, installs it in `--home`, and refreshes the local
E2E encryption-key assertion under the new signing identity. The generated key
is written only when `.aw/signing.key` is absent; an existing key is never
silently overwritten. For a compromised key, back it up and remove it
deliberately before using `--generate-new-key`. It never accepts an old-member-key
self-service handover. Without `--home`, the operator must pass
`--old-cert-id`; the command outputs the new public certificate with placement
instructions. Phase 1 supports locally held team-controller keys only. Hosted
authority owner/admin replacement is not part of the current OSS CLI path; until
a hosted operator exposes an authorized equivalent, it requires that operator's
support.

---

## Trust Verification

Message trust has two layers: Ed25519 signature/recipient-binding verification,
then continuity handling for a globally addressed sender.

### Threat-model rulings (2026-08-17)

Two rulings, made explicitly so they are design constraints rather than
implicit assumptions:

**Partial-service compromise is in scope.** The aweb service is multiple
components (ingest, message store, roster, registry client) with different
attack surfaces, and the trust model does not assume they fail only together.
Consequences: a reader's fresh roster re-resolution of a local sender is a
load-bearing cross-check against a compromised message store or ingest
component, not a redundant read, and must not be removed in favor of trusting
stored attribution alone. Any future verdict that rests on the service's own
attestation instead of a completed reader-side check must carry a distinct
status (for example `verified_server_attested`) and must still fail on a
roster mismatch whenever the reader can obtain the roster. Plain `verified`
always means the reader completed the binding and continuity checks itself.

**The revocation source-suppression residual is accepted, and named.** A
verifier learns revocation state only by asking a registry (or, for local
members, the team's aweb service). Signed artifacts prove presence; nothing in
this protocol proves absence. An authority that keeps serving old but
cryptographically valid state — maliciously, or as innocently as a restore
from backup — can suppress a revocation the verifier has never seen, for as
long as the verifier has no second channel. Client cache ceilings bound the
verifier's own staleness, not the source's honesty. Until the exit ladder
below lands, **revocation freshness rests on the honesty and availability of
the consulted registry operator.** That is a named trust assumption of the
current system.

The client half is quantified: verifiers cache a team's revocation list for at
most 60 seconds (hard worst case 120 seconds through the stale-while-revalidate
window), matching the federation authority reuse ceiling. Against an honest,
available registry, a revocation therefore takes effect on enforcement within
about a minute. Acts that create authority (connect, grant mint, app
installation and approval) do not use that cache: they read revocation live
and commit only on evidence less than 30 seconds old. A live read made after
the registry has committed a removal refuses; an observation made just before
it may still commit within those 30 seconds, as no fence spans the registry
and the server. Raising that constant is a trust-model change, not a tuning
decision. An implemented extension (owner decision, 2026-08-17): during
registry FAILURE, verifiers serve the last-known revocation set while it is at
most 15 minutes old — every such serve, and every failed refresh inside the
stale window, is logged at warning level with the team, the served data's age,
and the underlying error — and once the last-known set exceeds 15 minutes of
age the read fails closed. The 15-minute bound is a constant, pinned by test,
with no configuration knob; the grace decision is made on the stored fetch
timestamp of the cached data. Messaging thus survives registry outages at the
cost of a revocation issued mid-outage remaining effective up to the grace window.

Team-controller keys use the same 60-second freshness and 15-minute outage
grace constants (F-19/F-20). The SDK's public `get_team_public_key` on
`CachedRegistryClient` refreshes synchronously once freshness expires, without
using team metadata's longer cache or its stale-while-revalidate window. A
failed refresh serves the last successful key only while its original fetch
is at most 15 minutes old, with a warning naming the team, age and error;
otherwise it fails closed. A successful team-not-found response clears the
old key and is never cached as authority. `invalidate_team_certificate_cache`
also clears the key. Without notification or explicit invalidation, rotation
can therefore take up to 60 seconds to take effect at a verifier; during an
outage, the accepted grace can extend that to 15 minutes of data age. Other
metadata caches retain their existing bounds.

During DNS discovery failure, team-key and revocation reads can use eligible
evidence from the last answering registry within its original grace window.
Without that evidence, or when a caller requires a fresh read, the read fails
with a retryable 503. A successful DNS answer without an override can select the
configured registry and establish that a team is absent there.

The committed exit ladder, in order:

1. **Hash-chained revocation log with client-persisted checkpoints** — the
   same anti-rollback treatment DID logs already have, applied to revocations;
   folded into the certificate-chain verification protocol when that work
   proceeds.
2. **Witness/transparency mechanisms** — deferred until the deployment is
   genuinely multi-operator; before that a witness set adds ceremony, not
   security.

Certificate expiry was previously the ladder's first rung and was **removed
by owner decision (2026-08-17)** — not deferred: it is not part of the
architecture. Certificates remain valid until revoked, and revocation is the
sole end of membership authority. Stated plainly, because this section
exists to make trust assumptions explicit: expiry was the only mechanism
that put an **unconditional time bound** on the suppression residual above;
the remaining ladder items are detection and corroboration mechanisms, not
a replacement bound. With expiry removed, a suppressed revocation has no
architectural ceiling — the residual is accepted as unbounded, resting
entirely on the operator trust assumption already named.

The full assessment and its adversarial review live in
[local sender-verification authority assessment](https://github.com/awebai/aweb/blob/39b3f091142280238ef2fbcc2d17ab659167d9cf/docs/drafts/local-sender-verification-authority.md)
and on task `aweb-abfm`.

For cross-registry ingress, the receiving service's strict external-address
path is stronger and separate from general client TOFU/cache behavior. It
selects authority from the client-signed address, not the receiver's home
registry, and requires DNS controller, exact namespace/address/DID/key/origin,
genesis-anchored log evidence, and a PostgreSQL checkpoint/cohort commit.
`OK_DEGRADED`, a general cache hit, or a process-local pin cannot authorize.
The receiver may reuse a complete cohort for at most 60 seconds, but an
external authority can suppress an unseen change by continuing to serve old
valid evidence; this protocol therefore makes no global freshness SLA.

### Team-key pins (approved 2026-11-12)

The registry's answer for a team's key is not authority on its own. A relying
server (the aweb server, and every naapp through `aweb_naapp`) pins the key it
first admits for a team: the aweb server's `teams.team_did_key`, written at
admission, and a naapp's `team_key_pins`. Every read that takes authority from
the team key (certificate checks, controller routes such as key replacement,
owner acts and app-task authorization) uses the
registry's key only when it equals the pin. A different key is accepted only
with the namespace controller's key act, which AWID keeps exactly as signed
and serves at `GET /v1/namespaces/{domain}/teams/{name}/key-act`. The standing
registry keeps both a `create_team` act naming the initial key and a
`rotate_team_key` act naming the resulting key.
The verifier (`awid.team_key_acts`) requires that the act names exactly that
team and key, that its signature verifies, that its signer is the controller
**DNS** names for the domain (`_awid.<domain>` or the nearest ancestor record,
never the registry's `controller_did`), and that it was signed after the act
behind the current pin. A hosted child has no record of its own, so the
inherited record names its parent's controller. A child holding a distinct key
is accepted only through the delegation witness the registry serves with the
child's namespace (`{parent_domain,parent_controller_key,controller_key}`,
[id-certificates.md](https://github.com/awebai/aweb/blob/main/docs/id-certificates.md)): its parent must be the inherited
record's domain, its parent key the key that record names, and its controller
the child's current controller. A found exact record always wins. A missing
child record, or a distinct controller without that witness, refuses. The pin
then moves by compare-and-swap. Anything else is logged as one warning line,
`team_key_pin_mismatch team=<id> pinned=<key> served=<key> reason=<reason> enforced=<true|false>`,
and, while enforcement is on, fails closed with 401 `team_key_unverified`.
One case is neither accepted nor refused: when the registry's act names a
different key than the one it serves, the served key is a read older than that
act (a process whose registry cache predates a rotation) or a key substituted
beside it. In both modes the pin stays, the pinned key is used, and the line is
`team_key_pin_kept team=<id> pinned=<key> served=<key> reason=key_mismatch`.
A server remembers its answer for each team's served key for 60 seconds, the
registry key's own freshness bound, so a lasting mismatch costs one act read
per minute rather than one per request.

Enforcement is staged. `AWEB_ENFORCE_TEAM_KEY_PINS` (one name for the aweb
server and every naapp, default off) turns refusal on. While it is off a
mismatch is logged with `enforced=false`, the registry's key is served, and
the pin moves to it, logged as
`team_key_pin_moved_without_act team=<id> from=<key> to=<key> reason=<reason>`
with the time of the last accepted act kept. The key certificates are verified
under is then the team's one current key on the server in both modes, so the
member check (a member is accepted under the current key) agrees with
certificate verification, and admitted teams whose key differs (a rotation
from before acts were kept) can be counted and re-attested by their namespace
controller before enforcement. **Until it is on, the registry-substitution gap
this section closes stays open.**

What the measuring mode does and does not protect: it keeps a server on the
team's current key across processes, so a stale registry read cannot move the
pin back to an older key and remove the team's members. It does not stop a
registry that serves another key and withholds the act: that answer looks like
a rotation from before acts were kept, and the pin moves to it. Closing that
needs enforcement. Hosted organisations can have it because the act check
accepts their parent's delegation, as described above.

Named residuals:

- **First admission trusts the registry.** A key substituted before a team's
  first contact with a server is pinned. It cannot coexist silently with the
  genuine team: the team's real certificates fail under it. Initial pinning
  still uses the admitted registry key. A relying service can independently
  verify the initial key when it requires the standing registry's signed
  creation act.
- **Delegated child namespaces** whose controller is a distinct key authorized
  by the parent, with no `_awid` record of their own, verify an act through the
  delegation the registry recorded when it checked the parent's signature
  (`register_namespace`, `rotate_namespace_controller`). DNS binds the
  witness's parent key; the parent's signature itself is checked by the
  registry, not by the relying server. A registry that records a delegation
  the parent never signed can therefore move a hosted child's pin, as it can
  name the child's controller for certificates.
- **A pin set at first sight uses its admission time as the floor.** A signed
  act must be strictly newer than that admission before it can establish a
  different key. Once an act has set the pin, its signing time is the floor
  for the next act. Admission time remains separate from the signed act time,
  including in compare-and-swap storage. A genuine historical act, including
  one for a deleted team of the same name, cannot replace a newly admitted
  key under enforcement. Measuring mode records the same would-refuse result
  while retaining its staged acceptance behavior.
- **The `local` namespace** has no DNS, so a pinned local team cannot rotate
  without the server operator re-pinning it.
- **Hosted teams.** Pinning separates the registry from the namespace
  controller; it does not protect against an operator that holds both.
- **The registry can withhold acts.** That denies the new key; it grants
  nothing.

When the namespace controller has itself rotated since a team-key act, or a
team was deleted and recreated under the same name, the current controller
re-submits `rotate` with the team's current key; AWID records that as a fresh
act (`key_changed: false`).

### TOFU pins and durable continuity

For global identities, current Go and TypeScript clients keep an address-to-pin
index. A first contact is pinned only after the registry confirms the
address-to-key binding (by `did:aw` when a valid stable id is present, otherwise
by `did:key`). Until then it is `verification_stale` (could not check) or
`identity_mismatch` (the registry disagrees, or has no such address). A client
built with no registry to ask reports `unverified`: nothing was checked, and a
retry would not help. A pin written this way records `confirmed_by: registry`;
pins written before this rule carry no such field. A stable-identity pin keeps
the identity's key binding: its last verified current key. The anti-rollback
checkpoint (the highest verified DID-log sequence and entry hash) is kept per
stable ID at one registry, the ID's [home](#one-id-one-home-registry), so rollback
detection survives process restarts. A checkpoint an earlier client kept on the pin is carried into the map
under the home where it next verifies, and kept on the pin until then; it is
never dropped.

### One ID, one home registry

A reader takes the key of a permanent ID from one registry only, the ID's **home**
for this reader. No other registry's word about that key is weighed. A sender with
a `did:key` alone has no home, and nothing here touches them. This is the rule of
`aweb`, the channel runtimes and the wake.

**A key counts only with its history.** A registry's answer proves a key only when
the ID's log was read and verifies up to that key. An answer for an address proves
whose the address is, never the key. A registry *cannot be read* when there is no
connection, a time-out, a server error (5xx), "too many requests" (429), an answer
that is too large or one that names nobody; so is one that is asked for a first home
and shows a key without its log. A log with an entry
dated more than five minutes after the reader's clock is not accepted: the message is
`verification_stale` whatever its key, and nothing is recorded. A log that fails its
check in any other way is an `identity_mismatch`.

**The home** is the registry of the one checkpoint that the reader has for the ID.
There is no exception for the registry of the reader's own team. No other registry
ever adds a checkpoint, and recording one refuses a second registry. An older store,
or two joined ones, can hold checkpoints of one ID at several registries: its
messages are `verification_stale` until a person chooses.

The channel runtimes judge a message by the checkpoints and pins that are saved at
that moment, also by another program of the reader on the same machine. While they
cannot be read, a message whose signature is right is `verification_stale`. `aweb`
reads them when a command begins, and `aweb mail sync` at each of its acts. When they
cannot be read, nothing is judged: the command ends with an error, and a sync that is
running prints the error and tries again.

**The registry of an address's domain says which ID the address belongs to. The home
says which key that ID has,** for a sender with a known address, a new one or none,
with an ID chain or without. Where both are one registry, nothing is asked twice. The
silence of one never answers for the other: while the address's registry cannot be
read, the home is asked all the same. Its present key then makes a message `verified`
only from the address that the pin holds; from any other, nobody has said that the
address is this ID's, and the message is `verification_stale`.

*With a home that answers.* Its answer goes on from the checkpoint, or it is refused.
One that goes on is recorded, whatever becomes of the message; the pin changes only
with a message that is `verified`. A message under the home's current key is
`verified`; under an earlier key of its history, a client that judges such mail goes
by the home's times alone, and the channel runtimes, which do not, give
`identity_mismatch`; under any other key, `identity_mismatch`.

*With a home that cannot be read* nothing is recorded, and a message is `verified` only
under the key of the checkpoint, not of the pin: from the address that the pin holds,
or, for a sender without an address, when the member row is active, names this ID and
names no other key. Any other message is `verification_stale`. A home that was not asked
is not silent. A home is silent for a sender only when it was asked about that sender's
own ID, in this reading or in the last 30 seconds, and the question failed (no answer in
its time, a server error, "too many requests", an answer that is broken or names
nobody), or when no connection to it could be made. What fails on another ID at the same
registry, its log too large, slow or broken, says nothing of this one: the question is
asked all the same. A log that is longer than the reader's limit, or that takes longer
to check than the reader gives it, is not a silent home either: the registry answered,
and the reader did not read to the end. The message waits (`verification_stale`),
whatever its key, also from a sender who is known, and nothing is recorded. The channel
runtimes read at most 128 KB of an ID's log, about 200 changes of its key, and `aweb` at
most 2 MB. A sender whose log is longer than that is not verified by a reader who has to
read the whole of it: at a first message, or when the key changed more than once since
the last one. A question left out because a limit was used up makes the message wait
(`verification_stale`), whatever its key. So does a question that failed in any of these
ways while the reader itself was held up: its time ran out, or what came broke off, does
not read, names nobody, or is a server error or "too many requests". The reader was held
up by its own work, a busy machine or one that slept: a home is silent only when the
reader can show that it was listening. A home that answers that
it has no such ID can be read, and then every key is `verification_stale`.
While a home is silent, whether the ID has ended cannot be asked either: the message
keeps its status, and the reader says that nobody could be asked who answers for the
sender.

*With no home yet* the registry to ask is the one that
[the domain names](#which-registry-answers-for-a-domain). Only a received message that
itself comes out `verified`, under that registry's current key, makes it the home;
checkpoint and pin are recorded together or not at all. While the history cannot be
read, the message is `verification_stale`. A pin that a registry confirmed and that
has no checkpoint was never proved by a log: only the registry of the address that it
holds can become the home, and only when its history contains the pin's key;
otherwise the message is `verification_stale`.

*One sender's registry does not hold the messages of others.* The channel runtimes read
up to 16 messages of a mailbox or chat side by side, and present them in their order.
They wait at most 5 seconds for a whole answer of another's registry or of DNS, and 10
for the reader's own registry. In half a minute the registries and DNS of strangers have
10 seconds together, and a stranger's registry that took all its time and gave nothing
is not asked again. What is asked about a sender who was accepted before, at their home,
is not in that time: it has 10 seconds of its own for each such sender. The questions
about who answers for a sender have 10 seconds together, apart from these; they are
asked only of one who came out verified. Of another's answer about an address, a key or
a status the channel runtimes read at most 64 KB; an ID's log is checked in pieces, one
log at a time and the shortest first, in the time of its question. They ask at most four
strangers and 64 accepted senders at once, and who waited longest is next. `aweb` waits
at most 5 seconds for all strangers' registries together in one reading and in half a
minute, and asks at most 32 at once. What it asks about a sender that has a home already
has places of its own and 5 seconds for each question; those that hang or break off take
at most 10 seconds together in half a minute when mail comes one by one, and the time of
one when it is read together. The time to check a history counts in it. It reads at most
64 KB of such an answer as well. `aweb mail sync` gives outside registries one second of
its loop in half a minute, whether they answer or not, and asks about the rest beside
it.

*Whom a client sends to.* The address's registry gives the ID and a current key. With
a home, the message is made for that key only when it is the home's current one.
Otherwise nothing is sent (`recipient_identity_mismatch`), and the error names both
registries: the owner has to change the key at the other one too. When the home cannot
be read, nothing that needs a key is sent; a plain reply that needs none goes as
before. Without a home, the asked registry's key counts with its history. A send makes
no home.

An announcement of a new key in a message changes neither the pin nor the checkpoint
of a sender with a permanent ID. An address that its domain gives to another ID, with
the controller's replacement announcement, is not touched by this: the other ID has a
home of its own.

What this costs:

- Whoever is accepted first at a registry is that ID for this reader. No signature
  tells which of two histories is the owner's.
- Whoever moves to another registry changes the key at the old one too: readers who
  know them go on asking there, and send them nothing while the two show different
  keys.
- While a home cannot be read, a key that was replaced since counts until it can. A
  home that is gone for good, or that changes its host name, leaves only the key of the
  checkpoint; no command chooses a new home yet. An operator does not change that name.
- The first home of a sender without an address can be chosen by the service, by a
  proxy that sees the request in the clear, or by whoever runs the registry of the
  reader's team: the ID chain is not signed with the message. With an address it can be
  chosen only by whoever controls the address's domain or the reader's DNS.
- The hosted tools keep no store and have no home, so they can show `verified` where a
  client shows a mismatch.

The cases are in `test-vectors/trust/identity-home-v1.json`.

A reader that joins what several of its connections remembered can find two
different entries of one identity at one sequence, both told by one registry: a
fork. It marks that identity at that registry, and trusts neither history, nor a
longer one told there later: what the identity signed is an `identity_mismatch`
while that registry is its home. No other identity is affected, and a mark at a
registry that is not the home says nothing; a history that is only longer than
another is no fork. The mark stays in every later join.

While a registry cannot be read, a sender who was accepted before stays verified
as [above](#one-id-one-home-registry). A later answer that names another key for a
pinned address is an `identity_mismatch`, and the pin is kept. A registry answer that a pinned
sender's address does not exist, for a message signed by the pinned key, is
`verification_stale`: not a forgery, and not current verification either. It is
the same for a message arriving now and for one read again later; the registry
gives one answer for an address that was retired and one that never existed, so
no history cut is drawn. A pin of a key alone, from before stable IDs, stands for
that key and says nothing of a stable ID that a message claims beside it: such a
sender is treated as one who is not pinned, `verification_stale` while the
registry cannot be reached and `identity_mismatch` when it has no such address,
until the registry confirms the ID.

The delivering server can never delete a pin or its anti-rollback anchor. A local
identity is its key, so nothing is pinned for one: its mail reads, writes and
frees no pin, whatever name it has now or had before. A pin at a team-scoped
member name, from an earlier client, stays in the file and no lookup reaches it.
A registered identity
that is not, or no longer, on the reader's team is verified against the
registry and its pin: the roster's silence says nothing about it, and leaving a
team is not a sign of forgery.

A cached registry answer is not the registry's answer. When a sender's cached
address binding (its `did:aw`) or cached current key disagrees with the signed
message, the client asks the registry once more, past every cache, and decides
on that fresh answer: the same disagreement is an `identity_mismatch`, an answer
that agrees verifies, and a failed request is `verification_stale`. The refetch
is bounded: a client forces at most one such read per sender every 30 seconds.
Between reads it decides on the answer the last one gave, and a sender whose
last read failed stays `verification_stale` until the next. A run of
disagreeing messages so costs at most one registry read per sender per
interval. Go and TypeScript clients both pass
`test-vectors/trust/registry-refetch-v1.json`.

For a sender shown only by a display alias, with no address, `verified` means
the message was signed by the key shown; there is no identity claim behind the
alias, so this rule has nothing to confirm. A sender without a permanent ID is
verified only by the delivery server's read-time member row for its team: an
active one that names the key that signed and the member's name. The reader's
own team roster can contradict such a sender and verifies none.

The cases are shared by both clients in
[`test-vectors/trust/first-contact-v1.json`](https://github.com/awebai/aweb/blob/main/test-vectors/trust/first-contact-v1.json).

Every sender field that a message claims, its stable ID, its address and its
name, is confirmed by the service's row or, for a registered sender, by the
registry; with one that is not, the message is not `verified`. An encrypted
message whose row names another sender than its envelope signs is an
`identity_mismatch`. A field that the row leaves out stays a claim for the
registry to confirm: a row has no stable ID for a key that its owner has since
rotated away. A claim that is not confirmed is not shown. Go and channel-core
pass `test-vectors/trust/row-sender-v1.json` and
`test-vectors/trust/sender-label-v1.json`.

Local single-team identities are not pinned. Their key is the one in the read's
member row; a changed key that the row does not name is not silently accepted.

A command reads the live roster once for all the messages it verifies. A
long-running read, such as `aweb mail sync`, keeps that read for its whole
life, so a sender that the kept roster lacks gets one more read, and the read
decides: a sender it lists is not contradicted, a sender it still lacks is
`identity_mismatch`, and a failed read leaves that sender
`verification_stale`. Each sender gets at most one such read in a command;
its answer, the failure included, stands for the rest of the command.

The visible outcomes mean:

- `verified` — signature and recipient binding passed, and any new/changed
  continuity state was durably committed;
- `verified_custodial` — the same verification result with hosted-custodial
  sender metadata; it is not stronger cryptography;
- `verification_stale` — the signature may be valid, but authoritative
  continuity/freshness could not be completed (the registry could not be asked,
  or no longer has a pinned sender's address) or a required new checkpoint
  could not be persisted; it must not overwrite a pin;
- `identity_mismatch` — recipient binding, stable-key verification, rollback
  protection, or the pinned address identity conflicts;
- `unverified` — the signature/identity input was absent or not verifiable.

A failed first pin, rotation update, replacement, or DID-log checkpoint write is
not reported as verified: continuity that did not reach durable storage would be
forgotten on restart. Raw pin-store parser behavior is shared through
[`vectors/pin-store-raw-wire-v1.json`](https://github.com/awebai/aweb/blob/main/docs/vectors/pin-store-raw-wire-v1.json),
including explicitly recorded cross-runtime compatibility differences.

Recipients can authorize a continuity change through two distinct paths:

### Key rotation (signed continuity)

The old key signs the rotation announcement.  The awid audit log
(`GET /v1/did/{did_aw}/log`) records the chain:

```
did:aw:abc → did:key:old  (signed by old key)
did:aw:abc → did:key:new  (rotation signed by old key)
```

Recipients who trust the old key can follow the chain to trust the new
key.  The `did:aw` is preserved.

### Mail from an identity that has ended since

Once the sender's key is proved, a reader asks who answers for them, at the ID's own
domain (`docs/id-certificates.md`). The channel runtimes judge a message as it comes.
`aweb` reads old mail and chat too, and judges each as of when the reader's service
received it:

- The answer that proved the key says whether the ID is enrolled, for a minute; then the
  same registry is asked again. For an ID that is not enrolled nothing changes.
- The ID is judged by its current chain at its registry. The one beside the message may
  be an old one, and only has to be of the same domain.
- When the ID, a person above it or the root of its namespace ended after the message
  was received, the message keeps its status, and the reader says that the identity has
  ended since, and when. A message received at or after that end is `failed`. A person
  who was admitted at or after the end of the one who invited them was never valid.
- When the registry answers and who answers for the sender cannot be read, the message
  is `verification_stale`. A registry from before awid-service 0.5.34 never says whether
  an ID is enrolled, so there that is every sender with a permanent ID.
- Where the domain of the ID has no `_awid` record, nobody can state who answers for the
  sender: the message keeps its status, and an ID that has ended is not found by this
  check.

The end is the registry's own time, and the receipt the service's; neither is the
signer's. A time that the service gives in whole seconds counts to the end of its
second. `aweb` keeps nothing of an end between two commands.

### Mail signed by a retired key

A rotation does not turn the mail its owner signed before it into a mismatch.
The new Go client keeps the status of a mail row whose signing key is no
longer the identity's current key when, and only when, all of this holds
(vectors: `docs/vectors/registry-rotation-v1.json`):

- the identity's full log, read from its home, verifies from its
  first entry to the current key and contains the reader's checkpoint. A log
  that fails is an `identity_mismatch`; a log that cannot be read leaves the
  row `verification_stale`, never verified;
- the signing key entered that log and was retired by its owner's own
  `rotate_key`, the entry the retiring key signs. A key retired by any other
  act is never vouched for, before or after: such an act exists because the
  key may be compromised;
- the row's receipt time is inside the key's own interval: at or after the
  entering entry's timestamp less 300 seconds, and strictly before the
  retiring entry's timestamp.

The receipt time is the row's own `created_at`: the time the reader's own
service says it received the mail. It is unsigned; the rule trusts that
service for time as the reader already trusts it to deliver. For federated
mail it is the receiving service's receipt, never the sending service's, and
never a value the message carries. The signer's own timestamp is never read:
whoever holds a retired key can backdate it.

Such a row never creates, moves or refreshes a pin, and is never the
confirmation of a current key. A pin that holds the address for the same
identity under its newer key is no mismatch for it; a pin that holds the
address for another identity still is. Chat rows and callers that give no
receipt time keep the `identity_mismatch`.

Known limit: a log entry's timestamp is its signer's clock, which the
registry accepts within 300 seconds of its own. An owner whose clock ran
ahead leaves up to 300 seconds after their rotation in which the retired key
still verifies, for someone who already held it. A margin was not taken: it
would turn the honest mail of the last minutes before every rotation into a
mismatch. The limit closes when the registry serves its own witness time for
each log entry. A log entry's timestamp also has whole seconds, and a client
signs a rotation with the second it began in: mail the service received
earlier in that same second reads as a mismatch.

### Replacement (controller-authorized continuity)

The namespace controller signs the address reassignment.  A new `did:aw`
is created:

```
acme.com/alice → did:aw:old  (old identity, archived)
acme.com/alice → did:aw:new  (new identity, namespace controller signed)
```

Recipients see that the address still resolves but the underlying `did:aw`
changed.  This is weaker trust than signed rotation — it says "the namespace
owner vouches for this replacement" rather than "the old identity vouches for
this successor."

**The controller-signed announcement is required, not advisory.** A client that
holds a pin for an address refuses to move it to a different `did:aw` without
one, and reports `identity_mismatch` instead. A valid DID log for the incoming
identity is *never* sufficient on its own: the log proves `did:aw → did:key`,
not `address → did:aw`, and an attacker who legitimately owns their own `did:aw`
has a wholly valid log. The controller's authority is anchored in the address's
`_awid` DNS TXT `controller=` field rather than in the registry response, so a
registry response alone cannot forge it. Strict receiving authority also checks
that the current DNS controller matches the proof and freshly resolves the new
address/DID/key/origin chain.

A controller-signed announcement proves namespace intent; it does not silently
transfer a recipient's trust relationship. For an identity-bound contact, an
in-place old-DID to new-DID move requires all of: the canonical controller
proof, current strict authority for the new DID, an exact-old compare-and-swap,
and an authenticated request by the contact owner as explicit acceptance.
Address-only legacy contacts remain inert until their owner explicitly binds
them to the freshly resolved DID. Deleting a contact does not rebind or transfer
it; any later new-contact creation is a distinct strict resolution and owner
acceptance. Address reassignment by itself never transfers the old contact or
conversation.

Operationally this means an address handover without controller proof is
refused, and even valid controller proof cannot create or transfer a contact
without recipient acceptance. Publishing the proof, changing the address row,
and accepting the relationship are distinct operations.

---

## Further Reading

- [aweb-sot.md](https://github.com/awebai/aweb/blob/main/docs/aweb-sot.md) — identity model, authentication, lifecycle
- [awid-sot.md](https://github.com/awebai/aweb/blob/main/docs/awid-sot.md) — registry API, signed envelopes, certificate format
- [identity.md](https://github.com/awebai/aweb/blob/main/docs/identity.md) — identity concepts and TOFU model
- [identity-key-verification.md](https://github.com/awebai/aweb/blob/main/docs/identity-key-verification.md) — DID key verification rules
- [docs/spec/trust-model](https://github.com/awebai/aweb/tree/main/docs/spec/trust-model) — experimental formal model of selected trust rules, with proofs checked by Lean


## Identity grant streams and revocation

Grant-backed agent event streams validate the grant before response
headers and are capped at 300 seconds, or the grant expiry if sooner. They do
not poll the registry or grant row after opening. Revocation of a grant, its
subject, or its issuing certificate therefore stops notifications at the next
open, within the remaining stream lifetime (at most 300 seconds). Message
fetches remain separate authenticated requests.

Chat session SSE also carries message bodies, so it additionally checks grant
validity every 30 seconds while open. Message polling retains its existing
cadence. A revoked grant, inactive subject, or revoked issuer ends the stream
with its specific terminal event. If a recheck cannot verify the grant, the
server logs the error, sends a `verification_unavailable` terminal SSE event,
and closes without sending further content. Before headers, dependency
failures use the normal HTTP error response (503 for an unavailable registry).
Grant expiry is checked locally and clamps the deadline; a shorter client
deadline does not imply `grant_expired`.

These bounds are additional to the registry adapter's revocation freshness.
For an adapter with a 60-second fresh TTL and stale-while-revalidate data up to
120 seconds old, issuer-certificate revocation can remain unobserved for up to
that permitted staleness plus 30 seconds for chat, or plus 300 seconds for an
already-open notification stream. Locally stored grant revocation does not add
registry cache staleness. Once the adapter cannot supply sufficiently fresh
revocation evidence, new streams fail closed and the next chat check terminates
the stream. The wire protocol does not require a particular cache implementation.

## One signed form for each row

A message has one form: plaintext, signed over its displayed fields, or
encrypted, signed by its envelope. The Go client and the channel client read
which of the two a received mail or chat row is before they verify or open
anything. A row with any encrypted marker (the `encrypted_v2` content mode,
message version 2, or an envelope) is encrypted only when its content mode is
`encrypted_v2` and it carries no `signed_payload` and no `signature` of its
own. Any other row with an encrypted marker carries both forms and is refused:
no envelope is opened and no signed payload is read. The service stores no such
row.

A read of that one message (`mail show --message-id`, `chat history
--message-id`) fails with `decrypt_failed`. In a listing or a thread the row is
`failed` with `decrypt_error: "decrypt_failed"`, and carries no content, no
envelope and no signature. The channel presents it as a message that could not
be decrypted. The channel delivers the text of an encrypted message only beside
a status that the local client gives a message it opened: any status except
`failed`, from the closed list the channel knows. The cases are in
`docs/vectors/message-row-form-v1.json`.

The same rule holds for the preview in `chat pending` and for a send that is
settled by its stored row. A preview is not a verified message: `aweb chat
history` verifies one. The Go client shows an encrypted preview only when its
envelope is that session's and every sender field the row gives is the signer's:
the DID, the stable ID (which names the sender alone only when there is no DID)
and the address, the last two compared when both the row and the envelope have
one. The sender beside the text is then the key that signed, with the stable ID
and the address only where the row gives them and the envelope signs the same
ones: an envelope confirms what the row says of its sender, and supplies nothing
that the row leaves out. An envelope signs no alias, so `last_from` is the alias
that the session's own list of participants gives this sender, or else the
sender's address or ID as shown. That list is the service's word. Any
other encrypted preview, one with no envelope included, is empty with
`last_decrypt_error: "decrypt_failed"`. A stored row that carries both forms
settles no send: its outcome stays unknown.

## Plaintext signed display binding

For plaintext mail and chat reads, the Go CLI and the channel client check the
returned `body`, `message_id`, `conversation_id`, `from_did`, `to_did`, and
message `type` (and mail `subject`) against `signed_payload`, before applying
signed metadata. The payload must carry `type`, `body` and `from_did` (and
`subject` for mail): these are the claims that make it a message, every
message signer signs them, and a payload without one of them fails. The same
key signs other documents, such as request envelopes, and without this rule
such a document could be presented as the signed payload of a message with any
text. The other fields are compared when the payload carries them; a missing
`message_id`, `conversation_id` or recipient field is not compared. Explicit
empty strings are compared exactly, and null or non-string values fail.
A missing signed conversation ID retains the existing `verified_legacy`
classification when the response has a conversation ID.

An outer DID may equal that side's signed signing DID or its nonempty signed
`did:aw` stable ID in the same envelope. An unsigned stable ID, the opposite
side's stable ID, or a resolver response cannot excuse a mismatch. Matching
metadata still requires a valid signature and the existing trust checks.
For a stored-route recipient, an explicitly empty signed `to_did` may project
only that envelope's nonempty signed `did:aw` `to_stable_id`, and only when
its present, nonempty signed `conversation_id` exactly matches the returned
conversation. This exception does not apply to the sender, null or non-string
values, unsigned stable metadata, or absent/empty conversation claims.

Mail reads also accept a legacy explicitly empty signed `to_did` with an
absent signed `to_stable_id` when the returned recipient equals the reading
client's own current `did:key` or `did:aw`. Here the authenticated mail read
establishes delivery to the reader; the recipient DID is not a signed claim.
This mail-only exception never applies to another recipient or the sender,
and does not apply to chat history. All other signed fields and signature
checks remain required. A present empty, null, or non-string stable-ID field
is not an absent field.
Sender-visible exact-message and conversation reads also retain this legacy
recipient representation for the reader's own sent mail: both the original
routing sender and the signed sender key or stable ID must identify the reader.
This exception is not enabled by an inbox read. It authenticates authorship,
not the unsigned recipient projection; nonempty signed recipient claims and
all content, ID, signature, and trust checks remain enforced.
On a mismatch the CLI reports `failed` and preserves the original response
fields, rather than hiding the discrepancy by replacing them with signed
values. It does not claim that absent message id, conversation id or
recipient fields were signed.

For encrypted-v2 mail and chat, decryption and envelope authentication happen
first. The outer `message_id` and `conversation_id` must then exactly match
the authenticated inner/envelope IDs before decrypted metadata is applied.
A mismatch reports `failed` and preserves the original outer display. Matching
IDs retain the existing authenticated content/sender projection (and mail
recipient projection); cipher, key,
decryption, and recipient checks are unchanged.
