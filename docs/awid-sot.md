# awid — Source of Truth

Status: **canonical normative contract for shipped AWID identity, certificate,
and trust behavior**.

This is the canonical contract for **awid**, the public identity registry for
DIDs, namespaces, addresses, teams, and certificate issuance records.

> **Mechanical inventory contract:** the current application-table inventory
> below is checked against the complete ordered component migration chain.
> Endpoint blocks in this document are selected normative protocol surfaces,
> not an exhaustive OpenAPI
> listing; live route source/OpenAPI remains the mechanical endpoint inventory.
> This distinction does not weaken the normative identity, certificate,
> signature, revocation, or authority rules in this contract.

aweb (the coordination server that depends on awid) is described in
[`aweb-sot.md`](aweb-sot.md). The canonical product vocabulary and invariants
for namespaces, addresses, local/global identities, teams, member names, and the
three verbs live in [`identity.md`](identity.md). The supporting SOT for the
shipped route-level global/local messaging contract and legacy reachability
cleanup path is [`global-local-identity-routing.md`](global-local-identity-routing.md).
Hosted deployment details live with the hosted deployment codebase, not in this
SOT.

---

## Principles

1. **awid is a public identity registry.** It stores public data:
   DIDs, namespaces, addresses, team public keys, certificate records.
   It never holds private keys or signs on behalf of anyone.
2. **Teams are named groups within namespaces.** A team has a name,
   display name, and public key. awid stores these and the certificate
   issuance log.
3. **Certificates are signed externally and self-contained.** The team
   controller (CLI for BYOD, hosted deployment for managed namespaces)
   signs certificates. The agent carries the cert and presents it to any
   service that needs to verify team membership. awid optionally publishes
   the cert blob for cross-machine fetch and recovery, but membership
   proof comes from the presented cert + signature against the team's
   stored public key + non-revocation — NOT from row existence in awid's
   `team_certificates` table.
4. **Revocation is registry state.** Revoking a certificate sets
   `revoked_at` on the certificate record. Services check revocation as part of
   certificate verification. Public address resolution does not use a team
   certificate and does not infer delivery authorization from membership.
   Active membership is not determined by an awid member row; it is determined
   by a valid presented certificate that has not been revoked.
5. **Identity and address are separate facts, separately authorized.**
   `register_did` binds `did_aw ↔ did_key` and is authorized by the
   identity holder alone. Delivery routing for first contact is not an
   identity-level property: it comes from a concrete address route
   (`domain/name`) authorized by the namespace/address route authority.
   Binding a `did_aw` to a `(domain, name)` address is a second operation
   authorized by the namespace controller. A `did_aw` must already be
   registered before any address can be bound to it. See
   [Identity operations](#identity-operations).

---

## Authentication

awid write operations are authenticated by an Ed25519 signature over a
**canonical JSON envelope of explicit structured fields** rather than over
the request body bytes. Each operation has its own envelope shape.

Every signed write includes `operation` and `timestamp` plus the fields needed
to bind that operation. Namespace/team/address controller operations include
`domain`; DID registration and rotation instead sign the canonical identity-log
entry keyed by `did_aw`. A controller operation's timestamp is ISO 8601 UTC and
is enforced to ±300 seconds of server clock.

The operation discriminator prevents a signature for one operation from being
reused as another operation. The timestamp bounds replay exposure but does not
make an envelope nonce-based or replay-proof: an identical request can be
replayed within the accepted window. Idempotent/conflict behavior at each write
path determines whether such a retry changes state.

A namespace or team controller's write is decided by the key current when it is
written: the registry compares the signer with the locked namespace or team row
in the transaction that writes. A request still in flight when its key is
rotated out changes nothing.

The signing key is the operation's authority: a parent, namespace, or team
controller for controller-scoped writes, and the identity's current signing key
for identity-scoped writes. The request carries:

```
Authorization: DIDKey <did:key:z6Mk...> <base64-signature>
```

Three controller roles exist, each with its own scope:

- **Parent controller key** (`*.aweb.ai`): managed by the hosted deployment,
  signs namespace registrations under managed domains, and may also be the
  registered namespace controller for those hosted children
- **Namespace controller key**: signs namespace operations and team
  creation under a specific namespace; held by the namespace owner (BYOD)
  or by the hosted deployment (managed). A hosted child may reuse its parent
  controller key rather than introducing a distinct child key.
- **Team controller key**: signs team-scoped operations including
  certificate issuance, certificate revocation, and team visibility toggle;
  held by the team controller (BYOD) or by the hosted deployment (managed).
  The namespace controller authorizes replacement of a team's public key.

This is the **awid pattern**, distinct from the legacy aweb compact pattern
(`{team_id, timestamp, body_sha256}`), the request-bound aweb team-auth
envelope (`docs/team-auth-envelope-v2.md`), and the hosted deployment pattern
(`{body_sha256, method, path, timestamp}`). The patterns are not
interchangeable; see the per-endpoint signed payload examples below for each
operation's exact envelope shape.

Public identity and namespace read endpoints (`GET /v1/namespaces/{domain}`,
`GET /v1/did/{did_aw}/key`, etc.) are rate-limited and do not require
signatures. Team reads follow team visibility: public teams are anonymous;
private-team metadata, enumeration, certificate history, member lookup, and
revocations require a signed read (below) by the team key or an unrevoked
member key, or the trusted same-operator service credential described below. The per-certificate
`/certificates/{certificate_id}/status` read is the narrow anonymous exception,
including for private teams; it exposes only the four facts documented below.
The team-server record and the team-key act reads are likewise anonymous,
each with one identical 404, as documented below. Identity-private
reads have their separately documented authentication requirements.

### Signed team reads

A signed team read takes one of two forms. Both identify the reader's
did:key; the route then applies its own rule, the same for both forms: a
private team's metadata, enumeration, certificate list, member lookup and
revocations admit the team key or an unrevoked member key; the certificate-blob
fetch (`GET .../certificates/{certificate_id}`) admits only that certificate's
member key.

- **Covering read.** The covering-v2 envelope of
  [awid-controller-requests.md](awid-controller-requests.md) with operation
  `read_team` and claims `domain` and, for a route under one team, `name`
  (the team list, `GET /v1/namespaces/{domain}/teams`, carries `domain`
  only). The read of a name's holders
  ([Addresses](#addresses)) uses the same envelope with operation
  `read_addresses` and claims `domain` and `name`, from the namespace
  controller only. It binds this registry's origin (`aud`), `GET`, the raw path with its
  query, and the empty body's `body_sha256`, so a captured read cannot be
  replayed at another route, with another query, or at another registry. It is
  sent with `X-AWEB-Signed-Payload`, `X-AWEB-Timestamp` and
  `Authorization: DIDKey <did:key> <signature>`.
- **Path signature.** The signature over `{timestamp}\n{method}\n{path}`, where
  `path` excludes the query string, with `X-AWEB-Timestamp` and the same
  `Authorization` header. It binds neither the query nor the registry. It is
  accepted while clients move to the covering read, counted as
  `awid_path_signed_read_accepted`, and removed once measured unused.

A request carrying `X-AWEB-Signed-Payload` is verified only as a covering
read. A supplied proof that does not verify is refused (401), never treated as
an anonymous read.

An AWID service used by aweb must configure the same high-entropy
`AWID_SERVICE_TOKEN` as the aweb server (standalone AWID deployments that do not
serve aweb may omit it). The aweb RegistryClient sends that bearer
secret in `X-AWID-Service-Token` only to its exact configured home registry;
it never forwards the credential to a DNS-discovered external registry. AWID
uses constant-time comparison. A matching credential is a confidential
same-operator read capability: it may read and enumerate private-team metadata,
certificate history, member references, and revocations so the aweb server can
verify and reconcile memberships without holding every member key. It also
exempts all 18 registry GET read buckets from public-IP rate limits: DID key,
addresses, head, full and log; namespace get/list; address get/list/holders; A2A
publication get; team get/list and member lookup; certificate list/fetch/status;
and revocations. The exemption does not change identity-private or certificate-blob
authentication. The same credential also exempts exactly six provisioning
write buckets from public-IP rate limits: `did_register` (POST `/v1/did`),
`namespace_register` (POST `/v1/namespaces`), `did_encryption_key_publish`
(POST `/v1/did/{did_aw}/encryption-key`), `team_create`
(POST `/v1/namespaces/{domain}/teams`), `certificate_register`
(POST `/v1/namespaces/{domain}/teams/{name}/certificates`), and
`address_register` (POST `/v1/namespaces/{domain}/addresses`). DID proofs,
namespace controller signatures and DNS or parent authorization, and
identity-signed encryption-key assertions remain required. Team creation and
address binding retain namespace-controller authority; certificate registration
retains team-controller authorization, member/address binding checks and
verification of any supplied signed certificate blob. The credential also
exempts three controller-signed team writes: `team_update`
(POST `/v1/namespaces/{domain}/teams/{name}/visibility`), `team_delete`
(DELETE `/v1/namespaces/{domain}/teams/{name}`) and `certificate_revoke`
(POST `/v1/namespaces/{domain}/teams/{name}/certificates/revoke`). Visibility
changes and revocation retain team-controller authorization; deletion retains
namespace-controller authorization and its refusal while active certificates
remain. Signed team-server record publication (PUT
`/v1/namespaces/{domain}/teams/{name}/server`) is also exempt from its
`team_server_publish` bucket; the current team-key signature remains required.
The same credential also exempts the IP limit on these operations:

| Method | Route | Bucket |
| --- | --- | --- |
| PUT | `/v1/did/{did_aw}` | `did_update` |
| POST | `/v1/namespaces/{domain}/reverify` | `namespace_reverify` |
| PATCH | `/v1/namespaces/{domain}` | `namespace_update` |
| PUT | `/v1/namespaces/{domain}` | `namespace_rotate` |
| POST | `/v1/namespaces/{domain}/rotate` | `namespace_rotate` |
| DELETE | `/v1/namespaces/{domain}` | `namespace_delete` |
| POST | `/v1/namespaces/{domain}/addresses/claims` | `address_atomic_claim` |
| PUT | `/v1/namespaces/{domain}/addresses/{name}` | `address_update` |
| DELETE | `/v1/namespaces/{domain}/addresses/{name}` | `address_delete` |
| POST | `/v1/namespaces/{domain}/addresses/{name}/reassign` | `address_reassign` |
| POST | `/v1/a2a/delegations` | `a2a_delegation_publish` |
| POST | `/v1/a2a/publications` | `a2a_publication_publish` |
| POST | `/v1/namespaces/{domain}/teams/{name}/rotate` | `team_rotate` |
| POST | `/v1/id-certificates/status` | `id_certificate_status` (IP only) |

Their existing proofs, controller authorization, validation and responses are
unchanged. ID-status reads are public and spend only the source-IP budget;
there is no signed caller-key budget.
Every registry route with an IP limiter accepts this rate-only exemption.
Missing, wrong or unconfigured service credentials retain the public budgets.
It never authorizes a write, and must not be shared with
clients or sent to a discovered external registry. Missing credentials use the
normal visibility and public-IP rules. A wrong presented credential grants no
private read access, uses those limits, and emits the stable
`awid_service_credential_rejected` telemetry event without logging the secret.
An unconfigured deployment accepts no token and keeps the public-IP limits.

**What a signed write counts against.** A write counts against whoever signed
it once the registry has verified that signer's authority, and not against the
address it came from: a company behind one address has one address but many
teams and identities. Until then, and if the check fails, it counts against
the address, whose limit also refuses it before the check. A verified write
refused for its content is still the signer's. A signer past its own limit is
answered 429, nothing is written, and the refusal counts against the address.

| Signer | Operations | Per hour |
| --- | --- | --- |
| The team | `certificate_register`, `certificate_revoke` | 1000 |
| | `team_update` | 300 |
| | `team_server_publish` | 30 |
| The namespace | `address_register`, `address_update`, `address_delete`, `address_reassign`, `address_atomic_claim`, `address_holders` | 1000 |
| | `team_create`, `team_delete` | 300 |
| | `team_rotate`, `namespace_update`, `namespace_rotate` | 30 |
| | `namespace_delete` | 10 |
| The identity | `did_update`, `did_encryption_key_publish` | 30 |
| The issuing identity | `id_certificate_register` | 300 |
| The revoking identity or namespace | `id_certificate_revoke` | 300 |

By address, a verified signer's operations allow 300 an hour and
`certificate_revoke` 1000.

These always count against the address: DID registration and namespace
registration (10 an hour each), because anybody can make keys and the registry
holds no signer for them yet; an ID certificate issued by a namespace, whose
limit would otherwise be shared by everyone enrolling under that domain;
`namespace_reverify`, which is unsigned; A2A publications; and a repeat of an
ID certificate or team-server record the registry already holds, or another
assertion for an encryption key it already holds, because somebody other than
its signer can send one.

Each exempted request increments a process-local counter for its fixed bucket
name. AWID emits `event=awid_service_exempt metric=awid_service_exempt
value=<count> bucket=<name>` at counts 1, 2, 4, 8 and subsequent powers of two,
providing positive evidence that the shared credential matches without logging
every request. Values are cumulative per bucket for that application process
and reset on restart; they are not per-event increments or a cross-worker total.
The event contains no credential, client IP or identity.

### Rate limits for a company behind one address

Public reads count against the address they come from, and an office has one.
`AWID_RATE_LIMITS` sets a deployment's own limits by name, as comma-separated
`name=requests` pairs. Each replaces how many requests that limit allows in its
window; the window, a minute for reads and an hour for writes, stays. An unknown
name, a name set twice or a number below 1 prevents startup.

With nothing set, the reads of fifty people behind one address are served, all
adding a machine, starting an agent and reading mail in the same minute. Each
of these reads allows, a minute:

| Read | Requests |
| --- | --- |
| `certificate_status` | 1200 |
| `id_certificate_status`, `certificate_fetch`, `certificate_list`, `team_get`, `team_server_get`, `revocation_list`, `did_key`, `address_get` | 600 |
| `did_log` | 300 |

The limits still apply, so an unauthenticated caller at that address is refused
past them.

DID registration is built in at 10 an hour, for a registry that strangers use.
Each person and each computer that joins registers one, so an install on your
own servers sets 200 (`server/docker-compose.own.yml`). `AWID_RATE_LIMITS` in
its `.env` replaces that value: name `did_register` there too.

### Client IP rate attribution

AWID uses the socket peer for public rate-limit keys by default. To enable
forwarded client attribution, configure both `AWEB_CF_EDGE_CIDRS` and
`AWEB_TRUSTED_PROXY_CIDRS`. Each accepts a JSON array of CIDR strings, or a
comma- or pipe-separated list. Both lists must be nonempty and every entry
valid; an invalid entry invalidates the whole list. Empty or invalid settings
retain the socket-peer key.

Forwarded headers are trusted only from the configured trusted proxy range.
The rightmost entry across all `X-Forwarded-For` field lines must be in a
configured CF edge range. AWID then walks right to left past trusted proxy and
CF hops to the client. A malformed chain or a chain containing only trusted
hops uses the socket peer. `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` and
the retired `AWEB_TRUST_PROXY_HEADERS` setting do not select a rate key.

On Render, the configured proxy range includes our first-party private
services. These callers are trusted by assumption and may choose their rate
attribution, including by fabricating an entire CF-looking chain. CF suffix
membership is not independent ingress authentication. This model requires the
private network to be restricted to the operator's services; an operator with
untrusted private callers needs a different ingress trust boundary. The ASGI
host must preserve the socket peer: keep Uvicorn's `FORWARDED_ALLOW_IPS` at its
loopback default rather than adding private ranges or `*`. The one exception
is `*` where the only way in from the internet is a proxy that replaces
`X-Forwarded-For`, and only the operator's own services can reach the registry
directly, as in `server/docker-compose.own.yml`.

This selects rate-limit buckets only. Service-token exemptions and route
authentication and write authority are unchanged. The Cloud resolver remains
separate because its optional peer gate and tolerant CIDR parsing differ.

---

## Namespaces

DNS-verified organizational domains. `acme.com`, `juanre.aweb.ai`.
The exact-match reserved namespace `local` is also allowed for local
development/bootstrap without DNS verification; after creation it behaves
like any other namespace.

```
POST   /v1/namespaces                  Create (controller auth)
GET    /v1/namespaces/{domain}          Read (public)
PUT    /v1/namespaces/{domain}          Replace controller key (new-key proof)
DELETE /v1/namespaces/{domain}          Delete (controller auth)
```

The identity-tree contract adds a continuity-preserving
[`POST /v1/namespaces/{domain}/rotate`](id-certificates.md#continuity-preserving-namespace-rotation-new-operation),
with previous- and new-key proofs. This is new work; the released PUT remains
key-loss recovery. Its epoch and pre-upgrade first-registration rules are fixed
in that contract.

PUT recovery requires proof of the new controller key plus DNS evidence for
that key or valid parent-controller authorization. `AWID_SKIP_DNS_VERIFY=1`
can bootstrap a first namespace registration; it never substitutes for either
recovery proof when replacing an existing controller.

AWID keeps each domain's root-key history in `id_namespace_epochs`. Every
epoch was proven by exact `_awid.<domain>` DNS or verified parent authorization
on an explicit act. The first
registration, re-registration after deletion, and an exact-DNS PUT to a key
other than the open epoch's each open a `replaced` epoch; an exact-DNS PUT of
the open epoch's key changes no epoch. A namespace registered before this
history existed gets epoch 1 when its stored controller repeats its
authenticated POST with exact DNS for that same key or verified parent
authorization for that child, rechecked under the namespace row lock while the
domain has no epoch at all. Verified parent authorization also establishes a
replaced child epoch on PUT recovery. Inherited DNS alone, failed or skipped
DNS and reverify never open, replace or retire an epoch; reverify still updates
the stored controller from exact DNS.
Deletion retires the open epoch, and sequences never reset. A controller key
outside the prime-order Ed25519 subgroup (small- or mixed-order) never opens an
epoch, even with exact DNS: the namespace write itself keeps its released
contract, but the identity tree has no root until a strict key is proven.

`POST /v1/namespaces/{domain}/rotate` takes exactly `{domain, operation,
from_seq, previous_did_key, new_did_key}` (`operation` is
`rotate_namespace_controller`, `domain` the canonical path domain,
`from_seq` a positive integer, two different strict did:keys). The previous
key signs the covering-v2 request in `Authorization` and the new key signs
the same payload in `X-AWEB-New-Key-Authorization`; there is no legacy form.
Exact DNS for `new_did_key` is looked up before the transaction. Under the
namespace row lock AWID rechecks the request timestamp and requires the
open epoch to be `from_seq` with key `previous_did_key`. It then stores the
new controller, retires that epoch and opens its `rotated` successor at the
same witness time, so registrations under the previous key stay valid.
Refusals use `detail.code`: 400 `invalid_shape`; 401 `invalid_signature` for
a missing, wrong-role or legacy proof or a stale timestamp; 409
`head_conflict` when the open epoch is not the named one (a replay or a stale
key); 503 `evidence_unavailable` when exact DNS does not prove the new key.
It shares the `namespace_rotate` rate-limit bucket with the PUT.

Two-key rotation carries only direct delegations bound to the previous key.
New-key-only recovery and deletion withdraw outgoing delegation witnesses,
retaining child data. Each approved child is explicitly restored by
registration signed by the child and the new parent; see
[id-certificates.md](id-certificates.md#namespace-continuity-and-replacement).
This does not revoke team credentials or every stored-controller registry write.

### Public organisation record

The selected registry publishes the organisation's signed, applied record for
its DNS-backed namespace. Anyone can read and verify it without access to the
definition repository. The record carries identifiers, never display names or
addresses. It lists the teams in the applied definition, with each team's
declared machines, its permanent agents' configuration and its operations. It
carries no membership and no people: who is in each team, people and agents,
is held only by the registry, through team keys and team-signed certificates.
Declaring a permanent agent in the record does not admit it, and an agent's
configured owner is a reference in that configuration, not a statement that
the owner is a member. Started agents stay out of the definition and record
even when they hold a team certificate. Record size follows definition size.

The namespace controller signs the organisation record under the current
namespace authority. Hosted and self-hosted organisations use the same record
and verification rule. The verifier selects the registry through existing
issuer selection, obtains the current record over its authenticated channel,
and checks the namespace, issuer and controller signature. A cached signed
copy alone does not establish that it is still the current applied record.

`aw org create` establishes the initial public state. `aw org apply`, run by
an admin or an automation authorised by the admin team, applies the reviewed
definition with the existing controller and team authorities. The definition
is read either from a Git commit or from a file outside Git; both receive the
same checks and signature. The registry makes the signed record and its
`definition_commit` visible together, only once the authorised change is
applied. A merged file, incomplete apply or unauthorised request cannot advance
the record. The signed applied record, not a Git commit, is the evidence that
the configuration exists.
The record establishes signed configuration only. A reader that relies on
membership, including a configured owner's current membership, verifies it
separately from the matching certificates and current invalidation evidence
under the applicable membership contract.

#### Organisation record wire

Fresh founding uses the additive `organisation_record_create_only: true` field
beside `organisation_record` in the covering controller-signed namespace PATCH.
The registry checks and writes under the same namespace row lock, refusing any
already-published record with HTTP 409 `organisation_already_founded`, including
an identical replay. A caller reconciles a lost answer by verifying the current
original record; it never retries through a replacing PATCH. The flag without a
record is invalid. Registries predating this closed-field extension refuse the
unknown field; there is no replacing fallback. Ordinary authorised apply omits
the flag and retains its existing update behavior.

The existing public `GET /v1/namespaces/{domain}` includes
`organisation_record` when a record is published. Its value is exactly
`{"record": {...}, "signature": "..."}`. Absence of the member means no
record is published. Reject duplicate JSON member names and unknown fields
in either object or its nested objects.

| Record field | Value |
|---|---|
| `v` | Integer `1` |
| `domain` | Exact canonical DNS namespace |
| `issuer` | Canonical origin of the selected registry |
| `definition_commit` | Full lowercase Git object ID (40 or 64 hex digits) of the commit the applied definition was read from, or `null` when the record has no Git provenance: the initial record that `aw org create` publishes, or a definition applied from a file outside Git |
| `every_agent_answers_to_a_person` | Boolean giving the applied configuration. The definition defaults to `true`. Registry validation does not depend on its value. |
| `admin_team_id` | Canonical `name:domain` ID of a team in `teams` |
| `teams` | Array of objects containing exactly `team_id`, `machine_ids`, `permanent_agents` and `operations` |

Each `team_id` is canonical and in the record's namespace. Machine IDs are
opaque declaration identifiers matching `[a-z0-9][a-z0-9_-]{0,127}`. Include
only machine IDs declared for that team in the applied definition. Each
permanent agent is an object containing its `did_aw` and, when configured, its
`owner_did_aw`, a canonical `did:aw`. The record does not check the owner
against anything else in it: whether the owner is a member is a registry fact.
Each array has unique IDs, using `team_id` for teams and `did_aw` for
permanent agents. Array order is retained in the signed bytes.

The admin team's membership is held by the registry: organisation creation
places the creator in it. The record names the admin team but cannot show its
members, so an admin team with no declared permanent agents is well formed.
`aw org check`, `plan` and `apply` enforce the configured person rule from the
definition, and the service's creation lanes enforce the applied rule.

The record names the commit, never the repository. A Git object ID is a
digest of its content, so `definition_commit` authenticates the definition
wherever it is fetched from, provided the reader resolves objects without
replace refs or grafts. A reader MUST read with `--no-replace-objects` (or
the equivalent), or a crafted clone can show another tree under the same
commit ID. The location is supplied by the reader's own means, and the
record never vouches for it:

| Reader | Where the location comes from today |
|---|---|
| An admin, or anyone working in a clone | The clone the command runs in |
| A member who joins a team | Nowhere. `aweb team join` writes a fresh `aweb-org.yaml` from the team's name (cli/go/aweb/cmd/aweb/join_start.go:31-66, internal/orgcreate/orgcreate.go:460-467), with no remote and no history, so the member reads only the registry record until it is given a clone |
| A machine a hosting service provisions | The hosting service supplies it by its own means |
| A self-hosted organisation | Its own tooling |

The location needs no signature. Whatever supplies it, the reader checks out
exactly `definition_commit`, never a branch's latest state, and refuses when
the commit is absent: it neither falls back to another commit nor runs
without a definition. A wrong location therefore fails closed.
framework/lib/org-automations.mjs:33-46 is that reader: it requires a full
commit ID, fetches once when the commit is missing, and refuses
`E_ORG_APPLIED_UNAVAILABLE` when the commit, its `aweb-org.yaml`, or the
organisation it names does not match.

When `definition_commit` is `null`, there is no definition to fetch. The
registry's record is the effective organisation for what the record holds,
and every reader that needs the file refuses: `aweb org` reads of the applied
definition (`definition_commit_unavailable`, cli/go/aweb/cmd/aweb/org_applied.go:60-62),
permanent agents (`permanent_definition_unavailable`, permanent_run.go:131-133)
and automations (org-automations.mjs:34). Permanent agents and automations
therefore do not run for an organisation whose record has no commit.

`definition_commit` pins the definition file only. What that file names keeps
its own rule in framework/docs/workspaces.md: a member repository runs at its
latest default-branch state, and a package at the commit its lock records.

`operations` contains the operation names assigned to that team in the
applied definition. The array is empty when the team has no explicit
assignments. Names have lowercase ASCII segments separated by dots, each
matching `[a-z][a-z0-9_]*`. An operation can appear once across all teams.
An operation absent from every array belongs to the admin team.

The controller uses strict Ed25519 over the ASCII string
`aweb.organisation-record/1`, one LF and the UTF-8 canonical JSON of
`record` (sorted keys, compact separators). The 64-byte signature uses
canonical unpadded base64url. Verify it under independently established
current namespace controller authority. The response must come from the
selected origin and name that origin in `issuer`. The namespace response
must agree with that controller.

Publish via the existing `PATCH /v1/namespaces/{domain}` with
`organisation_record` set to that exact signed value. The current controller
also signs the existing covering v2 `update_namespace` request with its
existing authorization-header encoding. Its body
digest covers the entire update, including the signed record. The registry
checks both signatures and current authority for the write and publishes
the record in the namespace update transaction. Record-bearing writes
require the covering proof. Leaving `organisation_record` out preserves the
record. Leaving `default_delivery_origin` out preserves the origin. When
present, `default_delivery_origin` has its existing body and signed-claim
rules, including `null` to clear it. Origin-only writes keep their existing
format.

## Addresses

Identity handles within namespaces. `acme.com/alice`.

```
POST   /v1/namespaces/{domain}/addresses          Create (controller auth)
GET    /v1/namespaces/{domain}/addresses           List (public, paginated; persons left out)
POST   /v1/namespaces/{domain}/addresses/occupancy Which name keys are held (public)
GET    /v1/namespaces/{domain}/addresses/{name}    Read global address handle (public resolver)
PUT    /v1/namespaces/{domain}/addresses/{name}    Compatibility no-op for legacy metadata fields (controller auth)
DELETE /v1/namespaces/{domain}/addresses/{name}    Delete (controller auth)
```

**Persons are not listed.** The anonymous list leaves out every address
whose `did_aw` is a registered human ID (`id_identities.kind = 'human'`). A
person's address is theirs to share: resolving an exact name someone was given
is sharing and stays public, while enumerating the namespace would publish it.
The namespace controller can read who holds a name, persons included:
`GET /v1/namespaces/{domain}/addresses/{name}/holders`, with a covering-v2
envelope only (operation `read_addresses`, claims `domain` and `name`), from
the namespace controller only (401 unsigned, 403 from anyone else). It answers
`{"addresses": [...]}`: every address that is not deleted whose `name_key`
equals the name's key. An issuer asks it before proposing a name
([A person's address at issuance](id-certificates.md#a-persons-address-at-issuance)).
An owner's complete listing is not part of the contract.

**Address-read absence compatibility.** A missing address answers HTTP 404
with `{"detail":{"code":"address_not_found","message":"Address not found"}}`.
SDK readers also accept the exact released bodies `{"detail":"Address not found"}`
and `{"detail":"Namespace not found"}`, only on the address endpoint. Generic/proxy
404s and failed key/log reads do not prove SDK address absence. Each legacy acceptance emits
`awid_legacy_address_not_found` with a cumulative per-process `count`.
Removal requires a supported registry-version floor that guarantees the coded
answer and measured zero legacy use across supported deployments, including
foreign registries; it is a separate reviewed compatibility change. No date or
local registry upgrade alone removes support.

**Missing-team revocation compatibility.** On the first revocations page
only, the exact released HTTP 404 body `{"detail":"Team not found"}` means
no such team; the SDK returns an empty set and the caller must independently
read the team key before authenticating. A generic/proxy 404, any other body,
or any later-page 404 is a failure, never an empty or partial revocation list.
Each accepted legacy answer emits `awid_legacy_team_not_found` with a cumulative
per-process `count`. Removal has the same supported-version, zero-observed-use
and separate-review requirements as the address compatibility above; a local
upgrade alone does not remove support.

**Creation precondition.** `POST /v1/namespaces/{domain}/addresses`
requires that the target `did_aw` is already registered at awid
(see [Identity operations](#identity-operations)). If
`did_aw_mappings` has no row for the given `did_aw`, awid returns
`409 { "detail": "did_aw must be registered before address
assignment" }`. The envelope carries `current_did_key` as an
expectation check; awid rejects the request if this value does not
match the current key on record. The key is NOT stored on the
address row — it is resolved at read time via JOIN on
`did_aw_mappings`, so rotation is a single update without a cascade.
This is Principle 5 enforced at the write path.

**Custody.** An address records `identity_custody`, `self` or
`hosted_custodial`: who holds the signing key of the identity it names. The
controller states it when it creates the address (an optional field of the
create request, covered by the controller's signature; absent means `self`),
the atomic claim states it as before, and every address read serves it. A
reader shows a verified sender whose resolved address says `hosted_custodial`
as `verified_custodial` ([trust model](trust-model.md#hosted-authority-and-custodial-identity)).
A key replacement makes a new `did:aw`, and the controller moves the address to
it with `address_reassign`, which carries the same optional field (absent
means `self`): that is how the value changes.

**Authorization.** The namespace controller is the sole authority
for addresses in its namespace. The identity holder's consent to hold
the address is out-of-band: for a BYOD self-namespace the controller
and identity holder are the same party; for a managed namespace the
consent is conveyed by the API-key exchange with the hosted operator
(a separate contract, not an awid concern); for cross-namespace
membership, the identity holder may refuse inbound messaging at the
transport layer if they disagree with the claim.

**Idempotency.** `POST /v1/namespaces/{domain}/addresses` is
idempotent on exact match. If a row with the same `(domain, name)`
already exists AND its `did_aw` equals the request `did_aw` AND its
(JOIN-resolved) `current_did_key` equals the request `current_did_key`,
awid returns `200` with the existing record — the caller need not
distinguish "created just now" from "re-registered by a retry." Any
of those three values differing returns `409` (real conflict; the
name is claimed by a different identity, or the key is stale). This
mirrors `register_did`'s same-key idempotency and is the mechanism
by which a caller can safely retry after a failure whose outcome is
ambiguous (e.g., cloud transaction commit failure after awid already
accepted the address).

**Removed reachability columns and request compatibility.**
`public_addresses` has no `reachability` or `visible_to_team_id` column, and
address responses carry neither. The create/update request models still accept the two old
field names so old clients do not fail parsing, but the service ignores them;
the `PUT` path performs no metadata mutation and returns the current public
address resolution.

**Address occupancy.** Each address stores `name_key`, its name's
`address_name_key` (`awid/src/awid/address_names.py`: `name.strip().lower()`),
computed in Python by the writer in the same INSERT. PostgreSQL's `lower()`
follows the collation provider and `btrim()` strips spaces only, so no SQL
expression is the same key. `POST …/addresses/occupancy` takes
`{"keys": [...]}`, 1 to 100 keys of 1 to 512 characters, and answers
`{"occupied": [...]}`, one boolean per key in request order. A key is occupied
when an address the list would show has a byte-equal `name_key`: several
addresses can share a key ("Maria-Alice" and "maria-alice"), and a deleted
address holds nothing. Names are still stored and resolved exactly as
registered. An unknown namespace is 404 and a malformed batch is 422; a caller
never reads either as free. Each key is one probe on
`(namespace_id, name_key) WHERE deleted_at IS NULL`, so the cost doesn't
depend on the namespace's size. Rate bucket `address_occupancy`, with the
trusted-service exemption. Alias suggestion in global scope asks it in
batches and stops at the first free names.

`GET /v1/namespaces/{domain}/addresses/{name}` is public. Legacy clients may
still send old authorization/timestamp/team-certificate headers, but the read
path does not inspect them or grant elevated visibility. Team certificates do
not grant special address-discovery authority. Abuse controls belong at rate
limiting, recipient-side delivery policy, and spam/blocklist layers after
identity/route resolution.

**Cross-registry consumption.** A receiving aweb service does not ask its home
registry to resolve an external sender held elsewhere. Its strict
external-address authority path selects a registry from the client-signed
sender address and `_awid.<domain>` DNS statement, then requires that registry's
exact namespace controller (or, under an inherited ancestor TXT, a child
controller witnessed by the parent-authorized delegation in
[`id-certificates.md` §2](id-certificates.md#2-certificate-and-exact-bytes)), address row, stable
`did:aw`, current `did:key`, identity log, and delivery origin to agree.
Inherited children that reuse the ancestor TXT key remain valid without a
delegation witness. Exact TXT authority is unchanged; delegation cannot override
an exact record. The authority statement records the child's own controller.
No AWID request field or federation wrapper may supply a registry URL. Absence
of an AWID DNS record selects the canonical public registry; malformed,
multiple, timed-out, or failed discovery does not fall back.

The receiving service may reuse one complete verified authority cohort for no
more than 60 seconds and then rereads DNS, namespace, address, key-or-log, and
origin. That is receiver cache policy, not an AWID revocation or freshness SLA.
A DNS controller or selected registry that continues serving an old but
cryptographically valid state can suppress an unseen transition indefinitely.
AWID supplies public evidence; the receiver's PostgreSQL checkpoints and
cohorts supply receiver-observed rollback/fork protection and shared
coordination.

## Identity operations

Identity at awid is a `did_aw ↔ did_key` binding. It carries no address,
handle, or delivery route. An identity can exist without ever being bound
to an address, and the same `did_aw` can subsequently hold zero, one, or
many addresses across one or many namespaces. Each address is its own
first-contact route and may inherit route origin from its namespace
`default_delivery_origin`.

```
POST   /v1/did                         register_did (identity auth)
POST   /v1/did/{did_aw}/rotate         rotate_key (identity auth)
GET    /v1/did/{did_aw}/key            Resolve current key (public)
GET    /v1/did/{did_aw}/full           Full info (identity auth)
GET    /v1/did/{did_aw}/log            Audit log (public)
GET    /v1/did/{did_aw}/addresses      List addresses (public)
```

Address binding is not an identity operation. It is an address
operation, authorized by the namespace controller, and lives under
`POST /v1/namespaces/{domain}/addresses` (see [Addresses](#addresses)).

### Why identity and address are split

Identity is "what key speaks for `did_aw`". Address is "which
`(domain, name)` handle `did_aw` holds". These are semantically
independent claims with different authority:

- The identity holder alone authorizes changes to their own key
  binding. No namespace controller can rotate someone else's identity
  key.
- The namespace controller alone authorizes who gets which address
  under their namespace. A `did_aw` cannot insert itself into a
  namespace it was not given.

Bundling the two into a single signed operation (as earlier versions
did) forced a cycle for managed addresses: the identity holder had to
sign over an address they did not yet own, and the namespace controller
had to accept an identity claim they had no authority over. The split
makes each operation authorizable by the one party that legitimately
holds authority, and makes the "identity must exist before address"
invariant structural rather than a runtime check.

### Canonical entry payload (shared by all identity ops)

Every identity operation — `register_did`, `rotate_key`, and any
future op — writes one log entry whose shape is identical. The
signed object is the **canonical entry payload** below; its bytes
are hashed into `entry_hash` and signed into `proof`.

```json
{
  "authorized_by":    "did:key:z6Mk...",
  "did_aw":           "did:aw:...",
  "new_did_key":      "did:key:z6Mk...",
  "operation":        "<register_did | rotate_key | ...>",
  "prev_entry_hash":  "<hex | null>",
  "previous_did_key": "<did:key | null>",
  "seq":              1,
  "state_hash":       "<hex>",
  "timestamp":        "ISO 8601 UTC"
}
```

Rules:

- Keys are sorted alphabetically. No whitespace. UTF-8.
- `entry_hash = sha256(canonical_entry_payload_bytes)`. Stored in
  `did_aw_log`; used as `prev_entry_hash` in the next entry.
- `proof = Ed25519.sign(authorized_by_private, canonical_entry_payload_bytes)`.
- `state_hash = sha256(canonical_json({"current_did_key": new_did_key, "did_aw": did_aw}))`.
  Identity-only; no address, server, or handle input.
- `state_hash` is **inside** the signed payload. This pins the
  canonicalization (every implementation must agree on the signer's
  bytes) and makes each entry a standalone self-proving artifact.
- The uniform shape is deliberate: a log entry is a state transition,
  and every transition has both a "from" (`previous_did_key`) and a
  "to" (`new_did_key`). `register_did` is the case where "from" is
  null; future ops (custody transfer, revoke, reinstate) slot into
  the same shape without adding parsers.
- The registry stores only entries a log verifier accepts, by the one check
  both use (`awid.identity_log_verify.verify_log_entry`). `timestamp` is RFC
  3339 with second precision and `Z` or a numeric offset, the signature is
  unpadded standard base64, hashes are lowercase hex, and no field carries
  surrounding whitespace. Anything else is refused with 422 before a write.

### `register_did`

Binds `did_aw ↔ did_key`. Idempotent for the same `(did_aw, new_did_key)`
pair; a different `new_did_key` for an existing `did_aw` is rejected
(clients must call `rotate_key`).

Entry-field values specific to this op:

- `operation`: `"register_did"`
- `new_did_key`: the key being bound
- `previous_did_key`: `null`
- `prev_entry_hash`: `null`
- `seq`: `1`
- `authorized_by`: equals `new_did_key` — the identity holder
  authorizes its own registration
- `proof` is signed by the private half of `new_did_key`
- `state_hash`: the canonical state of this `did_aw` and `new_did_key`. The
  registry checks the proof first (`401 invalid proof`), then refuses a
  signed `state_hash` other than that state with `400 state_hash mismatch`
  before writing anything, as `rotate_key` does

`awid.log.initial_registration_entry(did_key, timestamp=...)` builds these
entry fields; `log_entry_payload(**entry)` is the signed payload.
`RegistryClient.register_did_with_signer` signs it through a caller's signer
and returns the response below without any further signed read, so a key
held behind a signer is asked for this one signature only.

```
POST /v1/did
     Body: { <canonical entry payload fields>, "proof": "<base64>" }
     Response: { "registered": true, "did_aw": "...",
                 "current_did_key": "..." }
```

The state derivable from this entry is
`{"current_did_key": new_did_key, "did_aw": did_aw}`. No `server`,
`address`, `handle`, or delivery origin appears in the DID log entry;
addresses and address-route delivery origins are separate concerns maintained
under namespace/address route authority.

### `rotate_key`

Replaces the `did_key` for an existing `did_aw`. Same canonical
entry payload as above, with the rotate-specific field values:

- `operation`: `"rotate_key"`
- `new_did_key`: the replacement key
- `previous_did_key`: the retiring key
- `prev_entry_hash`: `entry_hash` of the previous log entry
- `seq`: previous entry's `seq + 1`
- `authorized_by`: equals `previous_did_key` — the retiring key
  signs its own replacement
- `proof` is signed by the private half of `previous_did_key`

After the rotation is appended to the log, `new_did_key` becomes the
`current_did_key` in `did_aw_mappings`.

Rotation is a single-row update of `did_aw_mappings.current_did_key`
plus one append to `did_aw_log`. It locks the mapping row before reading the
log head, so concurrent rotations and identity-tree registrations that select
this key serialize, and the appended entry's `created_at` is the post-lock
witness time of the new key epoch. There is no cascade to address rows:
`public_addresses` does not store the current key — address reads
resolve it via JOIN on `did_aw_mappings`. Any number of addresses
can be bound to a `did_aw` without affecting rotation cost or
introducing multi-row consistency concerns.

### Address bindings

Address bindings are listed at `GET /v1/did/{did_aw}/addresses`. They
are not created by identity operations. To bind an address, the
namespace controller calls `POST /v1/namespaces/{domain}/addresses`
(see [Addresses](#addresses)).

Invariant: awid returns `409 { "detail": "did_aw must be registered
before address assignment" }` on address creation if the referenced
`did_aw` has no row in `did_aw_mappings`. This is the mechanical
enforcement of Principle 5.

### Read endpoints

- `GET /v1/did/{did_aw}/key` — current `did_key`. Public. Used by aweb
  and other services for message-signature verification. It is not a
  delivery route lookup. Its `id_tree` field states the identity's
  identity-tree enrollment ([identity certificates](id-certificates.md)
  §5): `{"enrolled": true, "domain": "<domain fixed at first enrollment>"}`
  for every registered identity, revoked or root-replaced ones included, or
  `{"enrolled": false}`. It only locates status; it is not a verified
  identity or current authority. The key, log head, encryption key and
  enrollment are read in one read-only `REPEATABLE READ` snapshot. With no
  key mapping the answer stays 404 with its `detail`, and still carries a
  top-level `id_tree` from the identity tree, so an enrolled ID whose mapping
  is missing never reads as not enrolled. The client raises
  `DIDKeyNotFoundError` (a `RegistryError`) with the typed `id_tree`: an
  explicit not-enrolled, enrolled with its domain, or `None` (unknown) for a
  404 that does not state it; a malformed stated value rejects.
  `KeyResolution.id_tree` in the client is the same fact: an
  `IDTreeEnrollment`, or `None` (unknown) when the registry did not state it.
  The client parses it with the shared `awid.id_certificates.key_response_id_tree`;
  a malformed stated value rejects the resolution. `CachedRegistryClient`
  keeps it in the same cache entry under the same TTL, and never serves a
  cached resolution that does not state it: that one is fetched fresh, and if
  the fresh answer still lacks it, enrollment stays unknown.
- `GET /v1/did/{did_aw}/full` — full identity record. Identity auth (the
  DID holder).
- `GET /v1/did/{did_aw}/log` — append-only audit log of `register_did`
  and `rotate_key` entries. Public. The log never contains address
  entries; address history lives with each address record.
- `GET /v1/did/{did_aw}/addresses` — list of addresses currently
  bound to this `did_aw`. Public. Reflects the `public_addresses`
  table, not `did_aw_mappings`.

---

## Teams

A team is a named group within a namespace. It has a name, display name,
public key, and visibility (`public` or `private`). The `team_certificates`
log records certificates published to AWID; `active_only=true` lists published
rows where `revoked_at IS NULL`. Row existence is not the membership
authorization oracle: a verifier uses the presented controller-signed
certificate plus non-revocation. See the [ordered schema
contract](#awid-database-schema) for storage authority.

Independent apps using the anonymous per-certificate status read require a
published record: a missing record is an authentication refusal on that path.
This publication prerequisite does not change the existing token/history,
server or CLI authority model; it never makes a registry row a substitute for
a valid controller signature. Custom BYOT signers must publish certificates
for independent status-based verification.

### Endpoints

```
POST   /v1/namespaces/{domain}/teams
       Create team.
       Auth: namespace controller DIDKey signature.
       Body: { "name": "backend",
               "display_name": "Backend Team",
               "team_did_key": "did:key:z6Mk...",
               "visibility": "private" | "public" }
       The caller generates the team keypair and provides the public
       key. awid never sees the private key.
       The `create_team` signed claims include `domain`, `name` and
       `team_did_key`. For covering v2 the proof also covers the exact body.
       A proof missing the key claim is refused. AWID stores the controller's
       original signed bytes, signer and signature as the initial key act,
       in the same transaction as team creation.
       Response: { "team_id": "backend:acme.com", "domain": "acme.com",
                   "name": "backend", "display_name": "Backend Team",
                   "team_did_key": "did:key:z6Mk...",
                   "visibility": "private",
                   "created_at": "..." }

GET    /v1/namespaces/{domain}/teams
       List teams in namespace.
       Auth: none returns public teams only. A signed team read by a team
             key or unrevoked member key, or the trusted same-operator service
             credential, also returns private teams visible to that authority.
       Cursor values are validated before SQL: created_at is a timezone-aware
       timestamp and team_uuid is a UUID. Invalid decoded values return 422
       with instructions to restart without a cursor. Malformed cursor
       encoding remains 400. Valid UUID spellings and timestamp offsets are
       accepted and bound as typed values.
       Response: { "teams": [{ "name": "backend",
                   "display_name": "Backend Team",
                   "team_did_key": "did:key:z6Mk...",
                   "visibility": "private", ... }] }

GET    /v1/namespaces/{domain}/teams/{name}
       Get team details.
       Auth: none for a public team. A private team requires a signed team
             read by its team key or an unrevoked member key, or the trusted
             same-operator service credential. Services call this to get the team public key
             and visibility metadata for certificate verification.
       Response: { "team_id": "backend:acme.com", "domain": "acme.com",
                   "name": "backend", "display_name": "Backend Team",
                   "team_did_key": "did:key:z6Mk...",
                   "visibility": "private" | "public",
                   "created_at": "..." }

DELETE /v1/namespaces/{domain}/teams/{name}
       Delete team. Refused with 409 while any certificate is unrevoked.
       The team's revoked certificates are kept; see revocations.
       Auth: namespace controller DIDKey signature.

POST   /v1/namespaces/{domain}/teams/{name}/rotate
       Rotate team public key.
       Auth: namespace controller DIDKey signature.
       Both `expected_team_did_key` and `new_team_did_key` are required in
       the body and signed claims. The expected key identifies the key the
       caller prepared to replace. AWID compares it with the current key
       under the team row lock before applying any changes. A mismatch
       returns 409 `team_key_not_current` without changing team state.
       Body: { "expected_team_did_key": "did:key:z6Mk...",
               "new_team_did_key": "did:key:z6Mk...",
               "resigned_records": {                      (optional)
                 "team_server": { "record", "signature" } },
               "member_certificates": [{                  (optional)
                 "old_certificate_id": "uuid",
                 "certificate": "<base64 certificate under the NEW key>" }] }
       Note: invalidates ALL existing certificates (they were
       signed by the old key). Members need new certificates.
       member_certificates replaces, in the same transaction, each named
       active certificate: AWID revokes it and registers the given
       certificate, which must be signed by the new key for the same
       member, alias, did:aw, address and identity scope. An old
       certificate that is not active: 409 member_certificate_not_active;
       a certificate that does not hold: 422; either way nothing changes.
       Certificates not named are left as they are.
       resigned_records carries the team's stored aweb.team-server/1
       record re-signed with the NEW key
       ([Team-key rotation and the team-server record](#team-key-rotation-and-the-team-server-record)).
       A record that does not verify: 422. A missing, extra or changed
       record: 409 resigned_records_incomplete, and nothing changes. The
       body is streamed against AWID_ROTATE_MAX_BODY_BYTES (default 4 MiB,
       never configurable lower): 413 above it.
       AWID keeps the request's signed bytes, signer and signature as the
       team-key act, in the same transaction, also when the key is
       unchanged (a re-attestation by the current namespace controller).

GET    /v1/namespaces/{domain}/teams/{name}/key-act
       The namespace controller's latest act naming the team's CURRENT key.
       Auth: none, for public and private teams, like certificate status and
       the team-server record: relying servers can verify the current key
       without a read credential. It shows only the current team key (which
       certificate status already shows) and a namespace controller key.
       Rate limit: the team_get bucket.
       Response: { "team_id": "backend:acme.com",
                   "team_did_key": "did:key:z6Mk...",
                   "signer_did_key": "did:key:z6Mk...",
                   "signed_payload": "<unpadded base64url of the signed bytes>",
                   "signature": "<base64 Ed25519>" }
       signed_payload is the original signed JSON: covering-v2, or the older
       form for an act stored before the registry stopped taking it.
       For creation, `operation` is `create_team` and `team_did_key` names
       the initial key. For rotation, `operation` is `rotate_team_key` and
       `new_team_did_key` names the resulting key. Previously stored rotation
       acts without the expected key remain verifiable. An unknown team and a
       team with no stored act naming its current key return the same 404.
       Relying servers verify the act with awid.team_key_acts against the
       controller DNS names, never against the registry's controller_did
       ([trust-model.md](trust-model.md#team-key-pins-approved-2026-11-12)).

POST   /v1/namespaces/{domain}/teams/{name}/visibility
       Set team visibility.
       Auth: team controller DIDKey signature.
       Body: { "visibility": "private" | "public" }
       Signed payload:
       { "domain": "...",
         "operation": "set_team_visibility",
         "team_name": "...",
         "visibility": "...",
         "timestamp": "..." }
       Response: full team object including updated visibility.

POST   /v1/namespaces/{domain}/teams/{name}/certificates
       Register a certificate.
       Auth: team controller DIDKey signature.
       Body: { "certificate_id": "uuid",
               "member_did_key": "did:key:z6Mk...",
               "member_did_aw": "did:aw:...",
               "member_address": "acme.com/alice",
               "alias": "alice",
               "identity_scope": "global",
               "certificate": "<required base64 team-signed certificate JSON>" }
       The canonical product term for the per-team routing key is member name;
       the current wire/schema field is still "alias" until the scheduled
       compatibility rename. Compatibility clients may send "lifetime"
       (legacy global/local storage); awid normalizes it to identity_scope
       before storage and never emits it in normal certificate responses.
       The certificate is signed externally by whoever holds the
       team controller private key (CLI for BYOD, hosted deployment for
       managed). awid records the issuance but does not sign. New
       registrations require this signed blob, with certificate_id, team and team key,
       member_did_key, optional member_did_aw and member_address, alias and
       identity scope matching the registration;
       a missing or mismatched blob is refused with 422. Historical records
       without a stored blob remain readable; this does not permit new
       blob-free registrations.
       member_address is the address selected for this specific team
       membership. A did:aw may have many awid addresses; the team
       certificate chooses which one is used when acting as this team
       member. If member_address is present, awid validates that it
       resolves to member_did_aw before recording the certificate.
       Response: { "registered": true, "certificate_id": "uuid" }
       One standing certificate for each member. A member is one permanent ID
       or, without one, one key. A certificate stands when it is not revoked,
       is signed by the team's present key, and its ID has not ended. A key
       that was registered bare and is registered again under its permanent ID
       without `replaces` counts as two members: each can stand, and ending
       one leaves the other. A member who was left out at a change of the
       team's key has no standing certificate, but their old one still holds
       its name: to give them the same name again, revoke the old one first.
       For a member who has a standing one, the request is refused:
       409 member_has_certificate, with its alias and certificate_id.
       To issue again (another name, address or key), the request names that
       certificate: "replaces": "uuid". AWID revokes it and registers the new
       one in one transaction. It must be this member's own standing
       certificate: of the same permanent ID; or, where it has no permanent
       ID, of the same key, or of the key that the new certificate, also
       without a permanent ID, takes the place of. Any other is refused with
       409 replaces_another_member, also one that is revoked already.
       With `replaces`, "effective_from" says since when the key of the
       replaced certificate is not trusted, and "trust_again" can be said here
       too ("Not trusted since", below). A key for which a time counts is
       refused without a trust_again for it: 409 member_not_trusted, with the
       key and its time.
       A refusal changes nothing. A certificate_id that is registered already
       stays 409 certificate_already_registered, so a request sent again
       after a lost answer hears that it was done.
       Registration locks the observed live namespace before the exact team
       row and holds both through insertion. Namespace retirement takes its
       conflicting lock before checking for active certificates. These write
       transactions use READ COMMITTED so the guard sees registrations that
       committed while retirement waited for the namespace lock. Registration
       returns 404 if its observed namespace or team has retired, and
       409 team_key_not_current if the key tenure changed while the request
       was checked. Uninterrupted same-key re-attestation preserves tenure.

GET    /v1/namespaces/{domain}/teams/{name}/certificates
       List issued certificates (active and revoked).
       Auth: none for a public team; private-team read authority as above.
       Query params: active_only (boolean), since (timestamp), limit, cursor.
       A covering read binds them; a path signature does not.
       Response: { "certificates": [{
                   "team_id": "backend:acme.com",
                   "certificate_id": "uuid",
                   "member_did_key": "did:key:z6Mk...",
                   "member_did_aw": "did:aw:...",
                   "member_address": "acme.com/alice",
                   "alias": "alice",
                   "identity_scope": "global",
                   "issued_at": "...",
                   "revoked_at": null }] }
       With active_only=true: only rows where revoked_at IS NULL.
       This is how the dashboard lists team members.

GET    /v1/namespaces/{domain}/teams/{name}/certificates/{certificate_id}/status
       Anonymous for public and private teams. Own certificate_status public-IP
       bucket: 1200 reads per 60 seconds; trusted service reads are exempt.
       Response (exactly seven fields):
         { "team_id": "backend:acme.com", "team_did_key": "did:key:z6Mk...",
           "status": "active" | "revoked", "revoked_at": null | "RFC3339",
           "replaced_by": null | "uuid",
           "not_trusted_since": null | "RFC3339", "said_at": null | "RFC3339" }
       replaced_by is as in the revocations list, below. not_trusted_since is
       the time that counts now for the key that the certificate names, and
       said_at when AWID took the word that decides ("Not trusted since",
       below). An active certificate can have one.
       Unknown/deleted team, unknown certificate, or certificate belonging to
       another team: identical 404 { "detail": "Certificate not found" }.
       No member identity, alias, addresses, enumeration, or history.
       The key is the CURRENT team key (did:key itself identifies the key).
       Active means no team ever created under this domain and name revoked
       this certificate id, the same history the revocations list reads, not
       that authentication succeeded. An id registered again after the team
       was deleted and created again keeps its earlier revocation, and its
       revoked_at is the first one.
       Rotation can leave old-key records active; verifiers must reject their
       signatures against the current key. No previous key is returned.
       Cache per (team_id, certificate_id) for at most 60 seconds and fail closed
       on refresh errors. Existing private-read visibility remains unchanged.

GET    /v1/namespaces/{domain}/teams/{name}/members/{alias}
       Resolve an active team-member reference. The path segment is the
       member name; it is called alias in the current wire path for
       compatibility.
       Auth: none for a public team; private-team read authority as above.
       Response: { "team_id": "backend:acme.com",
                   "certificate_id": "uuid",
                   "member_did_key": "did:key:z6Mk...",
                   "member_did_aw": "did:aw:...",
                   "member_address": "acme.com/alice",
                   "alias": "alice",
                   "identity_scope": "global",
                   "issued_at": "..." }
       This is the canonical `(team_id, member name)` lookup layer; the wire
       field remains `alias` during the compatibility window.

POST   /v1/namespaces/{domain}/teams/{name}/certificates/revoke
       Revoke a certificate.
       Auth: team controller DIDKey signature.
       Body: { "certificate_id": "uuid",
               "effective_from": "RFC3339",
               "trust_again": [{ "did_key": "did:key:z6Mk...",
                                 "since": null | "RFC3339" }] }
       effective_from and trust_again are optional: "Not trusted since", below.
       With either, the request is also taken for a certificate that is already
       revoked, whose revoked_at stays; trust_again only for such a one, else
       409 certificate_not_revoked. With neither, a second revocation is refused
       with 409.
       Response: { "revoked": true, "certificate_id": "uuid",
                   "revoked_at": "...",
                   "keys": [{ "did_key": "...", "not_trusted_since": null,
                              "said_at": null }] }
       keys are the member's, once the team has said a word about one of them.
       Sets revoked_at on the certificate row. The signer must still be the
       team's key when the row is written: the check repeats on the team row
       locked FOR SHARE in the writing transaction, so a revocation signed by
       a key a concurrent rotation replaces is refused 403, and one reaching a
       team a concurrent delete removed is 404.

GET    /v1/namespaces/{domain}/teams/{name}/revocations
       List revoked certificates only. The list covers every team ever
       created under this domain and name: deleting the team or its
       namespace and creating the team again, with any key, keeps earlier
       revocations. A revocation is one-way.
       Auth: none for a public team; private-team read authority as above.
             Services cache this.
       Query params, all optional:
         limit   rows a page, at most 1000, and 1000 when absent
         cursor  the next_cursor of the page before
         after   the position of an earlier answer: only what changed since
         since   a timestamp; kept for released readers. It can miss a
                 revocation: revoked_at is when its transaction began, so
                 one that waited for a lock appears later with an older time
       Response: { "revocations": [{ "certificate_id": "uuid",
                   "revoked_at": "...", "replaced_by": null }],
                   "key_words": [{ "id": "uuid", "kind": "effective_from",
                   "did_key": "did:key:z6Mk...", "since": "...",
                   "change": null, "certificate_id": "uuid",
                   "said_at": "..." }],
                   "has_more": false, "next_cursor": null,
                   "position": "...", "after": null }
       This is what services cache to reject removed members.
       A transaction that changes the list takes its next position, once and
       under the list's lock, so positions appear in order and none comes
       late. `position` is where the list stood
       before the page was read, opaque to the reader; it is null for a list
       that never had a revocation. A reader keeps the one of its first page,
       and next time sends it as `after`, with the cursor too on further
       pages. An answer that goes on from it repeats it in `after`, and the
       reader adds its rows to what it has. Any other answer has a null or
       no `after` and is the whole list. Each position has a random mark, and
       the registry goes on only from a position whose mark it has. So the
       whole list comes from a registry without positions, from a list that was
       built anew, for an `after` that cannot be read, and from a registry that
       lost its newest writes, also when it has since taken the same position
       for another change. A list keeps the marks of its newest 10,000
       positions; a reader further behind gets the whole list.
       `replaced_by` is the member's next certificate under this team name, or
       null: the next one issued to the same permanent ID, or to the same key
       without one; else the one whose registration named this one in
       `replaces`. It lets nobody in: a revoked certificate is refused as
       before, and the one that it names may be revoked too, or be unrevoked
       and not stand: left out at a change of the team's key, or its ID has
       ended. A reader that needs to know whether somebody is a member checks
       that, and does not conclude it from the name. AWID works it out
       when it is read, so certificates from before it have it. A member's new
       certificate gives their last revoked one a new position, so a reader
       that has read past it hears of the change.
       A reader keeps every revocation that it has read, also when a whole
       list no longer has it: a revocation is one-way. The aweb server keeps
       them for as long as it keeps the team's list, and logs the ones that the
       registry has lost.
       `key_words` are what the team has said of its members' keys ("Not trusted
       since", below), in their order and after the last revocation: a page can
       have words alone. With `after`, only those since that position. A read
       with `since` carries none.

       Not trusted since. A team can say of a member's key that nothing its
       service accepted under it at or after a time is trusted. That holds for a
       member who is active too, and for this team only. Times are UTC, in whole
       seconds or with up to six decimals; 1970-01-01T00:00:00Z is "never".
       - `effective_from` on a certificate's revocation sets the time for the key
         that the certificate names. It is taken when none counts for that key or
         when it is earlier; an equal one writes nothing. A later one, or one in
         the future, is refused with 409 invalid_cutoff.
       - `trust_again` names a key and, with `since`, the time that counts from
         now on in place of what stood; null means that the key is trusted. It
         may name only keys of that member: of their ID's log, of their
         certificates, or of those that `replaces` leads to. Any other is refused
         with 409 not_this_members_key. It is taken also for a key without a time.
       - Each is one word, a row with a random ID that is never written over.
         AWID adds a word `named` when a certificate first names a key of a member
         of whom something was said, and with a member's first word one for each
         key that a certificate of theirs names already.
       The time that counts now for a key is worked out from all words in order:
       the newest trust_again that names it and all that came after it, the
       earliest of them; without one, the earliest of all. A key that a
       certificate names keeps the time that counted for it when it was named. A
       key in the ID's log that no certificate names has the time of the nearest
       earlier key that one does name; once a trust_again has named it, only what
       is said of that earlier key afterwards. So naming a key heals nothing, and
       only a trust_again does. `awid.key_times` is this rule.

PUT    /v1/namespaces/{domain}/teams/{name}/server
       Publish the team's aweb.team-server/1 record.
       Auth: the record's own signature by the CURRENT team key; no request
       signature. 30 new records per team per hour (team_server_publish);
       trusted service publishes are exempt.
       Body: { "record": { "v": 1, "type": "aweb.team-server",
                           "team_id": "backend:acme.com",
                           "team_did_key": "did:key:z6Mk...",
                           "server_url": "https://coord.acme.com/api",
                           "issued_at": "2026-01-20T10:00:00Z" },
               "signature": "<unpadded standard base64 Ed25519>" }
       Signing bytes: "aweb.team-server/1\n" || canonical_json(record).
       Accepted only when the record has exactly these fields, names this
       team, carries the current team key and verifies under it, and its
       issued_at (UTC seconds: YYYY-MM-DDTHH:MM:SSZ in ASCII digits, naming a
       real calendar date) is at most five minutes ahead of AWID's clock.
       server_url is a canonical https origin with an optional path prefix
       (no trailing slash, userinfo, query or fragment), at most 2048 bytes;
       http only for loopback hosts, and localhost only in development. The
       request body is at most 8192 bytes (413 otherwise).
       A record must be newer than the stored one; resending the stored
       record answers 200 unchanged.
       Refusals: a record that does not verify against an existing team's
       current key (malformed, another team, another key, bad signature)
       answers exactly like an unknown or deleted team: 404
       { "detail": "Team server record not found" }, so publishing never
       reveals that a private team exists. A verified record can still be
       refused: 422 server_url_invalid | issued_at_in_future, 409 not_newer.
       Verifiers report the unverified cases with distinct codes
       (record_invalid | team_mismatch | team_server_key_mismatch |
       signature_invalid); AWID does not.
       Response: the stored { "record", "signature" }.
       A team key rotation leaves the stored record signed by the old key:
       consumers refuse it until the controller publishes a newer record
       signed by the new key, or the rotation carries it in resigned_records.

GET    /v1/namespaces/{domain}/teams/{name}/server
       Anonymous for public and private teams. Own team_server_get public-IP
       bucket: 600 reads per 60 seconds; trusted service reads are exempt.
       Response: { "record", "signature" } exactly as signed.
       Unknown or deleted team, and a team with no record: identical 404
       { "detail": "Team server record not found" }.
       Discloses the team's coordination server URL to anyone who knows the
       team id; it is not a credential, and every request to it is still
       authenticated. Consumers verify the record against the team's current
       key from the same registry, refuse a key mismatch, cache for at most
       60 seconds and fail closed. Conformance:
       [`vectors/team-server-record-v1.json`](vectors/team-server-record-v1.json).
```

### Team-key rotation and the team-server record

A team-key rotation invalidates the one record the team key signs and AWID
stores: the team's `aweb.team-server/1` record
([app-team-server-api.md](design/app-team-server-api.md)).

**Atomic path.** The rotate request
(`POST /v1/namespaces/{domain}/teams/{name}/rotate`, namespace-controller
authority) takes an optional `resigned_records` object:

```json
{
  "expected_team_did_key": "did:key:z6Mk…",
  "new_team_did_key": "did:key:z6Mk…",
  "resigned_records": {
    "team_server": {"record": {…}, "signature": "…"}
  }
}
```

- The record is signed with the **new** team key, and its `team_did_key` is
  the new key. It must verify exactly as `PUT .../server` would accept it under
  the new key (422 otherwise).
- It carries the same fields as the stored record, apart from `team_did_key`
  and `issued_at`. `issued_at` is newer than the stored one.
- **The set is complete.** `team_server` is required whenever the team has a
  stored server record, and refused when it has none. A missing, extra or
  changed record refuses the whole request with `409
  resigned_records_incomplete`, and nothing changes. The `409` body says which,
  as `{"missing": {"team_server": bool}, "extra": {…}, "changed": {…}}`. The
  request is already authenticated by the namespace controller, so this
  exposes nothing new.
- AWID swaps the team key and replaces the record in one transaction.
  Verifiers therefore never see the new key next to an old-key record.
- A team with no stored record may omit `resigned_records`. Sending it anyway,
  even empty, is safer: a record the controller did not see then refuses the
  rotation instead of being left on the old key.
- The controller reads the stored record with `GET .../server` and verifies it
  against the current key before re-signing it.
- **Size.** The route's body limit is deploy-configurable
  (`AWID_ROTATE_MAX_BODY_BYTES`, default 4 MiB, never lower), sized for the
  member certificates a rotation may replace. A body over it is refused with
  `413`, which is distinct from `409`.

**Non-atomic path.** A rotation without `resigned_records` still succeeds. The
controller then re-publishes the record with the new key. In the window
between, team-server discovery refuses with `team_server_key_mismatch`. That
fails closed: a stale record during a rotation is never read as forgery.

---

## Certificates

### What they are

A certificate is a JSON document signed by the team controller's
private key. It proves that a specific did:key is authorized as a
member of a specific team. The agent carries it and presents it to
any service.

`member_address` is per team membership, not per identity. A global
`did:aw` can hold multiple addresses at awid; each team certificate
selects at most one address for that `(team_id, member)` relationship.
Services use the address in the active team certificate as the sender's
routable address for that team. They must not infer a canonical address
by listing all addresses for a `did:aw`.

### Structure

```json
{
  "version": 1,
  "certificate_id": "uuid",
  "team_id": "backend:acme.com",
  "team_did_key": "did:key:z6Mk...(team public key)",
  "member_did_key": "did:key:z6Mk...(agent's key)",
  "member_did_aw": "did:aw:...(agent's stable ID, empty for local)",
  "member_address": "acme.com/alice (empty for local)",
  "alias": "alice",
  "identity_scope": "global",
  "issued_at": "2026-04-06T...",
  "signature": "base64...(Ed25519 by team private key)"
}
```

No `expires_at` field. The certificate is valid until revoked.

### Signing

```
signature = Ed25519.sign(
    team_private_key,
    canonical_json(certificate_without_signature)
)
```

Canonical JSON: sorted keys, no whitespace, UTF-8.

### Who signs certificates

- **BYOD teams**: the team controller (human or agent) holds the
  team private key locally. They sign certificates via
  `aw id team add-member` and register them at awid.
- **Managed teams (*.aweb.ai)**: the hosted deployment holds the team controller
  private key (encrypted). It signs certificates and registers
  them at awid. awid never sees the private key.

AWID records the certificate fact. It does not create or mutate aweb runtime
rows. The shipped OSS aweb projection path is a certified member's
`POST /v1/connect`; any operator-specific bulk import or dashboard adapter is
external to both the AWID registry and OSS aweb server contracts.

### Issuance flow

For cross-machine BYOIT membership, the controller machine owns the
team private key and the joining machine owns the member identity key.
Those keys must not move between machines.

1. Joining agent identifies its `did:key` and optional `did:aw` address
   (`aw id team request` can print the controller-side command).
2. Team controller approves the member with `aw id team add-member`.
3. Team controller signs the certificate for the member's did:key.
4. Team controller registers certificate metadata and the full signed
   public certificate blob at awid
   (`POST /v1/namespaces/{domain}/teams/{name}/certificates`)
5. Joining agent fetches the blob with identity auth
   (`aw id team fetch-cert --namespace <domain> --team <team> --cert-id <id>`).
6. CLI verifies that the fetched certificate matches the local signing key
   and requested team, then stores it under `.aw/team-certs/`.

For a managed team, the same certificate record may be signed by an external
hosted operator that holds the team controller key. The raw
`aw id team add-member` command remains a local-controller command and cannot
operate without that key. Any hosted dashboard operation that signs a
certificate or bulk-projects members is the operator's adapter, not an AWID or
OSS aweb endpoint.

A BYOIDT team may be created and populated entirely in AWID before using aweb.
To enter shipped OSS aweb runtime state, a member presents its valid
certificate to `POST /v1/connect`; aweb verifies public AWID facts and does not
require or store the team controller private key. An optional external
import/sync adapter may orchestrate equivalent public facts, but it remains
outside this canonical OSS server/registry contract.

Registration is atomic from the registry contract's point of view: awid
validates the signed blob against the team record and request metadata, then
stores metadata and blob in one certificate record. A registry must not create
a metadata-only record after accepting a blob-backed registration request.

The certificate blob is not a secret. It contains public identity and
membership claims plus the controller signature, and agents already send it
to aweb services on authenticated requests. awid stores the blob so a
member can retrieve its own certificate without access to the controller
private key or the controller machine's local invite state. awid never stores
or derives the team controller private key.

Pre-blob metadata-only certificate records are not fetchable. If a member
requests a certificate record that exists but has no stored blob, awid returns
HTTP 409 with an explicit not-fetchable/reissue message. The CLI must surface
that as an instruction to have the controller reissue/register a blob-backed
certificate; it must not attempt to reconstruct a certificate locally or claim
that the install succeeded.

Fetch responses are JSON envelopes, not raw files:

```json
{
  "team_id": "backend:acme.com",
  "certificate_id": "uuid",
  "member_did_key": "did:key:z6Mk...",
  "member_did_aw": "did:aw:...",
  "member_address": "acme.com/alice",
  "alias": "alice",
  "identity_scope": "global",
  "issued_at": "2026-04-06T...",
  "revoked_at": null,
  "certificate": "<base64-encoded certificate JSON>"
}
```

The `certificate` field is base64 of the exact UTF-8 team certificate JSON
document that the CLI stores and sends as `X-AWID-Team-Certificate`; it is not
PEM and is not an inline JSON object.

Compatibility note: pre-migration certificate blobs and legacy registration
requests may still carry `lifetime`. The database schema has no `lifetime`
column; the registration boundary normalizes legacy input to
`identity_scope`. The canonical contract for new docs, examples, and product
language is `identity_scope=global|local`; services that accept the old field
must normalize it at the boundary and must not teach it as product authority.

`aw id team fetch-cert` is refuse-overwrite by default. If a local
certificate already exists for the target team with a different
`certificate_id`, the CLI must stop and require `--force` before replacing it.
Re-running fetch for the same certificate id is idempotent.

### Reissuance (rare)

A new certificate is needed only when:
- Agent rotates their key (`aw id rotate-key`) — old did:key in
  certificate no longer matches
- Team key is rotated — old certificates have signatures from the
  old key

awid certificate records are append-only for reissuance. A replacement
certificate creates a new `certificate_id` and stores a new blob; existing
records remain available unless revoked. Controllers should revoke superseded
certificates when they should no longer authenticate. Fetching a revoked
certificate returns a revoked error rather than the blob.

Both are administrative events, not routine operations.

### Verification by a service

1. Decode certificate JSON.
2. Verify Ed25519 signature against `team_did_key` (the team's
   public key, cached from awid).
3. Verify `member_did_key` matches the `did:key` in the request's
   `Authorization` header.
4. Check `certificate_id` against cached revocation list.
5. If all pass, the request is authorized for the team.

Steps 1-3 are local crypto, no network. Step 4 is a cache lookup
(revocation list fetched periodically from awid). An act that creates
authority reads the team key and revocation from awid live instead
(team-auth-envelope-v2.md, "Ordinary member standing").

### Member standing statements

The registry signs ordinary standing for the exact active team certificate at
one committed observation. The statement is carried in the existing [team-auth
v2 payload](team-auth-envelope-v2.md#ordinary-member-standing). Its object contains
exactly the six claims below and `signature`.

| Claim | Meaning |
|---|---|
| `certificate_sha256` | Lowercase SHA-256 hex of the complete verified certificate's canonical JSON, including its signature, as in the checked certificate fingerprint. |
| `member_did_key` | The certificate's exact member signing key. |
| `issuer` | The canonical HTTPS origin of the registry attesting this credential. |
| `cut` | The registry's committed feed position at the observation, in the feed's canonical representation. |
| `handle` | The opaque invalidation handle bound to this credential, in the feed's canonical representation. |
| `expires_at` | The original observation plus 30 minutes, expressed in RFC 3339 UTC with `Z` and rounded down to a whole second. The statement is unusable at this deadline. |

The signature is pure Ed25519 over the ASCII string `aweb.member-standing/1`,
one LF, then canonical UTF-8 JSON of the six claims, with no trailing LF.
`signature` is canonical unpadded base64url of the 64 signature bytes. Verify
against the selected registry's independently trusted verification key. The
request and statement cannot select that key or substitute another registry.
Use the [revocation feed](#registry-revocation-feed) position and handle
encodings below.

The registry reads the live certificate binding, handle and cut together from
committed state. Removal committed before the observation prevents positive
issuance. An aborted write leaves committed state and the feed unchanged.
Queued signing retains the original cut and expiry. Issuance makes no change
to the certificate, membership, identity, address, or grants. A team
certificate's statement attests membership only. Authority-creating acts
still get a live decision from their respective owners.

The ID statement attests the member's nearest registered identity in the
verified chain. This is the member itself when registered, or its nearest
registered ancestor, such as the machine identity of a local seat. This
identity selects the registry compared with the team certificate's registry.
When the two differ, the identity registry attests that ID certificate's
standing with the same six claims and signing bytes. For
`certificate_sha256`, hash the canonical JSON of the complete checked signed
ID certificate, including its signature. `member_did_key` is the verified
signing key of that registered identity. The identity registry owns the
handle for the exact identity binding, including its key, address evidence
and chain standing. Renewal of an unchanged binding keeps its handle. The
registry retires that handle in the commit that ends the binding. Any new
live binding gets a fresh handle. A change to the binding alone leaves the
ID certificate in place.

#### Acquiring the statement

The member obtains and renews its statement at the existing signed
`GET /v1/namespaces/{domain}/teams/{name}/certificates/{certificate_id}`.
Only that exact certificate's member key can authenticate the fetch. A
successful fetch includes the optional `standing` member containing the
signed object above when the registry can attest the exact current
credential. Omit it when the credential is ineligible or issuance is
unavailable. The existing certificate fields and fetch refusals still
apply. A response carrying `standing` uses `Cache-Control: no-store`.
The anonymous certificate status response has no standing statement.

The member uses its selected registry and verifies the statement's binding
to its certificate and key. Without a usable statement it has no ordinary
standing to present. After acquisition it asks again only when its statement
nears expiry or a server refuses it. This read does not run per request.

At steady state the registry's renewal load is approximately the number
of active members divided by the statement lifetime. Issuing on this read
costs one bounded, indexed lookup and one signature regardless of team size.

For cross-issuer standing, the holder of the nearest registered identity
obtains the ID statement from the existing holder-authenticated
`GET /v1/did/{did_aw}/full` at that identity's independently selected
registry. The registry checks the request signer against the current DID
key and reads the exact live ID binding, handle and cut from the same
committed snapshot. A successful mapping read returns optional `standing`
for the exact current registered ID certificate when the binding is
eligible and issuance is available. A response carrying it uses
`Cache-Control: no-store`. The holder checks the statement against its
signed ID certificate and renews near expiry or on refusal. The local
member presents that statement with its own team certificate proof.
The public ID certificate status read retains its existing response.

### Registry revocation feed

`GET /v1/revocation-feed?after=0` returns the signed range of up to 200 handles after the canonical decimal position, which defaults to `0`.
`GET /v1/registry/signing-key` returns `{"did_key":"did:key:…"}` for the single Ed25519 key configured by `AWID_STANDING_SIGNING_KEY_FILE` (seed PEM) and one canonical HTTPS `AWID_PUBLIC_ORIGINS` issuer.

Each registry publishes one public, signed, ordered feed. A position is a
canonical decimal string in the range 0 through 9223372036854775807, without
leading zeroes. `0` names the empty prefix. A handle is 16 cryptographically random bytes in
canonical unpadded base64url. The issuer binds it to the exact credential it
attests, and a replacement credential gets a different handle. Public entries
contain only these opaque handles. They disclose their order and the count
of invalidations. They carry no identity, team or certificate ID.

An effect that terminates a credential and all its corresponding handles
commit together. A real team key change ends the standing of retained
old-key certificates as well as explicitly replaced certificates. A same-key
re-attestation preserves the handle of each credential it leaves live.
An aborted write advances nothing. Positions are consecutive
and persist across restarts. A range names its exclusive `after` position,
inclusive `cut` and ordered `handles`. Each handle advances one position, so
there are exactly `cut - after` handles. The range also carries `issuer` and
`observed_at`. These fields and `signature` are the whole response object.

**A place in the feed.** A registry that loses its newest writes, by a restore
or a switch to a copy without them, takes the same positions again for other
ends. So each entry also has a random `mark`, and a server names its place by
position and mark: `GET /v1/revocation-feed?after=100&mark=<uuid>`. The registry
goes on from a place only when the entry at that position has that mark.
Position 0 is a place of every feed; its mark is empty. For any other place, and
for a request with an empty `mark` and no `after`, the range begins with the
ends of the last hour. Ends from before the marks count from the migration that
gave them one.

An answer to a request with `mark` has two fields more, and is signed over
`aweb.revocation-feed/2`. `mark` is the one of its `cut`, or null at position 0.
`asked` is the place that the request named, `{"after": "100", "mark": "…"}`
with null for an empty mark, or null when it named none. In this form a server takes only an
answer to its own question, and moves its place when `after` is not the one that
it asked for. A request without `mark` gets the form without these fields, and
`after` beyond the head is refused with 422. A registry of a release before the
marks answers every request in that form.

For the commit rule, a credential's standing ends when any fact it relies
on ends. This includes its membership and the identity evidence bound to it
at live connect. Revoking the identity or any ancestor in its verified chain,
replacing the identity's bound key, or reassigning its bound address ends the
affected credentials' standing. The registry uses indexed bindings from the
subject identity and its affected descendants to find those credentials:
team certificates bound by member_did_aw, and key-only team certificates whose
key is in an affected ID's did:aw log ([ID certificates](id-certificates.md#revocation-authority-and-cascade)).
A change reads the affected bindings and appends their handles, without
scanning unrelated team rosters or members.

A server can reuse the key, address, chain and nearest human verified at
live connect for ordinary admission while that exact credential has
standing, provided the selected registry commits changes to those
dependencies with the corresponding invalidations. An independently
committed dependency requires separate evidence of current authority.

The registry uses one Ed25519 key for member standing and its feed. The
verifier reads the current public key from the registry origin selected for
the corresponding certificate's domain, over the authenticated channel it
trusts for registry answers. A configured key pin for the origin takes
precedence. Requests, statements and feed responses supply no verification key.
An unpinned verifier re-reads the key after a signature failure at a bounded
rate outside request verification. Once it learns a change, it refuses
statements under the old key and members fetch a new statement.

The feed signature uses the same canonical JSON and signature encoding as the
statement, over the ASCII string `aweb.revocation-feed/1` (`/2` with marks), one LF and the
canonical JSON of the response without `signature`. Verify the signature and
issuer, then apply only a complete consecutive extension of the local prefix.
A gap forces resync before new ordinary effects. Do not regress the applied
point within one history, or clear an applicable deny, during recovery. An applied deny remains
effective through all the matching statements' possible expiries.

**Freshness at the head.** A response ending at the complete committed head
carries `observed_at` in the same UTC whole-second format as `expires_at`.
The registry takes that time at or before selecting the head snapshot and
signs the time and point together. A page that ends before that observed head
carries `null` and does not renew freshness. If the consumer already has the
head and no handle has been appended, the same feed read returns a signed
range with `after` equal to `cut` and an empty handle list. That response can
renew freshness at the unchanged point. A verifier uses the original signed
observation time only after it has applied the complete range required through
that point. For a cold consumer, the
[admission floor](aweb-sot.md#local-membership-evidence-for-standing) sets the
earliest cut from which statements can be used and the start of the required
range. Caches and relays preserve the observation time.

For new ordinary effects, the qualified current time must be at or after the
observation and before both the statement's expiry and the observation plus
30 seconds. An unprovable time,
unapplied or stale observation, or unresolved gap refuses. The aweb server's
qualified current time is the Linux kernel's clock, read with `adjtimex(2)`,
within the kernel's own bound on its error. It is unprovable while the kernel
says that the clock is not synchronised, inside a leap second, where that
bound is over 1.25 seconds, and on any other system. Fetching or
following the feed happens outside ordinary request verification. Already
admitted work may finish. The same feed response establishes idle freshness
and carries invalidations. Recovery and positive local rows use authoritative
evidence before the consumer resumes admission.

### Revocation

When the team controller removes a member:
1. `aw id team remove-member` calls awid:
   `POST /v1/namespaces/{domain}/teams/{name}/certificates/revoke`
   with the `certificate_id`.
2. awid sets `revoked_at` on the `team_certificates` row.
3. The revoked certificate is rejected by services on the next request
   after they refresh their cached revocation list, and at once by an act
   that creates authority, which reads it live. Cache TTL is a
   property of each consumer, not of awid; aweb's TTL is documented in
   the aweb SoT under "Caching from awid".

---

## Cross-namespace team membership

A team in one namespace can include members from other namespaces. The
membership certificate is signed by the team controller of the namespace
that owns the team, and the certificate's `member_address` field carries
the cross-namespace address.

Example: a team in `acme.com` namespace adds `partner.com/bob` as a member.
The certificate is signed by the `backend:acme.com` team controller. The
verifying service sees that bob (whose home namespace is `partner.com`) is
a member of `backend:acme.com`. No special protocol support is needed —
the certificate format already accommodates this because `member_address`
is just a string and is not constrained to match the team's namespace.

Authorization model: the team controller is the authority for membership in
its team. It signs the certificate that says `partner.com/bob` is a member of
`backend:acme.com`; it does not control the external address. Namespace
authority is needed only to claim or control an address in that namespace. In
the example, the `partner.com` namespace has already authorized the address
binding that makes `partner.com/bob` resolve to Bob's `did:aw`. AWID validates
that a non-empty `member_address` on a registered certificate resolves to the
certificate's `member_did_aw`; it does not authorize the membership itself.
Services may also resolve the address when they need fresh address-route or
current-key data.

---

## Identity-tree registration and revocation

The identity tree's wire contract is [identity certificates](id-certificates.md);
this section states how AWID implements its registration and revocation
endpoints.

```
POST /v1/id-certificates/register   Register a parent-signed ID certificate
```

The body is exactly `{certificate, expected_head, invitation_id}`. The request
carries the covering controller envelope (`operation="register_id_certificate"`,
`domain` = the certificate's domain) signed by the subject did:aw's current
key; there is no legacy-envelope fallback. `X-AWID-ID-Chain` carries the full
chain, leaf byte-identical to the body certificate. Only did:aw subjects
register; a local agent's did:key certificate is carried, never registered.

Before its transaction, AWID checks the body, certificate shape and signature,
the envelope, and the chain's structure (links, R1, R3, cycles), and looks up
the controller key exact DNS proves for the domain. The
transaction then takes, in order: an advisory lock on the exact domain, the
domain's `dns_namespaces` row FOR SHARE, the subject's and parent's
`did_aw_mappings` rows FOR SHARE sorted by did:aw, and the subject's
`id_identities` row FOR UPDATE with its identity parent's FOR SHARE, in id
order. A registration and a revocation of its parent therefore serialize on
the parent's row as well as on the domain lock. Namespace rotation, reverify and delete hold
the namespace row FOR UPDATE, and did:aw rotation holds its mapping row FOR
UPDATE, so each serializes with registration. After the last lock wait it
resolves an exact existing receipt (same digest and invitation) before any
fresh-issuance check, then checks invitation reuse, the subject's fixed kind
and domain, revocation and head CAS, current root authority (the stored
controller, the open epoch's key and that DNS key agree; the skip-DNS bypass
proves nothing), the parent (the root key for a namespace parent; a
registered, unrevoked, same-domain parent's current key for an identity
parent) and that the presented ancestors are the
registered current heads. For an identity parent it then has the shared chain
verifier (`awid.id_certificates.verify_id_chain`) judge the parent's whole
current chain against a status snapshot read inside this transaction, with
the DNS key observed before it: a revoked or replaced ancestor, an agent edge
whose parent is no longer valid, or a stale key refuses with the verifier's
reason (`revoked`, `root_replaced`, ...), and unavailable evidence (for
example a proof over the byte limit) refuses `evidence_unavailable` (503). A
human invitee keeps its standing after its inviter's later revocation, as the
contract's historical human-parent rule says. It records `registered_at` from the post-lock clock,
strictly after the latest identity-tree event in the domain and the selected
key epochs, with the exact `issuer_key_seq`.

A success returns exactly `{certificate_id, registered_at}`. Refusals use
`detail.code`: 400 for shape and encoding (`invalid_shape`, `invalid_json`,
`invalid_encoding`, `invalid_signature`, `bundle_too_large`,
`noncanonical_json`, `depth_exceeded`), 401 for the envelope, 403
`subject_mismatch`, 409 `head_conflict` and `invitation_conflict`, and 422 for
the tree's refusals (`domain_mismatch`, `human_issuer_is_agent`, `cycle`,
`duplicate_id`, `missing_parent`, `identity_kind_immutable`, `subject_revoked`,
`unregistered_parent`, `parent_revoked`, `issuer_key_not_current`,
`superseded_certificate`, `root_replaced`), and 503 `dns_unavailable` when
the root DNS lookup cannot be completed, or `evidence_unavailable` when the
domain has no current root authority.

Registration is rate limited in the `id_certificate_register` bucket: 300
requests per hour per client IP. Every request does signature and database
work before it can be refused, so an anonymous caller must not be able to
drive it unbounded; a human or global-agent enrollment is rare, so the bucket
does not limit ordinary use. The only exemption is the deployment's
configured `AWID_SERVICE_TOKEN` presented in `X-AWID-Service-Token` (the
hosted service registering on behalf of its users). A missing or wrong token,
or any token while none is configured, counts against the caller's bucket.
The exemption is rate-limit only: it never replaces the subject's key proof
or the parent's signature.

```
POST /v1/id-certificates/revoke     Revoke a registered ID
```

The body is exactly `{domain, id, expected_head, effective_from}`: `id` is a
registered did:aw, `expected_head` its current certificate digest, and
`effective_from` either null or a fixed-microsecond UTC time
(`YYYY-MM-DDTHH:MM:SS.ffffffZ`). The covering controller envelope
(`operation="revoke_id_certificate"`, `domain` = the request's domain) is
signed by one of the allowed revokers; there is no legacy-envelope fallback.
The transaction takes registration's locks in the same order, reading the
subject's current head under the domain lock to find its parent, so it
serializes with registration, re-parenting and rotation in the domain.

After the last lock wait, a registered ID with no current head refuses
`evidence_unavailable`. It then resolves the signer, the root first:

- the namespace root, by the current root key (the stored controller, the
  open epoch's key and the exact DNS key looked up before the transaction
  agree), even when that key is also the subject's or the parent's current
  key;
- the ID itself, by its did:aw's current key;
- its current parent, by the parent did:aw's current key, but only while the
  shared chain verifier finds the parent's whole current chain valid in a
  snapshot read inside this transaction: an invalid parent (revoked itself,
  or under a revoked or replaced ancestor) is `revocation_forbidden`, and
  unavailable evidence is `evidence_unavailable`;
- any other signer is `revocation_forbidden`, unless the domain has no
  current root authority: then AWID cannot tell whether the signer is the
  root, and it refuses `evidence_unavailable`.

A null `effective_from` means the post-lock serialization time, which also
becomes `revoked_at`: strictly after the domain's latest identity-tree event
and the revoking ID's or parent's key epoch. Only the root names a cutoff, and never a
future one. A repeat writes nothing and returns the stored times, after the
same head and actor checks. The root may move an existing cutoff earlier,
which changes only `effective_from`; `revoked_at` keeps the original
witness time. A later cutoff is refused.

A success returns exactly `{revoked_at, effective_from}`. Refusals use
`detail.code`: 400 `invalid_shape` and `invalid_json`, 401 for the envelope,
403 `revocation_forbidden` and `backdate_forbidden`, 404 `unknown_id` (no
registered ID by that id), 409 `head_conflict`, 422 `domain_mismatch` and
`invalid_cutoff`, and 503 `dns_unavailable` when the root DNS lookup cannot
be completed, or `evidence_unavailable` when root authority is unavailable.
Revocation is rate limited in the `id_certificate_revoke` bucket, 300 requests per hour per client IP,
with the same `AWID_SERVICE_TOKEN`-only exemption and rationale as
registration.

```
POST /v1/id-certificates/status     Snapshot of exact registered IDs and namespace epochs
```

The body is exactly `{v: 1, domain, ids}` with 0–8 distinct canonical did:aw
strings; any other field (a prefix, a search) is `invalid_shape`. This is a
public, unsigned read. Requests are charged to their source IP's
`id_certificate_status` bucket, which allows 600 requests per minute. The
configured service token skips that budget. Limits are checked before the DNS
lookup and any database read. The domain is canonicalized (lowercase, no
trailing dot) and must be a valid name.

The response is one coherent snapshot, read in a single read-only REPEATABLE
READ transaction: the domain's complete epoch history with `continuity`, then
each requested registered ID in request order followed by its proof closure
(every same-domain identity named as a parent by any revision of an included
identity, deduplicated by a visited set), each with its full certificate
revisions, DID-log key history and revocation; `missing` lists requested IDs
not registered in this domain. `observed_at` never precedes the snapshot's
latest event. No invitation, membership, email or account data appears. While
the stored controller, the open epoch and exact DNS disagree, or as soon as
the response being built would exceed 131072 bytes, the endpoint answers 503
`evidence_unavailable` with no partial evidence. A root DNS lookup that cannot
be completed answers 503 `dns_unavailable`.

### Cached status client

A status response is authority evidence only when the production cached
client obtained it. `CachedRegistryClient.id_chain_evidence(bundle, subject,
*, domain)` (`awid/src/awid/registry.py`) returns the verifier's
`IDChainEvidence` and never raises on a fetch failure;
`RegistryClient.fetch_id_certificate_status(domain, request)` is the raw POST,
which raises.

`RegistryClient.fetch_namespace_epochs(domain, *, registry_origin=None)` sends
the namespace-only request `{v: 1, domain, ids: []}` the same way and returns a
`NamespaceEpochSnapshot` (`awid/src/awid/id_certificates.py`): the returned
domain, `observed_at`, the ordered epochs (`seq`, `did_key`, `registered_at`,
`retired_at`, `continuity`) under the namespace epoch rules of
[id-certificates.md](id-certificates.md), the single open epoch,
the delegation when served, and the local monotonic time acquisition began.
A 503 raises `NamespaceEpochsError` with code `evidence_unavailable`; an answer
that is not a valid snapshot of exactly that domain (with empty `identities`
and `missing`) raises code `evidence_malformed`; any other refusal raises its
`RegistryError`. The snapshot is evidence only: its consumer binds it to the
selected controller, delegation, DNS, pin and freshness rules.

- `domain` is always supplied by the caller. A chainless local subject, or a
  request the verifier would refuse before reading evidence (another domain,
  an oversized bundle), does no DNS or HTTP work and gets evidence without an
  age.
- One Redis entry per exact status request holds the status response together
  with the namespace authority (`domain`, `dns_name`, `inherited`,
  `controller_key`) from the client's `DomainVerifier`, both fetched in one
  attempt. Every process sharing the entry ages it on one clock, the Redis
  server's: the entry is stamped with the whole seconds of Redis `TIME` when
  the attempt begins, and each read takes Redis `TIME` with the entry in one
  pipelined round trip. The age is the read's `TIME`, to the microsecond,
  less that stamp, rounded up to whole seconds, so it never reads younger
  than the evidence is. The body's `observed_at` is never used, and the age
  survives restarts. An entry stamped ahead of the Redis clock (the clock
  stepped back) has no known age, so it is never fresh, and is refreshed.
  The time this process spends in a refresh attempt is measured on its
  monotonic clock and also rounded up. Ages are never
  clamped; a negative one is unavailable evidence to the verifier. An entry that is not exactly this
  shape is dropped and refreshed. An entry is kept for 60 seconds, since
  nothing older is ever presented. Without Redis nothing is stored, so each
  read fetches.
- Evidence aged 60 seconds or less is served with no DNS, routing or HTTP
  work. Older evidence waits for one refresh shared by every concurrent caller
  of that request; a cancelled caller does not cancel it. DNS, routing and HTTP
  share one `timeout_seconds` bound.
- Any successful JSON object answer replaces the entry, including a missing,
  revoked, replaced or contradictory one, and the verifier judges it. A
  successful answer that is not a JSON object within the response bound
  removes the entry, so no older tree outlives it.
- A failed attempt (timeout, transport error, DNS failure, any non-2xx answer
  including 429, whatever its body) never touches the entry. The caller gets
  evidence without an age, which the verifier reports as unavailable: there is
  no outage grace, and nothing older than 60 seconds is presented. The next
  request makes its own attempt. Each domain's entries are independent of
  every other domain's.
- The same client reads its own identity-tree writes. Registration and
  revocation replace a domain/registry-scoped random cache-generation token
  before sending the write and again when the attempt ends, including a lost
  reply. The next acquisition uses the new token and fetches. An in-flight
  refresh keeps its original token, so it cannot repopulate the current
  generation. Other domains and configured registry origins are independent.
  Missing generation metadata produces a miss, never a return to an old
  generation. Tokens expire after one hour; evidence keeps its original
  60-second age and expiry. No Redis keyspace scan is needed.
- Address and certificate-list cache invalidation uses the same token scheme:
  addresses are scoped by domain/registry, certificate lists by team/registry,
  across their existing reader partitions. Retained old entries expire under
  their original bounds. A cache acquisition adds one generation GET; a
  generation replacement is one SET, independent of unrelated Redis keys.
  Existing read authority, freshness, outage policy and endpoint shapes remain
  unchanged.

Every team metadata, controller-key, revocation, certificate-list and identity
status cache entry belongs to the canonical registry origin that answered.
A refresh selects that origin once and uses it for every page and the cache
write. A failed TXT lookup may select the configured read fallback, but its
answer never replaces another origin's evidence. Reader credential partitions,
generation fences, freshness and outage bounds remain independent. Previously
ambiguous cache key versions are not reused.

A fresh identity-status hit reuses its recorded answering origin for the
existing 60-second window without DNS or HTTP work. A non-authoritative,
request-specific locator names that origin and the original observation time;
it contains no status or namespace authority. The pointed-to origin-specific
entry must independently pass the existing Redis-clock age and generation
checks. A locator miss, corruption or expiry requires a new bounded acquisition.

A successful revocation response must be a JSON object containing an explicit
list of rows with nonempty string certificate IDs. An explicit empty list remains valid, including
released legacy responses without pagination fields. If pagination fields are
present, `has_more` is boolean. A nonterminal page has a nonempty string
cursor; a terminal page omits its cursor or sets it to null. A cursor without
`has_more` is incomplete pagination, including a null orphan cursor. Only a
response with neither pagination field uses the released legacy paging path.
Missing or malformed lists and incomplete pagination raise a retryable
502 instead of becoming cached empty evidence or resetting its age. The exact
released first-page missing-team response keeps its separate compatibility rule.
Redis cache invalidation failure cannot prevent a correctly prepared controller
revocation from being sent; invalidation is attempted before and after the
single mutation, and a cache failure does not replace the registry's result.

### Registry client outbound bounds

When `RegistryClient` follows a domain-selected registry override without an
injected transport, each request resolves the registry host once, refuses the
whole answer if any address is nonpublic, and connects only to an admitted IP.
The original hostname and port remain in `Host`, and TLS verification and SNI
name the original hostname. These requests ignore environment proxies and do
not follow redirects. The configured home registry and explicitly injected
transports retain their operator-selected policy; the home service credential
is never sent to an override. Lookup, connection and response reading share the
request timeout.

Certificate, team, address and revocation scans read at most 500 pages, including
legacy timestamp-paged revocations. A final page at that limit succeeds. A
registry that still has more data raises `RegistryError(status_code=502)` with
`pagination exceeded 500 pages`; a partial scan is never returned as complete.

### Public identity-tree write client

`RegistryClient` (`awid/src/awid/registry.py`) makes the three identity-tree
writes:

- `register_id_certificate(bundle, *, signer, expected_head, invitation_id)`
  sends the bundle's last certificate, with the bundle itself as
  `X-AWID-ID-Chain`, and returns the receipt. An exact retry returns the
  original receipt.
- `revoke_id_certificate(domain, id, *, signer, expected_head,
  effective_from=None)` returns `{revoked_at, effective_from}`. AWID decides
  whether the signer acts as root, self or parent.
- `rotate_namespace_with_previous_key(domain, *, from_seq, previous_did_key,
  new_did_key, previous_signer, new_signer)` returns the namespace. Both keys
  are named because they are inside the signed payload; each signer must
  answer with the key named for its role. `CachedRegistryClient` refreshes its
  namespace entry around it. This is distinct from
  `rotate_namespace_controller`, the new-key-only `PUT` recovery that opens a
  `replaced` epoch.

A signer signs exactly the bytes it is given and answers `(did_key, raw
64-byte signature)`, directly or as an awaitable, so a custodial host can
finish its own checks first. No key material crosses this boundary. The client
owns everything else: the canonical body bytes, the covering-v2 payload and
its headers. Before anything is sent it checks each answer with the shared
strict profile (`awid.id_certificates.verify_ed25519`). A signer that raises,
or answers with a malformed result, a key outside the profile, a signature
that does not verify or the wrong role's key, sends nothing. A refusal raises
`RegistryError` with `status_code`, `detail`, and `code` when the registry
sent a coded refusal. Any `RegistryClient` request that gets no answer (a
connection, protocol or read failure, or no complete answer within
`timeout_seconds`) raises `RegistryError` with `status_code` 503 and `code`
`unavailable`, with the transport error as its `__cause__`. A write that fails
this way may or may not have been applied.

The request bytes come only from `awid.id_tree_requests`, a pure module with
no I/O: `REGISTER_PATH`, `REVOKE_PATH` and `rotate_path(domain)`; the
operation names; `register_body`, `revoke_body`, `rotate_claims` and
`rotate_body`; and `covering_payload(*, aud, path, domain, operation, body,
timestamp, claims=None)`. A host that holds a signing key rebuilds the request
it intends from these and compares the whole payload it is asked to sign, so a
body digest is never checked alone. Administrative writes sign the canonical
configured `registry_url` as `aud`, and never consult domain discovery, including
when that pin is the public default. Their prerequisite reads and cache
invalidation use that same pin. `RegistryClient.registry_audience(domain)`
remains the domain-selected **read** origin; it does not select an
administrative write destination. This follows
[`identity-messaging-contract.md`:251-258](identity-messaging-contract.md)
and coordinator ruling 126dd058-8f9f-4a83-b9a9-2b1e7e936a1a.

### Child request exchange

`awid.id_certificate_request` reads and writes the child request and response
files of docs/id-certificates.md §6 exactly as `aw` does, byte for byte, as the
shared vectors in `docs/vectors/id-certificates-v1.json` pin. It is pure: no
registry calls.

- `build_id_certificate_request(*, request_id, invitation_id, id, domain,
  parent, kind, subject_key, signer)` is `aw id parent request` for a first
  certificate. The invitation ID, domain and parent are what the parent's
  invitation fixed; the parent is `{"kind": "identity", "id": ...}` or
  `{"kind": "namespace", "id": domain}` for the namespace root. The caller
  chooses `request_id` and resends the returned bytes on retry; it never
  rebuilds them. The request is checked as the receiver checks it before the
  signer, a `PayloadSigner` holding `subject_key`, is asked once to sign it.
- `id_certificate_request_signing_bytes(request)` is the exact bytes that
  signer signs.
- `parse_id_certificate_request(raw)` reads a request and checks its key proof.
- `parse_id_certificate_response(raw, *, request)` is `aw id parent import`'s
  local check: the strict response shape with every certificate's signature,
  then the request file it answers, the same `request_id`, and a leaf with the
  requested `id`, `domain`, `parent` and `kind` (`request_binding_mismatch`).
  The chain still needs `verify_id_chain` on current status, and a did:aw leaf
  its own registration, before it carries authority.

---

## awid database schema

AWID applies the files in `awid/src/awid_service/migrations/` in filename order
to the `awid` schema by default, with pgdbm module name `awid-service` and
migration table `schema_migrations`. Applied files are immutable because pgdbm
records their checksums. Any schema change after an applied migration is a new
forward migration.

`001_registry.sql` creates the whole schema on a new database: the DID log;
namespaces, with their address-route delivery origin, their parent domain
and parent controller key for ancestor delegation, and their published signed
organisation record; addresses; replacement
announcements; teams and their certificate records, with canonical
`identity_scope`; identity-signed **public** encryption key assertions and
their custody signal (no private encryption keys are stored); digest-bound A2A
delegation and publication records; the team-key-signed team-server record;
the identity tree's registered
identities with their revocation, every registered ID-certificate revision and
the namespace controller epochs ([identity certificates](id-certificates.md));
the namespace controller's `rotate_team_key` acts, kept exactly as signed; and
a per-team tenure counter for the certificate registration transaction, which a
real key change advances under the team lock.

It also holds each address's `name_key`, NOT NULL with no default, and its
active per-namespace index (see **Address occupancy**). It indexes revoked
certificates by `(revoked_domain, revoked_team_name, revoked_at, id)`: the
revocations list selects a name's whole history by those two columns, which
every revoked row carries for its team and which no route changes, so each page
is one ordered index range.

The following inventory is exhaustive for current **AWID application tables
declared by** that migration chain. It intentionally excludes pgdbm's
manager-created `schema_migrations` metadata table.
`scripts/check_sot_source_inventories.py` derives it from the SQL, applies
`CREATE`/`DROP` events, preserves first-creation order, and fails when source
and this list diverge. Current column, constraint, and index authority is the
full ordered SQL, not a copied `001` snapshot.

<!-- BEGIN SOURCE INVENTORY: awid-tables -->
- `a2a_bridge_delegations`
- `a2a_route_publications`
- `did_aw_log`
- `did_aw_mappings`
- `dns_namespaces`
- `id_certificates`
- `id_identities`
- `id_namespace_epochs`
- `identity_encryption_keys`
- `public_addresses`
- `replacement_announcements`
- `standing_feed_entries`
- `standing_feed_head`
- `team_certificates`
- `team_key_acts`
- `team_server_records`
- `teams`
- `team_revocation_lists`
- `team_revocation_positions`
<!-- END SOURCE INVENTORY: awid-tables -->

---

## Health probes

Three unauthenticated routes report the registry's state. None is rate limited.

| Route | Checks | Answers | Use it for |
|---|---|---|---|
| `GET /live` | Nothing | `200 {"status": "ok"}` whenever the process serves requests | Liveness probes and container healthchecks: anything that restarts the process |
| `GET /ready` | Redis, database and configured namespace scope | 200 when all checks pass, 503 when any check fails | Readiness probes, load-balancer routing, start-up ordering |
| `GET /health` | The same as `/ready` | The same response as `/ready` | Monitoring and manual checks |

`/ready`, `/health` and its alias `/ops/health` are one handler. Their body is
`{"status": "ok" | "unhealthy", "version": "<awid-service version>", "checks": {...}}`
with either status code. `checks` holds `redis` and `database` (`"ok"` or
`"error"`), the database `schema` and the `rate_limiter` class in use; failure
details go to the service log, never the body.

When `AWID_SERVED_NAMESPACES` is configured, `checks.namespace_scope` is
`error` while any live namespace lies outside the list and `ok` otherwise.
The registry compares the canonical domain of a namespace registration with
the configured names before controller authorization or registry mutation.
An outside domain receives 403. An in-scope domain still requires the normal
controller proofs. An unset setting leaves registration unrestricted by
deployment scope.

Point a restarting probe at `/live` only. A probe that restarts the process on
`/ready` or `/health` restarts every replica during a Redis or database outage,
into the same outage. The `awid/Dockerfile` and `awid/Dockerfile.release`
`HEALTHCHECK`s probe `/live`; the compose files' healthchecks, which order
start-up, probe `/ready`.

The registry client's `health()` reads `GET /health` and raises `RegistryError`
on the 503. An aweb server's start-up check treats that health report as a
registry it reached, logs a warning and starts.

---

## Configuration

### Environment variables

```bash
# Required
DATABASE_URL=postgresql://awid:password@localhost:5432/awid

# Server
AWID_PORT=8001
AWID_LOG_JSON=true

# Required when this AWID serves aweb; set the same >=32-byte secret on both.
# Generate, for example, with: openssl rand -hex 32
AWID_SERVICE_TOKEN=

# Optional. The largest request body the service reads, in bytes: 413 above
# it, before the body is parsed. Unset, it is 4 MiB, or
# AWID_ROTATE_MAX_BODY_BYTES when that is set higher. A value below the rotate
# limit, or one that is not a positive whole number, refuses to start.
# AWID_MAX_REQUEST_BODY_BYTES=4194304
```

awid has no encryption keys, no custody keys, no signing keys.
It is a public registry. All private key operations happen at
the CLI (BYOD) or the hosted deployment (managed namespaces).

---

## Responsibilities

**Does:**
- Store team name, display name, and public key
- Serve team public keys so verifiers can validate presented certs
- Record certificate revocation events (`revoked_at` on the cert row)
- Serve revocation lists for services to cache
- Require matching team-signed cert blobs for new registrations and publish
  them for cross-machine fetch and recovery; historical blob-free records
  remain readable. Registry row existence is not authorization.
- Serve cert listings for optional dashboard / audit / discovery

**Does not:**
- Hold private keys (no escrow, no custody keys)
- Store aweb receiver-wide message receipts, contact identity bindings, or
  receiver authority cohorts; those are recipient-service PostgreSQL state
- Promise that a receiver will observe an address/key/registry transition within
  60 seconds when an authoritative source suppresses it
- Sign certificates (signing is external)
- Sign on behalf of agents (custody is a hosted deployment concern)
- Use `team_certificates` row existence as the authorization oracle — auth
  is presentation-based: cert signature against team public key + non-
  revocation. A correctly signed, non-revoked cert authorizes its holder
  whether or not the cert was published to awid
- Track certificate expiry (certificates are long-lived)
- Coordinate agents (aweb does this)
- Manage billing (the hosted deployment does this)
- Manage human accounts (the hosted deployment does this)

## Controller HTTP mutation envelopes

Header-authenticated controller mutations are taken only in the covering wire of
[AWID controller requests](awid-controller-requests.md), with explicit protocol
type and configured audience, method, external target and exact request-body
hash. A request in the older form, which left those out, is refused with 401
`covering_request_required`.
New certificate records require a matching complete team-signed blob;
historical records remain readable. Identity custody and controller authority
remain separate, and existing signed body-artifact protocols are unchanged.
