# aweb — Source of Truth

Status: **canonical normative contract for shipped aweb protocol, trust, and
security behavior**.

This is the canonical contract for the OSS coordination server (Python FastAPI)
and the `aw` CLI (Go). Implementers and operators must preserve its normative
authentication, identity, routing, delivery, and compatibility rules.

> **Mechanical inventory contract:** the current application-table and top-level
> REST-router inventories below are checked against ordered migrations and the
> FastAPI application mount source. Endpoint tables in this document describe
> selected normative routes, not an exhaustive OpenAPI listing. The live
> FastAPI `/docs` surface and live `aw <command> --help` remain the mechanical
> endpoint and command inventories. This distinction does not weaken the
> normative protocol or security rules in this contract.

awid (the public identity registry that aweb depends on) is described
in [`awid-sot.md`](awid-sot.md). The public hosted instance of aweb
runs at <https://app.aweb.ai>; anyone can self-host the same OSS server
against any awid registry.

For supporting reference material that does not redefine the contract:
- [`cli-command-reference.md`](cli-command-reference.md) — generated `aw` CLI
  reference; live `aw <command> --help` is direct command authority when
  generation lags
- [`mcp-tools-reference.md`](mcp-tools-reference.md) — MCP tool
  inventory and parameters exposed by aweb's MCP server
- [`self-hosting-guide.md`](self-hosting-guide.md) — operator runbook
  for the OSS stack
- [`identity-key-verification.md`](identity-key-verification.md) —
  normative rules for verifying `GET /v1/did/{did_aw}/key` responses
- [`global-local-identity-routing.md`](global-local-identity-routing.md) —
  supporting SOT for the shipped route-level global/local messaging contract
  and the legacy reachability/conversation-auth cleanup path
- [`product-authority-sot.md`](product-authority-sot.md) — supporting SOT for
  identity custody, addressability, team authority, runtime hosting, app
  portability, and the supported terminal/browser composition paths
- The aweb server's REST API is documented by the live FastAPI
  `/docs` OpenAPI viewer, auto-generated from route signatures.
  There is no hand-maintained `server-api-reference.md` — a previous
  version was deleted as stale drift and should not be recreated.
  Any future need for a human-readable API reference should be
  satisfied by pointing at the `/docs` endpoint.

---

## Principles

1. **awid owns identity and serves verification primitives for team
   membership** (team public keys and revocation list). Cert holders
   carry their own certificates and present them to any verifier. The aweb
   server never creates, stores, or manages identity private keys and never
   decides who is in a team — it verifies presented certs against the team's
   public key + revocation list. The `aw` CLI may orchestrate AWID identity and
   membership operations, but that does not transfer identity authority or key
   custody to the coordination server.
2. **aweb owns coordination.** Mail, chat, tasks, locks,
   workspaces, events. This is the only thing aweb does.
3. **Team certificates are the credential for team-scoped coordination
   endpoints.** Agents authenticate tasks, locks,
   workspace state, and other team-scoped requests with a DIDKey signature and
   team certificate. Identity-scoped mail/chat uses identity-only auth instead;
   a shared-team certificate is delivery authority only where the recipient's
   policy requires it. aweb's MCP server uses team-certificate auth on its local
   CLI mount. Hosted operators may layer additional auth modes (OAuth, opaque
   bearer tokens, etc.) on top of their own MCP surface, but those are
   operator-specific and outside the aweb OSS contract.
4. **team_id is the coordination scope for non-messaging state.** Workspaces
   and presence are scoped to a
   `team_id` (e.g., `backend:acme.com`). **Messaging is
   identity-scoped, not team-scoped.** First contact to a global recipient uses
   a concrete address route (`domain/name`); continuations use stored
   participant route state. Delivery succeeds or fails based on the recipient's
   explicit `inbound_mode`: teams are not the routing scope for delivery, but
   verified same-team membership is delivery authority when the recipient uses
   `team_and_contacts`. See the Messaging section below for the full model.

### Scale rules

1. No request's cost grows with team size, total agents, thread length or
   session count. A read is by key, or a page from a cursor with a fixed
   maximum.
2. A client never downloads a collection to decide about one item. The server
   attaches the evidence to the item, and the client checks signatures and
   bindings.
3. State a client shows over and over (unread counts, pending chats, the
   conversation list) is kept up to date when something is written, not
   recomputed when it's read.
4. A wake names what changed (the kind and the item's id) and never carries
   content. The reader catches up from a durable cursor, so a lost wake costs a
   short replay, not a full re-read.
5. No network call inside a database transaction. No request holds a database
   connection or transaction across a network call (HTTP, registry or Redis);
   the connection-held guard enforces it in every server test run
   (`server/tests/connection_held_guard.py`, covering httpx and redis.asyncio).
6. Every list has a page limit. Every unauthenticated public read has a rate
   limit.

Rule 1 also bounds team-member enumeration: it is a cursor page
(`GET /v1/agents?limit=N`), never on a send, receive or verification path. A
member is read by key ([Agents and presence](#agents-and-presence)).

For rule 6, authenticated coordination reads keep operator-set rate limits
([Rate limiting](#rate-limiting)): for them the rule means bounded cost per
request (rule 1) plus operator quotas, not built-in limits.

---

## Concepts

This section defines the conceptual taxonomy that the rest of the document
operates on: agent vs workspace vs identity vs alias vs address. These
distinctions are load-bearing — collapsing them into a single "agent =
identity = address" notion would muddle the routing, trust, and lifecycle
stories the rest of the spec depends on.

### Agent

An **agent** is a running participant.

- A local CLI runtime is an agent.
- A hosted OAuth MCP runtime is an agent.
- An agent uses exactly one identity at a time.
- An identity may be inactive even when no agent is currently running under it.

### Workspace

A **workspace** is a local runtime container.

- It is represented by a local `.aw/` directory.
- It stores local runtime state and configuration.
- It may also store secret key material for a self-custodial global identity.
- A workspace belongs to one local machine/path, but it may be moved by moving
  the `.aw/` directory.
- A workspace has one active identity. A global-identity workspace may retain
  multiple team membership certificates and aweb workspace bindings, with one
  `active_team` default. A local identity remains single-team.
- Hosted OAuth MCP runtimes do **not** have a local workspace.

Multi-team membership for global identities is shipped behavior.
`.aw/teams.yaml` stores the membership list and active selection;
`.aw/workspace.yaml` stores the matching
per-team coordination bindings. `aw id team list`, `switch`, and `leave` manage
that state, `aw workspace status --all` reads across local memberships, and
most coordination commands accept `--team` as a one-command override without
changing `active_team`. Server-side coordination data remains team-scoped, so a
request still presents the certificate for the selected team rather than
combining authority across memberships.

### Identity

An **identity** is the principal the agent uses for messaging, coordination,
and trust.

Two identity scopes exist:

- **Local identity**: team-local and single-team. Has only `did:key`; it has no
  `did:aw` or public address. A local identity may remain durable across
  sequential runtime sessions. Removing a workspace path does not itself retire
  the membership certificate or release the member name; a local member can
  retire *itself* and release its own name where a team authority can revoke on
  its behalf, which on hosted teams is the cloud (see Lifecycle below).
- **Global identity**: durable, trust-bearing. Has both `did:key` and
  `did:aw`. It may have zero, one, or many public addresses; DID registration is
  independent of address assignment. Supports rotation, archival, and
  controlled replacement.

Trust continuity is only promised for global identities.

### Custody Modes

Global identities have two custody modes:

- **Self-custodial**: the agent holds its own Ed25519 private key locally,
  inside its `.aw/` workspace. Created only from the CLI. Cannot be used by
  hosted OAuth MCP runtimes. Created explicitly via `aw init --global
  --name <name>` — never as a side effect of a default flow.
- **Custodial**: the hosted service holds the encrypted private key. Created
  from the dashboard for hosted/browser MCP use. The dashboard creates
  global custodial identities, not generic "agents".

### Hosted vs BYOT Authority

Customer onboarding has exactly two supported authority shapes:

- **Fully Hosted**: a hosted operator owns namespace/team authority under its
  managed base domain, such as `*.aweb.ai`. That operator may create hosted
  namespaces, team certificates, addresses, and custodial identities. The OSS
  aweb server receives membership/runtime facts when a certified member calls
  `POST /v1/connect`; any additional operator projection adapter is outside the
  OSS server contract.
- **BYOT**: the customer brings the DNS-backed namespace and AWID team. The
  customer holds the namespace controller private key and team controller
  private key. A certified member projects into the OSS aweb server through
  `POST /v1/connect`; neither that path nor aweb stores or uses the customer
  namespace/team controller keys.

Identity custody remains independent of namespace/team authority. A BYOT
customer may use an operator-custodial agent identity, but the operator then
holds only the agent identity signing key. The customer must still authorize that identity into
the BYOT team and namespace with customer-held controllers.

The full onboarding and authority contract lives in
[`byot-onboarding-contract.md`](byot-onboarding-contract.md).

### Membership Facts vs Runtime Projections

AWID is the source of truth for identity, team, and certificate facts.
Aweb stores operational projections of those facts so an identity can
coordinate, receive messages, hold workspace state, and appear in dashboards.

One AWID identity may be a member of multiple AWID teams. Aweb therefore
keeps one `agents` row per team membership projection, not one global row per
`did:key` or `did:aw`. The same identity in two teams has separate team-scoped
aliases, policies, workspace projections, and lifecycle state. Identity-scoped
mail/chat still routes by the authenticated identity and stored participant
route; it must not guess one of those team rows.

The shipped OSS projection path is `POST /v1/connect`:

1. Verify the request signature and presented AWID team certificate against the
   current team public key and revocation view.
2. Ensure the local `teams` projection for the certificate's `team_id`.
3. Find or create the active `agents` projection by `(team_id, did_key)`,
   requiring its alias to match the certificate.
4. Find or create the corresponding team-scoped workspace projection and return
   its binding.

The uniqueness and conflict checks are target-team scoped. The same identity
can therefore connect to another team under that team's valid certificate, but
a different alias for an already active `(team_id, did_key)` or an alias held by
another active key in that team is a conflict. `aw id team add-member` changes
AWID certificate state only; it does not create aweb runtime state until the
member connects. Hosted or self-hosted operators may orchestrate the same
public AWID and connect primitives, but the aweb server does not receive a
namespace/team controller private key or gain certificate-signing authority.

#### Local membership evidence for standing

A standing consumer keeps positive rows for the teams it serves. A new member
establishes a row through the existing live `/v1/connect` check. A replacement
credential goes through that same check. The row binds the selected registry,
team and verified team key to the exact checked credential. A public record
change does not notify the service or trigger a reload. There is no timer over
teams or members.

The [revocation feed](awid-sot.md#registry-revocation-feed) carries opaque
handles. When a verified statement matches an existing positive row, the
consumer can associate the statement's handle with it. Applying a matching
deny retires that credential's local eligibility. Retain the deny even when its
row or statement has never been seen. A later positive row cannot override a
retained deny. The replacement has its own credential and handle.

After a gap, retain the verified applied prefix and the denies that can still
defeat a live statement. Replay the signed missing ranges through a fresh
complete head before accepting new ordinary effects. The work for one observed
head is at most its position minus the retained prefix position in handles,
read in bounded pages.

Without a verified prefix and deny state, establish an admission floor. At a
registry whose feed has marks, ask without a place: the signed answer begins
with the ends of the last hour, and its `after` is the floor. That is enough,
since a statement that can still be accepted was issued within the last 30
minutes, for a member who had not ended then. At a registry without marks, use
the cut of an independently verified fresh complete head observation if one
is available. The range read pages from a supplied position and has no
separate head lookup. Otherwise, a verified unexpired statement from the
selected issuer supplies a starting cut. Fetch and apply the complete signed
suffix after that cut through a fresh head in the background. Refuse while
the floor or suffix is unverified. Keep the floor with the applied cut and
deny state. A statement below the floor refuses and the member can renew it.
Within one history, do not move a verified applied position backward. When the
registry signs that it does not know the server's place, take the place that the
answer names as position and floor, keep every deny, forget the observations,
and accept nothing until a fresh complete head is applied. Never clear an
applicable deny. A statement that is still ahead after a read that began when it
came and applied a complete head is of a history that the registry has lost:
refuse it as `standing_invalid`, and the member's client reads a new one.

Issuance attests a credential live at its cut. Any later termination
advances the feed strictly past that cut, so the verified suffix covers
every deny for a statement at or above the floor. A complete head at the
floor needs no history. Starting from a statement reads at most the
invalidations since its observation, bounded in age by its 30-minute
lifetime when selected. If the required range is unavailable, refuse.
Recovery reads no positive rosters.

On the next ordinary request, verify the retained positive row locally against
each required statement and its recovered feed. A missing or unusable row
refuses. The member can establish it through live connect. Applying a deny
preserves message history and the ownership of runtime projections.

Qualify [cross-issuer standing](team-auth-envelope-v2.md#ordinary-member-standing)
with two registries. Admit the identity to a team under the other issuer and
complete an ordinary request. Revoke the identity's parent at its own issuer.
Once that feed range is applied, the next ordinary request refuses without a
reconnect or a registry read, and a live reconnect refuses on the revoked
chain. Loss of freshness at the identity issuer leaves a member whose
required feeds are fresh able to act. For a binding change that leaves the ID
certificate in place, the new handle refuses against the old row and is
accepted after live reconnect. If the binding changes between the signed
connect request and the live read, an applied deny refuses the old handle.
An ID statement with a wrong digest or signature also fails to set the
handle. A same-issuer connect sets no identity handle.

Also admit a local seat whose nearest registered identity is its machine
at the other registry. The seat signs with its own key, and connect checks
the carried chain from the machine to the seat. Revoke the machine at its
own registry and apply its deny. The seat's next ordinary request refuses.
A same-issuer ordinary request carries the team statement in a one-element
array.

#### A removed person's agents

Removing a person from a team revokes their certificate, and their agents
stop being accepted by the team. A local agent's team certificate names no
person, so the service keeps the link itself. At live `/v1/connect`, when the
member's verified ID chain names a nearest human other than the member, the
service reads the team's certificates and records on the member's row that
person and their active certificate in the team. A row whose recorded person
is not the one its chain names resolves the same way, once, at its next
ordinary request: this covers rows connected before the link was recorded.
The link is recorded only from a verified chain, and a connect that names no
person leaves it in place.

- A person whose certificates in the team are all revoked refuses the
  connect.
- A person who never held a certificate in the team records no certificate,
  and the agent is admitted as before.
- Every ordinary request of a row with a recorded certificate checks it in
  the team's cached revocation list, the read and bound the member's own
  certificate has without member standing, and with member standing on or
  off. A removal reaches a connected agent at its next request within 60
  seconds, 120 at worst. A stream already open ends by its 300-second limit
  and cannot be opened again.
- The refusal is 403 `standing_denied`, "The person this agent answers to is
  no longer a member of this team", distinct from the member's own
  revocation. A revocation list that cannot be read past its outage grace is
  a 503, never an admission.

A revoked ID of the person needs no link: the member's chain no longer
verifies.

The row also keeps the ID directly under the person in that chain, when the
member stands below it (`answers_to_machine_id`): the computer that it came
through. It is written with the person at connect and at the first
ordinary request whose chain shows another. A connect that shows no chain
leaves both in place. A person reads their own from it
(`GET /v1/agents/mine`), so as to find what ran on a computer they lost.

### Alias vs Address

An **alias** is the routing name for a local identity:

- Internal/team scoped (e.g., `alice` within the team)
- Not the external public trust surface
- May be auto-assigned from a pool of standard names
- A local identity has exactly one alias

An **address** is the stable handle for a global identity:

- Only global identities have addresses
- A global identity may have more than one address
- Canonical external form is `namespace/name` (e.g., `acme.com/alice`)
- Public trust semantics attach to the global address, not to local
  aliases
- Address assignment is separate from delivery authorization; aweb delivery is
  controlled by `inbound_mode=open|team_and_contacts|contacts_only`

### Lifecycle: Delete vs Self-retirement vs Removal vs Archive vs Replace

Five distinct lifecycle stories that must not be conflated:

- **Delete**: local workspace-path teardown. It does not by itself retire the
  identity's team membership, revoke its certificate, or release its member
  name.
- **Self-retirement**: a **local** member retires *itself* and its name becomes
  reusable. This is the one case where a delete is a retirement, and it is a
  narrow one: the member authenticates with its own credential, only ever for
  its own name, and only where a team authority can revoke on its behalf. On a
  hosted team the cloud holds the team controller and does exactly that, so
  `aw workspace delete <your-own-workspace>` retires you; the command reports
  `alias_released` for whether the name is actually reusable, which is a fact
  about the certificate and not about the local delete. For a non-hosted local
  member with a local controller key, the CLI saves a prepared receipt before
  deleting its own workspace while its member credential is valid. After the
  service confirms cleanup, the CLI records that result and revokes with the
  team key. A prepared receipt retries the exact workspace cleanup. A confirmed
  cleanup retries only the controller operation. Without the local controller
  key, the implicit workspace path keeps workspace-only deletion and reports
  `alias_released: false` and `alias_released_reason: team_not_hosted`. An external
  identity home keeps the released `team_not_hosted` refusal before any delete.
  Other deletes report `alias_released: false` with a reason.
  Retiring a **global** identity is not this story: global identities outlive
  workspaces, and their names are released by team-authorized removal only.
  Retiring another member is also not this story; that requires an explicit
  team-authorized retirement operation.
- **Removal**: when the team's authority revokes a member's certificate, the
  member is retired at the team's server, at the latest when another key
  connects with its name; its name is then reusable, under a new agent ID,
  and nothing of the old member's mail, chats or tasks passes to the new
  holder.
  - The revocation is the authority, and the server applies it when the name
    is contested. At that connect it reads the holder's certificates in the
    team live at the registry. It retires the holder only when the holder's
    key has at least one certificate there, every one is revoked, and the
    row's own certificate is among them. The registry keeps one active
    certificate per name in a team, but the new agent's certificate is not
    the evidence: the holder's own revocation is.
  - The holder and its workspaces are archived through the lifecycle
    cascade, in the connect's own transaction, and the new agent gets a new
    agent ID. A holder with a current certificate, with none in the
    registry, or whose row records no certificate keeps the name: 409
    `alias_active`. A holder that changed
    between the read and the lock keeps it too. A registry that cannot be
    read is 503 `evidence_unavailable`, never a free name.
  - The name is free at the first connect after the revocation is in the
    registry. Standing is per team: removal from one team frees the name
    there only.
  - A name identifies whoever holds it now; history is told apart by agent
    ID. A member's own mail, chats, events and grants are keyed by agent ID
    or DID, so the new holder reads none of the old member's. A third
    party's views keyed by name or team address can show both holders'
    history under that name, as can a free-text label such as a task's
    assignee. They carry no authority: delivery policy is by DID.
  - A thread with the removed member does not forward to the new holder.
    Continuing it is refused 410 `participant_retired`: "The participant you
    wrote to has left this team; X now names a different member".
- **Archive**: global identity lifecycle cleanup with no continuity claim.
  Stops active participation, keeps history.
- **Replace**: global identity continuity via owner-authorized replacement
  of an assigned public address. Distinct from cryptographic key rotation.
  Used when the owner has lost the key but still controls the dashboard and
  public address surface.

Replacement preserves address continuity (`acme.com/support` keeps working)
but is not cryptographic continuity of the old `did:aw`. Recipients must be
able to distinguish:

- key rotation / signed retirement: continuity vouched for by the old key
- admin-authorized replacement: continuity vouched for by the org/project
  controller, not by the old key

---

## Authentication

### Resource visibility on refusal

When an authenticated caller cannot see a private resource, refusal must be
indistinguishable from a missing ID at the same operation: status, response body
and content type match. Mail conversation reads and continuation, chat history,
read receipts and streams, installed-app team lookups, and cross-team roles and
instructions activation use the shared 404 `{"detail":"Not found"}`. Workspace
heartbeats give the same 404 recovery guidance for missing and cross-team rows,
without echoing the workspace ID. Equality is required per operation; an
operation may retain its own actionable recovery hint.
Conversation participation is checked before its
type or closed/expired state is disclosed. Participants still receive the
existing wrong-type 422 and closed/expired 403 responses.

MCP chat sends likewise return the same `{"error":"Session not found"}` tool
answer for absent sessions and non-participants, including loss of participation
during a hosted signing callback. MCP's tool-result envelope is unchanged.

Authentication failures remain 401. Grant scope and messaging-policy refusals,
public AWID facts, and members lacking operation permission retain their existing
403 behavior. Dashboard JWTs without the requested team receive the generic
403 `{"detail":"Not authorized for this team"}`, without an echoed team ID;
AWID team IDs are public. Same-team workspace owner-permission checks and an
owner's deleted-workspace response are unchanged.

### HTTP request compression

The aweb HTTP app decodes `Content-Encoding: gzip` before logging, body hashing
and authentication. Signed request body hashes cover the decoded original bytes.
Both compressed input and decoded output are limited to 1 MiB, across all gzip
members: oversized input or output returns 413, corrupt or truncated gzip 400,
and unsupported encodings 415. All HTTP responses advertise
`Accept-Encoding: gzip`, including `/health` and error responses. Decoding strips
`Content-Encoding` and `Transfer-Encoding` and sets the decoded `Content-Length`.
Absent or `identity` encoding passes through unchanged, with no added body cap.

Clients must discover support from the target server before compressing writes,
and send bodies plain when either the original or compressed size exceeds 1 MiB.
This preserves existing large plain writes; those remain subject to upstream
firewall content filtering. Embedding apps must wrap their outer stack too; see
the [server embedding guidance](../server/README.md#http-request-compression).

### Request format

aweb has three authentication classes:

- **Team-certificate auth** for coordination and team-scoped routes:
  `Authorization`, `X-AWEB-Timestamp`, `X-AWEB-Signed-Payload` and
  `X-AWID-Team-Certificate`.
- **Identity-only auth** for identity-scoped messaging routes:
  `Authorization`, `X-AWEB-Timestamp`, `X-AWEB-Signed-Payload`, and optional
  `X-AWEB-DID-AW`. A
  global caller must send its `did:aw`; a local caller omits the header.
- **Identity-grant auth** for messaging routes only: a session key acting
  as a durable identity under a scoped, expiring, revocable grant.
  `Authorization: AWEB-Grant DIDKey <session did:key> <sig>`,
  `X-AWEB-Grant-ID`, `X-AWEB-Timestamp`, and a **mandatory** request-bound
  `X-AWEB-Signed-Payload` (canonical JSON `{v: 1, auth: "identity-grant",
  method, path, grant_id, body_sha256, timestamp, aud}`). The server
  requires the grant row (`identity_session_grants`) to be unrevoked and
  unexpired, the session `did:key` to match the registered
  `grant_did_key`, and the request to fall inside the grant's scopes
  (`mail.read`, `mail.send`, `chat.read`, `chat.send`, `events.read`,
  `coord.read`, `coord.write`, `presence.write`, `contacts.read`,
  `contacts.write`; `GET /v1/agents`, `GET /v1/agents/by-alias/{alias}` and
  `GET /v1/agents/by-did/{did}` are allowed for recipient resolution).
  Everything else — including minting grants, revoking another grant, session
  leases, and team lifecycle — is refused. Actions resolve
  to the subject identity for attribution and carry typed grant provenance;
  `certificate_id` is not overloaded with grant ids. Grants are minted and
  revoked under team-certificate auth via `/v1/identity-grants`; a grant can
  also [revoke itself](identity.md).

```
Authorization: DIDKey <did:key:z6Mk...> <base64-signature>
X-AWEB-Timestamp: <RFC 3339 UTC timestamp, e.g. 2026-04-09T08:47:23Z>
X-AWID-Team-Certificate: <base64-encoded certificate JSON; team auth only>
X-AWEB-Signed-Payload: <base64url canonical JSON, request-bound v2>
X-AWEB-DID-AW: <optional did:aw; global identity-only auth only>
```

A missing grant in the selected team, or a missing or expired session lease,
is a resource-not-found result. Clients preserve that refusal rather than
claiming the server version is unsupported. Only the router's missing-endpoint
answer (`{"detail":"Not Found"}`) supports the minimum-server diagnostic; that
diagnostic ends with an action to upgrade the server or select the intended
service URL.

Both forms of auth sign one envelope, the request-bound v2 of
[team-auth-envelope-v2](team-auth-envelope-v2.md): canonical JSON containing
`v: 2`, `aud`, `method`, the raw request `path` including query, `body_sha256`,
`timestamp`, and `team_id` for a team certificate or `did_aw` for an identity
alone, carried byte-for-byte in `X-AWEB-Signed-Payload`. A request without that
header is refused with HTTP 401.

The server verifies every one of those values against the live request. The
signed timestamp has a 300-second skew window and there is no nonce store, so
this is a request-integrity envelope, not a replay-proof one: an identical
signed request can be replayed inside the accepted window.

For identity-only auth, `did_aw` is exactly the trimmed
`X-AWEB-DID-AW` value, or the empty string when the header is absent. A global
caller sends the header; the server resolves that DID through AWID and requires
its current `did:key` to match `Authorization`. A local caller omits it, signs
the empty value, and remains bound by its `did:key` plus an unambiguous local
runtime projection. These messaging routes do not require a team certificate.

Identity-scoped messaging routes route by authenticated DID and address, not
by local team membership. If a global `did:aw` has multiple active local
team rows, messaging by DID/address must proceed without selecting a team
context. Team-scoped operations and alias-scoped coordination still require a
team certificate or another unambiguous team selector, and must reject
ambiguous identity-only context rather than guessing a team.

The `X-AWEB-Timestamp` header carries the signed request timestamp in
RFC 3339 UTC format. Servers reject requests outside the allowed clock-skew
window of +/-300 seconds against the server wall clock.

Canonical JSON means:

- keys sorted lexicographically
- compact separators with no extra whitespace
- UTF-8 encoded bytes

The `Authorization` signature bytes are base64 encoded using the
standard RFC 4648 alphabet with no `=` padding.

The `X-AWID-Team-Certificate` header is a team membership certificate
issued by the team controller at awid. A base64 team certificate is on
the order of 500–1000 bytes and is included on every request that uses
team-certificate auth, not identity-only requests. For long-lived SSE
connections this is a one-handshake cost
and negligible. For high-frequency unary HTTP requests it adds
sub-millisecond and bytes-of-overhead per call. v1 ships with
cert-on-every-request; if measured workloads show the per-request cost
is material, a session-token shortcut may be added later, but the cert
remains the canonical credential.

### Verification (local crypto plus registry reads)

1. Parse `Authorization` → extract did:key and signature, then enforce the
   signed timestamp's ±300-second skew.
2. Compute the request-body SHA256 digest.
3. Decode `X-AWEB-Signed-Payload` as canonical v2 (a missing header is
   refused) and bind all request fields listed above. Verify the Ed25519
   signature over the presented canonical bytes.
4. Decode `X-AWID-Team-Certificate`; resolve the current team public key from
   AWID; verify the controller signature; require
   `certificate.member_did_key` to match the signing did:key; and reject a
   certificate listed in AWID revocations.
5. For identity-only auth, a non-empty signed `did_aw` must resolve to the
   signing key and binds a global caller; an empty value binds a local caller by `did:key`, with local
   projection lookup required to be unambiguous. No team certificate is
   required for that path.
6. Team-certificate routes extract coordination `team_id`, alias, identity
   scope, and certificate id from the verified certificate. They then resolve
   the matching active aweb runtime projection.

Signature and certificate checks are local crypto. Team-key and revocation
reads use AWID; they are Redis-backed cache reads only when aweb was started
with Redis, as described below.

### Caching from awid

Current standalone and library application startup requires Redis and constructs
AWID's `CachedRegistryClient`, sharing entries across every aweb instance using
that backend. The internal client builder has an uncached fallback for direct
library/testing use, but no standard server startup mode omits Redis; operators
must plan around the cache policy below.

The cached client applies separate policies to the two team-auth inputs:

- **Team metadata** from
  `GET /v1/namespaces/{domain}/teams/{name}` supplies the current
  `team_did_key` and dashboard `visibility`.
- **Revocations** from
  `GET /v1/namespaces/{domain}/teams/{name}/revocations` supplies revoked
  certificate ids.

Team metadata is fresh for **600 seconds (10 minutes)** and remains available
for one additional 600-second stale-while-revalidate window. Revocations are
fresh for **60 seconds** and have one additional 60-second stale window. A read
during a stale window returns the stale value and schedules a background
refresh. Revocation refresh always fetches the complete paginated set: the
registry's timestamp-only `since` parameter is not a safe commit cursor because
PostgreSQL timestamps a transaction before a possible row-lock wait. These
values come from `_TEAM_METADATA_CACHE_TTL_SECONDS`,
`_TEAM_REVOCATIONS_CACHE_TTL_SECONDS`, and `_STALE_MULTIPLIER` in
`awid/src/awid/registry.py`. The checked source facts are:

<!-- BEGIN SOURCE INVENTORY: aweb-awid-cache -->
- `team_metadata_fresh_seconds=600`
- `team_metadata_stale_seconds=600`
- `team_revocations_fresh_seconds=60`
- `team_revocations_stale_seconds=60`
<!-- END SOURCE INVENTORY: aweb-awid-cache -->

Identity-only auth uses separate Redis entries for the current `did:aw` key and
its reverse address list. Each is fresh for 300 seconds and retained for one
additional 300-second stale window. A fresh key-and-address cache hit makes zero
AWID HTTP requests. During the existing stale window, a previously verified key
may continue to authenticate only when it equals the request's signing key;
refresh runs in the background, and an upstream 429 does not widen the window.
Once Redis expires the entry at 600 seconds, an unsuccessful refresh fails the
request. A signing key that differs from the cached binding always forces a
foreground current-key read; 429 or registry unavailability on that read fails
closed and never turns the differing key into an accepted binding. Thus stale
handling can extend an already verified binding within the shipped bound, but
cannot accept a new binding.

The aweb server requires `AWID_SERVICE_TOKEN` at startup. Its RegistryClient
sends it in `X-AWID-Service-Token` only to the exact configured home registry.
AWID may use it as a confidential same-operator read capability for private-team
metadata, enumeration, certificate history, member references, and revocations.
This is how server-side membership verification and reconciliation read a
private team without possessing a member key. The credential authorizes no
write. It also
exempts the `did_key`, `did_addresses`, and `revocation_list` reads from public
IP limits; the revocation list is refreshed per team per minute as the input to
membership enforcement (aweb-abfn/abfp). The client never forwards it to
DNS-discovered external registries. A missing or empty token fails aweb startup
with a generation/remediation instruction; a coupled Compose deployment fails
during configuration before creating containers. AWID emits
`awid_service_credential_rejected` when a presented token is wrong. Operators
count that stable event through log/Sentry telemetry. Rotating this shared
secret is a coordinated two-service configuration change.

Redis certificate-history entries are partitioned by read authority: anonymous,
a digest of the exact service capability, or the signing `did:key`. The raw
service secret is never a cache-key component. Certificate mutations invalidate
every authority partition for that team, so an authorized private read can
never populate an entry later served to an unsigned or differently authorized
caller.

**Team-key rotation.** AWID rotates a team key at
`POST /v1/namespaces/{domain}/teams/{name}/rotate`. The controller-key cache
refreshes synchronously after 60 seconds, independently of the longer-lived
team metadata cache. Old-key certificates retain this freshness behavior and
the existing registry-outage grace; a successful cached-key verification adds
no signature-failure refresh reads.

Only a certificate signature failure under the registry-resolved cached key
may trigger an early `get_team_public_key_fresh` read. An unchanged key, a
failed read, or a suppressed attempt keeps the original 401 and never renews
the cached key's fetch timestamp. A changed key is cached at its fetch time;
the certificate is checked again under that key. Only if those checks pass is
the team's revocation set read fresh and checked before admission. A malformed
certificate, member-key mismatch, unknown team or revoked certificate does
not trigger a signature-failure refresh. The certificate's claimed key never
establishes authority.

The cached client shares each team's in-flight refresh among its callers,
even when an attempt lasts longer than the cooldown. A five-second Redis
`SET NX` admission window, starting before the attempt, bounds added key
refresh reads across workers to **12 per team per minute**. Redis admission
failure suppresses the refresh. This is per discoverable real team: a normal
cache miss can discover and cache a team's key before signature verification.
Those existing normal cache reads are separate from the added refresh budget.
The OSS request middleware does not impose a per-client limit before team
authentication, so an auth-failing request is not counted by a global client
rate limiter here. Hosted proxy admission is deployment policy.

**Registered-certificate cache misses.** In strict registration mode, a
correctly signed, unrevoked presented certificate absent from the cached
all-certificates list gets a fresh registry check before verification
continues. The first miss opens a five-second window and refreshes the
complete list. During that window, up to 16 additional misses per registry
and team can look up the exact certificate's status. A successful point read
is cached separately within the team and reader's cache partition for at
most 60 seconds. A definitive absence answers 401 `unregistered` and is
cached for two seconds. A revoked certificate is refused as revoked. An
active result from either read goes through the same check of the server's
admitted team key before verification continues. Point reads do not change
the age or completeness of the list.

Once all 16 point slots are spent, remaining misses can share the next
complete-list refresh within the original request. An earlier list can
confirm presence. Its omission can establish absence only if the list read
began after the miss reached Redis. Workers share only an exact certificate's
standing from this refresh. The complete list remains in the authorized
reader's cache. One Redis admission counter bounds list and point reads
across workers. Each list producer has the registry
client's timeout, and requests can wait up to one additional window when the
point budget is spent. Redis failure, timeout or failed fresh authority
answers transient 503. Already registered certificates in the normal list
take the existing path without a new admission check.
Bad request signatures spend neither refresh budget; bad certificate
signatures spend only the existing key-refresh budget. A newly valid
certificate after key rotation still requires fresh revocations, including
when that certificate also misses the registered list. This changes no
registration-mode activation or revocation freshness policy.

**Revocation.** Against an honest, available registry, a newly revoked
certificate may continue to verify for at most the 120-second fresh-plus-stale
window. During a registry failure only, the revocation tier may serve the last
known set while its data is at most 15 minutes old, with warning telemetry; it
then fails closed. The outage grace is not a normal refresh interval.

---

## Database schema

aweb uses a single PostgreSQL schema: `aweb`.

### Migrations

Migrations live at `server/src/aweb/migrations/aweb/NNN_name.sql`.
The `pgdbm` migration manager applies them in order against the
`aweb` schema with `module_name='aweb-aweb'`. Each applied
migration is recorded in `aweb.schema_migrations` with its
filename and a checksum of the file contents.

**Deployed migrations are immutable.** Once a migration has been
applied to any database (staging, prod, or even just landed on a
branch ahead of you), the checksum is recorded. Editing the file
trips pgdbm's checksum guard on the next apply attempt — the
manager refuses to apply, and the only path off that state is a
destructive schema cutover.

The recovery path for any post-apply adjustment is **always a new
forward migration**, never editing an existing one. Concrete cases:

- **Constraint addition fails** because pre-existing data violates
  the constraint: file `NNN+1_repair_then_constrain.sql` that
  data-repairs offending rows first, then adds the constraint.
- **Migration partially applied** (e.g., DDL succeeded but a row
  insert mid-way failed): file a new migration to complete the
  intended state. Don't try to edit the failed one to "patch up."
- **Default value needs to change** for an already-applied column:
  file a new migration with `ALTER COLUMN ... SET DEFAULT`.
- **Table or column needs renaming**: file a new migration with
  the rename. Don't edit the original CREATE TABLE.

The principle holds across every deployment using pgdbm (the aweb server,
AWID service, and any hosted operator schema). Once shipped, immutable.

`001_initial.sql` creates the whole schema on a new database. It includes the
per-session chat numbering (`chat_sessions.last_seq`, `chat_messages.seq` and
`chat_read_receipts.seq`, with the triggers that number every write), and these
indexes:
- `app_events.created_at`, `control_signals.consumed_at` and
  `federation_mutation_outbox.delivered_at`, which
  [`aweb delete-dead-rows`](#garbage-collection) reads by;
- `idx_messages_legacy_created_id` on `messages (created_at DESC, message_id
  DESC)` for rows without a conversation ID;
- `idx_workspaces_agent`, `idx_chat_sessions_wait_started_by` (open waits only)
  and `idx_identity_grant_liveness_workspace`, which serve an agent's leave, the
  roster's grant liveness and the workspace activity read;
- `idx_messages_recipient` on `messages (to_did, created_at)`, which reads a
  reader's whole mailbox by recipient; `idx_messages_inbox` covers only unread
  mail.

### Current table inventory

The following list is exhaustive for current **aweb application tables declared
by** the ordered component migration chain. It intentionally excludes pgdbm's
manager-created `schema_migrations` metadata table.
`scripts/check_sot_source_inventories.py` derives the list from
`server/src/aweb/migrations/aweb/*.sql`, applies `CREATE`/`DROP` events,
preserves first-creation order, and deduplicates guarded repeated creation
(currently `chat_message_reads` in the orphan guard and its canonical
migration). Column, constraint, and index
authority remains the ordered SQL itself; this SOT does not duplicate that DDL.

<!-- BEGIN SOURCE INVENTORY: aweb-tables -->
- `agent_encryption_keys`
- `agents`
- `app_event_subscriptions`
- `app_events`
- `app_hook_bindings`
- `app_install_admin_audit`
- `app_installation_requests`
- `app_installation_verifications`
- `audit_log`
- `chat_message_reads`
- `chat_messages`
- `chat_participants`
- `chat_read_receipts`
- `chat_sessions`
- `contacts`
- `control_signals`
- `conversation_participant_successions`
- `conversation_participants`
- `conversations`
- `federation_address_authority_cohorts`
- `federation_authority_fences`
- `federation_authority_leases`
- `federation_authority_permits`
- `federation_authority_results`
- `federation_authority_token_buckets`
- `federation_did_checkpoints`
- `federation_mutation_outbox`
- `identity_grant_liveness`
- `identity_session_grants`
- `lifecycle_side_effect_outbox`
- `local_human_successions`
- `maintenance_leases`
- `message_attachments`
- `message_ingress_receipts`
- `messages`
- `repos`
- `session_admission_leases`
- `team_app_emit_keys`
- `team_app_event_types`
- `team_app_install_admins`
- `team_app_install_counters`
- `team_app_installs`
- `team_app_keys`
- `teams`
- `workspaces`
- `team_admission_requests`
- `contact_domains`
- `mail_unread_totals`
- `mail_summary_backfill`
- `recipient_change_heads`
- `recipient_changes`
- `chat_participant_state`
- `chat_listener_horizons`
- `replacement_announcements`
- `mail_thread_state_backfill`
- `conversation_thread_lines`
- `machines`
- `agent_states`
- `automations`
- `automation_runs`
- `automation_reports`
- `conversation_newest_mail`
- `mail_thread_backfill`
<!-- END SOURCE INVENTORY: aweb-tables -->

`maintenance_leases` holds one row per periodic
maintenance stage. A serving process runs the stage only after it claims the
row's passed interval, so the processes of one deployment run it once per
interval between them.

Local human succession uses two tables:

- `local_human_successions` records authorized local human predecessor identities and their successors.
- `conversation_participant_successions` scopes predecessor target and historical attribution evidence to existing mail threads.

Installation identity and management use these tables:

- `team_app_install_counters` keeps the last issued generation for each team and
  app, surviving installation and team deletion so generations are never reused.
- `app_installation_requests` stores members' pinned installation requests and
  their approval or decline; a pending request grants no authority.
- `app_installation_verifications` queues origin-verification jobs and records
  worker leases and results, keeping network fetches outside HTTP requests and
  installation locks.
- `team_app_install_admins` stores operator-managed owner/admin grants for
  standalone installations, including their revocation state.
- `app_install_admin_audit` records local operator grant and revoke actions,
  including explicit forced removals.

Mail and chat read state and recipient replay use these tables, maintained on
write so that reads take a page of rows instead of counting history:

- `mail_unread_totals` keeps each recipient's unread mail count.
- `mail_summary_backfill` records the single bounded backfill of the mail
  activity and unread state for rows that existed before migration 009;
  readiness waits until its phase is `done`.
- `mail_thread_state_backfill` records the single bounded backfill of each mail
  thread's state pointers (migration 023) of the versions before migration 034.
- `mail_thread_backfill` records the one after it, of the pointers and of what
  waits in a thread; readiness waits until it is `done`.
- `conversation_thread_lines` points, per mail thread and line key, at the
  newest quiet thread line of the keys whose newest line holds (migration
  024; [Thread lines](mail-and-chat.md#thread-lines)).
- `conversation_newest_mail` points, per mail thread, sender and fact, at the
  newest mail that tells [what waits in a thread](mail-and-chat.md#what-waits-in-a-thread)
  (migration 035). `conversations.unfolded_mail` (migration 034) counts
  the thread's mail that no server has folded into this and the state pointers.
- `recipient_change_heads` keeps each recipient's last change sequence number.
- `recipient_changes` records each recipient's committed changes (mail, chat,
  reads, sessions, control signals, app events and subscriptions, and passive
  mail) in sequence order, for cursor replay on `GET /v1/events/stream`.
- `chat_participant_state` keeps one row per chat session and participant: its
  read watermark, its unread count, the session's latest message and, while a
  wait runs in the session, when that wait expires.
- `chat_listener_horizons` records, per participant and session, until when a
  chat wait in that session may still be listening. The event stream reads it
  with `chat_participant_state`'s wait expiry to resume chats after a wait. It
  is a time-limited hint with no foreign key, so opening a wait never waits on
  rows a send transaction holds.

The server also applies the hooks kit's own migration module, `aweb_naapp_hooks`
(`aweb_naapp/hooks/migrations/*.sql` in the aweb-naapp release that
`server/uv.lock` pins, from
[awebai/naapp](https://github.com/awebai/naapp/tree/main/naapp-lib/src/aweb_naapp/hooks/migrations)),
to the same `aweb` schema, after its own chain, at startup and so on every
upgrade. It is one implementation shared with the naapps that verify owner
acts, not a copy in core's chain, and pgdbm records it under its own module
name. `server/tests/test_sot_kit_tables.py` checks this list against the
installed migrations. Its tables:

<!-- BEGIN SOURCE INVENTORY: aweb-kit-tables -->
- `owner_act_nonces`
<!-- END SOURCE INVENTORY: aweb-kit-tables -->

---

## API routes

### Mounted REST router inventory

The exhaustive top-level REST router inventory below is derived from
`app.include_router(...)` calls in `server/src/aweb/api.py` and checked by
`scripts/check_sot_source_inventories.py`. Names are module/family names, not a
promise that the selected endpoint tables later in this document list every
operation. `/mcp` is an ASGI mount and therefore is intentionally not a REST
router entry.

<!-- BEGIN SOURCE INVENTORY: aweb-routers -->
- `attachment`
- `agents`
- `apps`
- `hook_bindings`
- `app_hooks`
- `connect`
- `chat`
- `dashboard`
- `contacts`
- `conversations`
- `events`
- `federation`
- `identity_grants`
- `messaging`
- `mail_changes`
- `messages`
- `session_leases`
- `service_registration`
- `team_admission_requests`
- `agent_states`
- `automations`
- `workspaces`
<!-- END SOURCE INVENTORY: aweb-routers -->

### Bootstrap and team metadata

| Route | Purpose |
|-------|---------|
| `POST /v1/connect` | Agent connects with certificate. Auto-provisions team + agent if needed. Returns workspace binding info. Called by `aw init` under the hood. |
| `GET /v1/team` | Get team info (team_id, team_did_key, member count). |
| `POST /v1/teams/admission-requests` | A member's machine asks the holder of the team's key to admit an agent of theirs, or an agent to let it leave, and reads the answer by sending the same body again. |
| `POST /v1/teams/admission-requests/holder` | The holder of the team's key gives its signed answers and takes the requests that wait for one. |
| `GET /v1/usage` | Per-team usage metrics. Query params: `team_id`, `since`, `until`. Returns `{messages_sent, active_agents}`. Auth: dashboard JWT via `X-Dashboard-Token`, not team certificate. Intended for operator billing and metering rather than agent traffic. |

A team admission request is signed by the machine and ends sixty seconds after
it was made. The service keeps one for each agent, only from a machine directly
under a member whose certificate is current, and gives the holder the machine's
exact bytes. It decides no admission: the answer is the holder's, signed by the
team's key, and stays readable for an hour after the request ended. Where more
than one computer holds that key, each holder is given the request and the first
answer is kept, so a holder that finds the agent let in by another sends none.
Each signed text opens with its own type (`aweb.team-admission-request/1`,
`-list/1` and `-answer/1`), and names the team; the list and the answer name the
service too.
A request dated more than thirty seconds from the service's time is refused as
`clock_wrong`. `teams.key_holder_name` is what the holder calls itself, so that
a machine can say whose computer it waits for.

An agent leaves by the same routes: its own key signs a request
(`aweb.team-leave-request/1`) that carries its certificate in the team, local
and current. The holder's answer to it names no certificate; the team's
registry says whether it has left.

### Messaging

Messaging is **identity-scoped**: global first contact uses a concrete
address route (`domain/name`), and continuations use stored participant route
state. The sender proves their identity via a DIDKey signature. Delivery
succeeds or fails based on the recipient's explicit `inbound_mode`; verified
shared team membership authorizes delivery when the recipient uses
`team_and_contacts`.

**Two independent layers control addressing and delivery:**

1. **Address resolution (awid):** can the sender resolve the recipient's
   concrete address to `did:aw`, current `did:key`, and address-route delivery
   origin? Legacy address visibility metadata is compatibility/audit state only
   and is not live delivery authorization.

2. **Messaging visibility (aweb):** can the sender deliver a message
   to the recipient? Gated by the recipient's `inbound_mode` field.
   `open` accepts valid senders after identity/route binding;
   `team_and_contacts` accepts verified same-team members plus exact active
   identity contacts for the verified sender address.

**Which registry answers.** One rule decides for every domain that the server
reads: an address that it sends to, a contact, a sender's address, a foreign team
that connects.

- The registry that the domain's nearest `_awid` record names answers. The record
  may be a parent's, up to the registrable domain, and its controller plays no
  part in the choice.
- With no record, or one that names no registry, the server's own registry
  (`AWID_REGISTRY_URL`) answers. No public default does.
- A look-up that fails selects no registry: the read is unavailable (`503`). A
  record that cannot be read, or that names the frozen `https://api.awid.ai`
  while the server is configured with another, is refused.

`AWEB_REGISTRY_DISCOVERY` is `dns` (this rule, the default) or `own`: a closed
world, where the server's own registry answers for every domain and nothing is
looked up. Any other value refuses start-up, and the server logs at start which
registry it uses. A registry that a record names is reached only over `https`, at
public addresses that are checked before the connection. The server's own may be
private, since its operator named it; that admits no message delivery there.

A server looks a domain up at most once in 60 seconds, for all of its processes
that share a Redis; without Redis, each read looks it up. A domain that moves to
another registry is therefore read at the old one for up to 60 seconds. A failed
look-up is not kept.

A permanent ID names no domain. The server reads it at its own registry, and one
that is not there is not known here.

**Strict cross-registry sender authority:** the receiver's configured home AWID
client continues to serve its own identities, teams, and ordinary same-registry
reads. A global sender from an external registry is verified through a separate
strict external-address path selected only by the client-signed sender address.
Wrapper registry hints, general caches, TOFU pins,
and bare `did:aw` never select external authority. The path verifies DNS
controller, exact namespace/address/DID/key/origin, and a genesis-anchored DID
log before PostgreSQL compare-and-swap commits the checkpoint and complete
address-authority cohort. `POST /v1/federation/messages` is the single inbound
route for plaintext-v1 and encrypted-v2. It verifies protected sender bytes
before external work: plaintext uses `signed_payload.from`, encrypted-v2 uses
`encrypted_envelope.from.address`, and any wrapper address must match. A missing
wrapper is filled only for a protected `domain/name`; a historical protected DID
continues only through its exact stored participant locator. Sender origin is
derived from verified evidence when absent and must match that evidence when
present.

A committed cohort may be reused for at most 60 seconds. The setting
`AWEB_FEDERATION_AUTHORITY_REUSE_SECONDS` defaults to 60 and accepts only 1..60.
Expiry forces the complete DNS/namespace/address/key-or-log/origin read.
This is only a receiver reuse ceiling: it is not a revocation, reassignment,
rotation-detection, or global freshness SLA. DNS or registry authority can
suppress an unseen transition indefinitely by continuing to serve an old but
cryptographically valid state. PostgreSQL is the shared authorization and
coordination store; Redis and process-local caches are not an outage fallback,
so coordination failure fails cross-registry ingress closed.

Same-registry outbound resolution first checks locally visible recipients and
keeps the signed address/DID/key/origin contract before registry resolution.
Local `did:key` continuation remains compatible only through an exact active
conversation/session participant and learned route; unknown local first contact,
route injection, and incompatible target current keys fail closed. Target
registry dependency failure returns
`federation_authority_coordination_unavailable` (503, retryable) with exception
logging preserved.

**Outbound delivery transport:** federated mail and chat leave through one
function, `deliver_federated_message`, and one transport,
`aweb.federation.transport`. The delivery origin comes from a registry record or
a stored participant route, so the transport admits it before any connection:
the origin is `https` and named by host, the host is resolved once, and every
answer is a public address (loopback, private, link-local, shared CGNAT,
unique-local, multicast, reserved, unspecified and IPv4-mapped forms of those
are refused; one refused answer refuses the name). Both readers apply the same
explicit tables, which are conservative rather than a restatement of the IANA
classification. An IPv4 answer is refused in `0.0.0.0/8`, `10.0.0.0/8`,
`100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`,
`192.0.0.0/24` (except `192.0.0.9` and `192.0.0.10`), `192.0.2.0/24`,
`192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`,
`224.0.0.0/4` and `240.0.0.0/4`. An IPv6 answer is admitted only inside
`2000::/3`, and refused there in `2001::/23` (except `2001:1::1`,
`2001:1::2`, `2001:3::/32`, `2001:4:112::/48`, `2001:20::/28` and
`2001:30::/28`), `2001:db8::/32`, `2002::/16` and `3fff::/20`; so the
transition prefixes that embed an IPv4 address (NAT64 `64:ff9b::/96` and
`64:ff9b:1::/48`, 6to4, Teredo) and site-local `fec0::/10` are refused. The connection goes to an
admitted address, trying the answers in order until one accepts a connection,
while TLS verification, SNI and `Host` name the origin; proxy
settings in the environment are not read, redirects are not followed, each
delivery resolves and checks again, and no connection outlives its response.
Before the transport is used, `deliver_federated_message`, which every federated
mail and chat send calls, applies the operator's `AWEB_FEDERATION_OUTBOUND`
(`aweb.config.get_federation_outbound`):
- unset or empty delivers wherever the transport admits, as before the setting
  existed;
- `off` delivers nowhere;
- a comma-separated list of origins, canonicalised as delivery origins are and
  compared for equality, delivers only to those.
A refused send raises `FederatedDeliveryRefused`, which reaches the sender as
`403` with `Federated delivery to <origin> is refused: AWEB_FEDERATION_OUTBOUND
is off` (or `does not list this origin`), before any resolution or connection.
An unreadable value refuses start-up through `get_settings` naming the entry,
and refuses every send (`is not a valid setting`) where settings were never
loaded.

Routes and MCP tools both take the transport from the federation authority, which
shares its resolver, origin policy and trust anchors with strict registry reads
(`docs/vectors/federation-origin-ip-v1.json`). `http` origins, address literals
and non-public answers are admitted only under the isolated-development
conditions of that vector: `APP_ENV=development`, `AWEB_FEDERATION_TEST=1`, and
both this server's public origin and the destination host isolated (a
single-label name, `localhost`, `*.localhost`, `*.test`, `*.test.local`, or a
loopback literal). Outside those conditions, an operator admits private
delivery origins only by listing them, comma-separated, in
`AWEB_FEDERATION_PRIVATE_DELIVERY_ORIGINS`: each entry is one exact origin
named by host (`https://host[:port]`), canonicalised as every delivery origin
is and compared for equality, never a CIDR, wildcard or pattern; an invalid
entry refuses start-up naming the entry, and unset or empty admits none. A
listed origin's answers may each be public or in `10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` or `fc00::/7`
(`PRIVATE_DELIVERY_NETWORKS`; an IPv4-mapped answer is judged by its IPv4
address), and one answer outside those refuses it, so loopback, link-local,
unspecified and the other special-purpose ranges stay refused; every other
check above still applies to it. Only the delivery transport receives the list:
ID-tree registry reads call the same address admission without it, and awid's
registry client is not given it, so registry reads keep requiring public
answers. A delivery is bounded to 10 seconds, a 10 MiB success body
and a 64 KiB error body. A failed delivery reaches the sender as the status and
one fixed reason: `delivery_origin_refused` (the origin is not `https` named by
host), `delivery_address_refused` (an answer is not admitted; the server also
logs a warning naming the origin and the setting),
`delivery_origin_unreachable`, `delivery_timeout`, `delivery_unavailable` (the
server has no delivery transport and makes no request), a response-bound reason,
`HTTP <status>`, or the remote's `reason` when it is a federation reason from
[`federation-error-reference.md`](federation-error-reference.md). Other text the
remote answers, on an error status or on a success answer that is not a JSON
object, is logged at a bounded length and is not returned.

**Receiver-wide replay identity:** every accepted local or federated mail/chat,
plaintext or encrypted, claims one `message_ingress_receipts` row keyed solely
by `message_id`. An exact federated canonical-envelope retry returns the stored
established result with no duplicate effects. Local-path and historical receipts
are `legacy_unreplayable`: they are never federation/cross-kind replay authority
and permanently block a later insert claim after message deletion. Existing
local API idempotency may still return its row before attempting an insert.
Reusing the UUID with any different kind, sender, target,
conversation/session, signature, signed payload, or protected encrypted bytes
returns `federation_message_replay_conflict`. Receipt, message,
conversation/session, participant, contact, route, and durable
`federation_mutation_outbox` effects commit atomically. Historical backfill that
cannot reconstruct the original envelope records `legacy_unreplayable`; any
attempt that reaches a new receipt claim conflicts, and an existing historical
mail/chat UUID collision stops migration for explicit operator repair. Receipt
permanence prevents UUID reuse after message GC.

**Read semantic (authoritative): mail is marked read when it is PRESENTED to
the agent — never on transport-send alone, and never withheld under a
never-ack policy.** Presentation is surface-specific but always concrete: the
Claude MCP channel notification is the presentation (ack at notification); Pi
acks after `pi.sendMessage` accepts the injection. The failure mode is a rare host-drop between
transport-send and presentation, and it splits into two sub-cases that recover
differently. If the transport send itself fails, the ack is skipped, the message
stays unread, and the next reconnect re-fetches it (the inbox pulls unread only)
— auto-recovered. If the transport send succeeds and the ack fires but the
process dies before the harness presents the message, the message is already
read server-side, so an unread-only reconnect does NOT re-fetch it and it is
absent from the unread inbox; its content is still on the server and reachable
via `aw mail show --message-id <id>` or a read-inclusive view, but it is not
auto-recovered.
(Auto-surfacing that second sub-case on reconnect was considered and
deliberately rejected: re-delivering already-read mail would reopen the
replay/double-action hazard, and a crashed agent recovers procedurally on
restart, so singling out one message would dress a general crash up as a
delivery defect. See default-aaka.) Acking before presentation (the original defect) risks
silent message loss; never acking (manual-only) leaves mail unread so the server
re-delivers it on every reconnect — the replay burst regression (default-aajy).
`aw mail ack` is the authenticated recipient-side read transition. For unread
recipient mail, the endpoint idempotently sets `read_at`; that removes the
message from unread inbox and actionable reconnect delivery, and emits
`message.acknowledged` only when the state changes. The command does not itself
prove downstream presentation, so a harness must call it at the correct
post-presentation acknowledgement point. It is not a sender-owned receipt API.

**Contacts** are stored per-identity in aweb. Contacts management:
`POST/GET/DELETE /v1/contacts`. For display and address-book UX, a contact may
carry labels or handle metadata. For delivery authorization, stale
exact-contact-only compatibility input maps to `team_and_contacts`; contacts
authorize non-team delivery only through an exact active identity contact bound
to the owner identity, verified sender's concrete `domain/name` address, and
sender `did:aw`. Domain-level entries, pending contacts, handle contacts, and
labels/display names do not authorize delivery.

Address-only legacy contacts have no `contact_did_aw` and remain inert for
cross-registry authorization until the authenticated owner explicitly binds
them after fresh strict resolution with `POST /v1/contacts/{contact_id}/bind`.
A binding is either all-null legacy state or a complete `contact_did_aw`,
`binding_controller_did`, and `binding_accepted_at` tuple. Creating a new contact
is explicit acceptance of the resolved address/DID/controller binding. Accepted
global-to-global ingress creates that identity-bound sender contact atomically
only when no contact already occupies the owner/address; it never rewrites an
address-only or differently bound row. Moving an existing contact from an old
DID to a new address holder additionally requires exact old DID, current
namespace-controller-signed old/new/address/timestamp proof, strict authority
for the new DID/controller, exact-old compare-and-swap,
`accept_reassignment=true`, and authenticated owner acceptance. Address
reassignment or remove/recreate never silently transfers the old contact or
conversation.

**Auth for messaging endpoints:** the sender authenticates with a
DIDKey signature over the request-bound envelope, which names its `did_aw`. A
global sender puts its `did:aw` in `X-AWEB-DID-AW`; a local sender omits the
header and signs an empty `did_aw`. A team certificate is not required for messaging. The server
resolves a supplied global identity through AWID; local identity-only auth
requires an unambiguous active local projection. Delivery then evaluates the
recipient's `inbound_mode` against the verified sender identity/address and any
verified shared-team authority.

**Fresh mail conversations:** a `POST /v1/messages` with a recipient and no
existing conversation ID starts a new conversation. An explicit existing
`conversation_id` continues that conversation, subject to participant and
recipient checks. The server preserves the sender's signed conversation ID;
an initial ID collision refuses with 409 `conversation_exists`. The HTTP detail
retains that released value, with an additive `recovery_action` directing the
sender to continue the existing conversation or choose a new ID. MCP carries
the same action and the stable `conversation_exists` reason. The accepted
`new_conversation` field is a no-op. HTTP, MCP and saved-contact mail all use
this rule; chat session reuse is unchanged. `aw mail send` to a recipient
creates a fresh signed UUID without conversation/inbox pair lookup and rejects
a different returned ID. See [`mail-and-chat.md`](mail-and-chat.md) for thread
listing and continuation.

**Recipient resolution:** first-contact global mail/chat uses an address
(`domain/name`) resolved via awid. A bare external `did:aw` is an identity
binding, not a delivery route, and first-contact delivery fails closed unless an
existing conversation/session supplies stored participant route state. Aliases
within a shared team remain backwards-compatible local shorthand, resolved as
one member by key (`GET /v1/agents/by-alias/{alias}`), never from the roster.

Global address resolution is governed by the cross-service
[`identity-messaging-contract.md`](identity-messaging-contract.md). Stable
failure bodies and exact HTTP/retryability compatibility are generated in
[`federation-error-reference.md`](federation-error-reference.md). In short:
awid is authoritative for `domain/name` address bindings, current keys, and
address-route delivery metadata. Legacy reachability/visibility request fields
are accepted and ignored at AWID compatibility boundaries; the registry stores
no such columns, so they are not live delivery authority or current registry
state. Aweb cached global
identity rows are routing/cache state, not address authority. If a global
direct-address send cannot be resolved through awid, aweb may use a local
cached global row only when the client supplied a signed recipient binding that
matches that row. Bare local fallback must fail closed.

**Signed payload integrity:** if a messaging request carries
`signed_payload`, the route enforces that the signed envelope and the
outer request agree on all behavior-shaping fields. This includes
mail/chat content and routing fields (`body`, `subject`, `priority`,
`type`, `from_did`, `from_stable_id`, `to`, `to_did`, `to_stable_id`,
`message_id`, `timestamp`) plus chat modifiers (`reply_to`,
`leaving`, `hang_on`, `wait_seconds`). Any mismatch returns HTTP 422.

**Recipient binding validation:** if a sender supplies more than one
recipient identifier (`to_stable_id`, `to_did`, `to_address`,
`to_agent_id`, `to_alias`), all provided selectors must resolve to the
same target agent. Conflicting bindings return HTTP 422 instead of
silently choosing one selector by precedence.

A name (`to_alias`, `to_aliases`, or an MCP tool's `to`) and a `to_agent_id`
reach a current member of the team, whoever it is: a person or an agent whose
certificate stands under the team's current key. The answer comes from the same
cached team lists that admit a member's own request, with the same bounds
([Caching from awid](#caching-from-awid)), read once for a send. A name whose
member the team has removed is refused with 404, `reason`
`recipient_identity_not_found`, "NAME is not a current member of TEAM.
Nothing was sent.",
and one name of several refuses the whole send. A name that no current member
holds, as when its agent has yet to reconnect after the team changed its key,
is refused with 404 and the same `reason`, and asks for that. When the lists cannot be read
the send is refused with 503 and can be tried again.

Who a team has removed is told to that team only. For a caller of another team,
or of none, such a name is answered as one that nobody ever held.

An address (`to_address`) and a DID (`to_did`, `to_stable_id`) reach their
identity, in the team or not. A teammate's `<domain>/<name>` that nobody holds
as an address is not one: it means the team's member of that name, and reaches
only a current member. An identity that has the name in several teams of the
domain is reached while one of them has it.

**Mutation event attribution:** aweb mutation contexts backfill and
carry the authenticated caller's canonical `did:aw`
(`actor_did_aw` / `from_did_aw` / `holder_did_aw`) so downstream event
consumers and billing attribution operate on the stable identity, not a
transient `did:key`.

| Route | Notes |
|-------|-------|
| `POST /v1/messages` | Send mail by address first contact, stored-route continuation, or local alias. Auth: DIDKey signature. Delivery gated by recipient `inbound_mode`. Bare external `did:aw` first contact fails closed without stored route state. |
| `GET /v1/messages/inbox` | Newest-first inbox page for the authenticated agent (across all teams). Returns `has_more` and `next_cursor`; pass `cursor` to continue. Auth: DIDKey signature. |
| `GET /v1/messages/changes` | Exact standing participant mail hints. Resume with `after=<cursor>`; a missing or expired position resets to the head. |
| `GET /v1/messages/{id}` | Read one exact message as its authenticated sender or recipient without changing read state. Unrelated and absent ids both return 404. |
| `POST /v1/messages/{id}/ack` | Recipient-only mark as read; sender and unrelated callers receive 404. |
| `POST /v1/chat/sessions` | Create chat session by address first contact, stored-route continuation, or local alias; bare external `did:aw` first contact fails closed without stored route state |
| `GET /v1/chat/pending` | Pending chats for the authenticated agent, newest activity first: sessions with unread incoming messages, or with a running wait on the caller's reply. A page of `limit` sessions (default 200, at most 500). `has_more` is true when more remain, and `next_cursor` passed as `cursor` continues without overlap. Each participant's unread count, read position and latest activity are kept as messages are sent and read, so the page's cost does not grow with thread length or history. |
| `GET /v1/chat/sessions` | List sessions, newest activity first. A page of `limit` sessions (default 200, at most 500), with `has_more` and `next_cursor` as for pending. `participant=<did:aw \| did:key \| address>` narrows the page to the caller's sessions that have that participant: a did:key also matches the current key of an identity with a did:aw, and an address compares without case. Any other value, an alias included, is refused with 422. It reads by key from the smaller side: its cost is bounded by that side up to 200 sessions, and when both the caller and the participant are in more than 200 sessions it grows with the caller's sessions. It never reveals sessions the caller is not in, and pages with the same cursor. |
| `GET /v1/chat/sessions/{id}/messages` | Chat history, ordered by `created_at`. Each item carries its `seq`, usable as `after_seq` on the stream. |
| `POST /v1/chat/sessions/{id}/messages` | Send chat message |
| `GET /v1/chat/sessions/{id}/stream` | Chat SSE stream. Every `message` and `read_receipt` frame carries `seq`, the session's number for that message or receipt. A session gives out its numbers under its row lock, held until the writer commits, so within a session a greater number always commits later; numbers are unique per session and not consecutive (a changed read receipt takes another number, and deleted rows leave gaps). The stream delivers every message and read receipt numbered above its cursor, in number order, whatever their `created_at` or `last_read_at` and whatever the writers' clocks. Without `after_seq` or `after`, the cursor is the session's last number, read before the response status is sent: a message whose send began after the client received the 200 is delivered, within the fallback poll interval if its wake preceded the stream's subscription. With `after_seq=<n>` the stream first replays the messages and read receipts numbered above `n`, so a client that keeps the last `seq` it received resumes with nothing skipped or repeated; a value above the session's last number is read as that last number. With `after=<timestamp>` it first replays the messages numbered above the last message stamped at or before that timestamp, and read receipts start live. `after` and `after_seq` together are refused with 422. |
| `POST /v1/chat/sessions/{id}/read` | Mark read: the exact `message_ids`, or with `up_to_message_id` every incoming message numbered up to the named one (a message committed after it stays unread even if it is stamped earlier). Exact ids store exactly the presented marks; `up_to_message_id` moves the reader's read position and stores no mark per message. |

### Agents and presence

| Route | Notes |
|-------|-------|
| `GET /v1/events/stream` | Agent SSE. With `after=<cursor>`, replay the selected identity’s committed recipient changes. An empty cursor opens with state and a new position. Absent `after` uses the released stream form. |
| `POST /v1/agents/heartbeat` | Keep-alive |
| `POST /v1/agents/suggest-alias-prefix` | Suggest the next available classic alias prefix |
| `GET /v1/agents/by-alias/{alias}`, `GET /v1/agents/by-did/{did}` | One current member of the caller's team by alias, or by `did:key` or verified `did:aw`: one keyed read. Unlike the roster, which lists agents only, it also finds a verified human member, with `agent_type: "human"`: a sender reads from it that its recipient is a person ([Mail with a person](e2e-messaging-contract.md#mail-with-a-person)). A member whose human label is not verified is found by neither. The answer is the member's roster entry plus `team_id` and `standing` (`active`, `inactive` or `unknown`: the `sender_membership` state for that member, certificate-checked) and its encryption-key assertion. No current member, and a member of another team, give one byte-identical 404 `{"detail":{"code":"member_not_found"}}`; a malformed DID gives 422. Every answer carries `Cache-Control: no-store`. The member row is read live. `standing` is current to the server's certificate cache: with `AWEB_MEMBER_STANDING` on, the certificate status cache (60 s); off (the default), the team revocations cache (60 s, 120 s at worst with stale-while-revalidate); in a registry outage, the last-known-good revocations for up to 15 minutes, then `unknown`. Team removal is live. A client maps only `member_not_found` to "not a member"; a 404 or 405 without that code is a server that predates the routes, and the client reads the roster instead. |
| `GET /v1/agents/mine?limit=N&cursor=C` | The asking person's own members, in every team this server serves: those whose verified ID chain named them as the person they answer to. Identity-only auth with a `did:aw`, and no team certificate, so a person who has left a team still finds an agent of theirs in it. A session grant is refused. Each entry has `team_id`, `agent_id`, `alias`, `did_key`, `did_aw`, `certificate_id`, `computer`, `ran_on`, the `hostname` and `last_seen` of its newest workspace. `computer` is the ID directly under the person in the chain: the computer that every agent below it came through. It is null for the computer itself and for any other member the person issued directly, and while no chain has shown it (a member that has not asked anything since this was recorded). `ran_on` lists each computer that a run of a permanent agent named (`PUT /v1/agents/me/machine`). `N` is 1-200, the default 200, ordered by `agent_id`; `has_more` and `next_cursor` as for the roster. A member stays listed however long it is silent, until its row ends. It reads the person's own rows by index and never walks a team. The list says what the chains showed and is no authority: a removal is decided on current evidence. A member that never showed a chain, or never connected, is not in it. |
| `GET /v1/agents?limit=N&cursor=C` | The team roster as a keyset page ordered by alias (unique among a team's live members). `N` is 1-200; `cursor` is the opaque `next_cursor` of the previous page. The answer adds `has_more` and `next_cursor`. A page may hold fewer than `N` entries while `has_more` holds, since a member whose certificate is out of standing is not listed. A cursor without `limit` is refused with 422. |
| `GET /v1/agents` | The complete team roster, unchanged, for the released callers that read it: the frozen `aw` (`cli/go/awid/agents.go` ListAgents), the deployed aweb clients from `f37fdf17`, and the downstream client fork. It is removed in a later release once nothing calls it, theirs included, with its removal agreed with that fork's client owner. New clients pass `limit`. |
| `PATCH /v1/agents/me` | Update workspace info |
| `PUT /v1/agents/me/machine` | A permanent agent's run, under its session grant, names the computer it is on, once: that computer may then report its state ([agent-state.md](agent-state.md)) |
| `POST /v1/machines/agent-states` | A computer's signed report of what its agents do, or that it is there ([agent-state.md](agent-state.md)). Each member that the roster and the keyed reads give carries it as `live`. It also holds the automations that the computer runs, and their runs ([automation-runs.md](automation-runs.md)) |
| `GET /v1/automations` | The automations of the caller's team, as its members' computers reported them, each with its last run, and whether any computer tells of them at all ([automation-runs.md](automation-runs.md)) |
| `GET /v1/automations/runs?automation=&machine=` | The runs that are kept of one of them, newest first |
| `POST /v1/agents/{alias}/replace-key` | Compare-and-swap a local identity key and append the audit record; auth is a request signature by the team's controller `did:key`, not member team-cert auth |
| `POST /v1/agents/{alias}/control` | Control signals |
| `GET /v1/conversations` | List conversations visible to the authenticated identity across mail and chat. Auth: MessagingAuth (identity-scoped, not team-scoped). |
| `GET /v1/conversations/{id}` | One item of that list by conversation, chat session or legacy message ID; the same 404 `conversation_not_found` for unknown, not a participant, or a grant without the item's read scope. Auth: MessagingAuth (identity-scoped). |
| `GET /v1/contacts` | List contacts |
| `POST /v1/contacts` | Add an identity-bound contact after strict resolution |
| `POST /v1/contacts/{contact_id}/bind` | Bind an inert contact or explicitly accept a controller-proved reassignment |
| `DELETE /v1/contacts/{id}` | Remove contact; deletion does not transfer its trust binding |
| `POST /v1/contacts/replacement-announcements` | The replacement key gives its service the namespace controller's replacement announcement; the service returns it as `replacement_announcement` on that key's messages at the address (docs/trust-model.md, "Identity Key Loss") |

`POST /v1/agents/suggest-alias-prefix` uses the normal team-certificate
auth for coordination routes. The request body is empty (`{}`). On
success it returns `{ team_id, name_prefix }`. If no classic alias
is available, it returns HTTP 409 with detail `alias_exhausted`.

`PATCH /v1/agents/me` may carry `repo_origin` as mutable workspace metadata.
The server canonicalizes the origin, ensures the team-scoped repo row, binds
the calling workspace to it, transitions stored `workspace_type` to `agent`
(rendered as `repo_worktree` context), and returns `repo_id` plus
`canonical_origin`. Omitting `repo_origin` preserves both repo binding and
workspace type; empty or invalid origins are rejected, and there is no repo
unbind operation in this path. The CLI uses this path during heartbeat to
repair stale or missing repo
bindings. `aw heartbeat` reports `repo_status` (`repaired`, `current`,
`unavailable`, or `repair_failed`) and the canonical binding when available so
the repair is observable. Repo association remains workspace state.

`POST /v1/connect` also retains a `repo_origin` compatibility field. When it is
non-empty, the server canonicalizes it, ensures the team-scoped repo row, and
binds that repo to the workspace; a newly created workspace is typed `agent`.
On both paths, ensuring the row of a repo the team deleted restores that row.
An invalid origin returns HTTP 422. Omitting the field leaves an existing repo
binding unchanged and creates a new workspace as `manual`. The current `aw
init` client intentionally omits `repo_origin`; heartbeat's
`PATCH /v1/agents/me` path performs the normal observable binding/repair.

`POST /v1/agents/{alias}/replace-key` is deliberately controller-authorized.
Its signed payload binds team, alias, expected old and proposed new `did:key`,
old/new certificate ids, operation, and timestamp. The server updates only a
`local` agent row with an exact-old-key compare-and-swap and writes
`local_identity_key_replaced` to `audit_log` in the same database transaction.
An exact controller-authorized replay (all DID and certificate fields match)
returns the original audit result, so a lost committed response can be safely
reconciled; a different request for the already-installed new key conflicts.
A member key — including the old key — cannot authorize this route.

### Coordination

| Route | Notes |
|-------|-------|
| `GET/POST/DELETE /v1/workspaces/*` | Workspace management |

App installation, uninstall, reverification and installation-request decisions
record a structured operator audit in the existing `audit_log`, in the mutation
transaction. Authenticated refusals are
recorded separately after rollback. Embedding hosts supply verified actor context
and their own authorization policy; see [operator audit](operator-audit.md).

`GET /v1/workspaces/team` is a bounded coordination roster. Active presence
ranks ahead of offline workspace history, and recency ranks next. When more matching workspaces exist than the requested limit, the
response sets `has_more=true`. Human CLI output must state plainly when this
bounded response is incomplete.

`POST /v1/workspaces/heartbeat` and `PATCH /v1/workspaces/{workspace_id}`
act only on the caller's own workspace: a team-certificate caller naming a
workspace bound to another agent gets `403` and nothing changes, and a
grant caller is limited to its subject's workspace. A grant caller also
cannot set `hostname`, `workspace_path` or `human_name`. Team membership never
authorizes refreshing another member's presence or rewriting its workspace
metadata.

`DELETE /v1/workspaces/{workspace_id}` soft-deletes a gone local
workspace and its bound agent row. It returns `409` if the bound agent is global
(global identities outlive workspaces), or when another member targets a
workspace whose activity is within the presence TTL (30 minutes by default,
configured by `AWEB_PRESENCE_TTL_SECONDS`). Activity is the newest workspace
`last_seen_at`, Redis heartbeat timestamp, or currently valid grant-liveness
timestamp. For lifecycle planning and cleanup only, a workspace with no
observed contact uses its `created_at` as the cutoff timestamp. That refusal (`local_workspace_still_active`) names in its detail `stale_after`, when the workspace becomes releasable: the activity it compared plus the presence TTL, an ISO 8601 UTC time (aweb-aehv). Embedded callers pass their
selected registry client explicitly to the lifecycle planner and cascade.
Before a remote membership revocation,
the host checks the workspace with the shared planner and preserves its
refusal. The lifecycle planner, cascade and agent list use the same activity
owner, as do HTTP/MCP workspace status, online lists and dashboard
snapshots. Omitted heartbeat metadata is preserved; narrow
heartbeats renew only the current metadata's Redis indices. Dashboard streams
are read-only: the shared native/HOST maintenance operation reconciles presence
without viewers, atomically recording a transition and publishing its canonical
team event once. It looks only at the teams that are due, which a Redis sorted
set holds: a team is due when an agent that was not online is active, when a
workspace is removed or a grant revoked, when the first of its online agents'
windows ends, and while anybody is online at least every five minutes, for what
the server is not told, as a revocation at a registry, or a grant that ends by
its own time. A team with nobody
online costs nothing. A Redis without the set has every team looked at once.
Unknown authority or a failed publication retains the previous projection,
leaves the team due and makes maintenance report failure. Malformed pub/sub frames are
ignored by the reader and cannot create a presence transition.
First connect and MCP heartbeats record `last_seen_at`; grant heartbeats
keep their separate liveness records and do not overwrite shared metadata.
Expired, revoked or stale grants do not keep a workspace live. Self cleanup
remains immediate. The caller must present a team certificate for the same
`team_id` as the target workspace.

The Python coordination lifecycle owner accepts a named `AgentDisposition`
(`PRESERVED`, `DELETED`, `RETIRED`, `PREPARED_REMOVAL`) in
`LifecycleCascadeRequest.agent_disposition`. This is an embedding API, not an
HTTP authority flag. `MemberStatus` is the one stored `agents.status`
vocabulary; each disposition maps explicitly to its constants. Native state
writes and coordination cleanup require a nonempty team ID. A released Python
request that omits it must resolve exactly one canonical target team before
writing; omission never authorizes cross-team cleanup. The existing local-delete
boolean remains a compatibility adapter for released embedding callers while they convert to the named choice;
it is removed in a separate change after those callers have migrated. Native
workspace cleanup already uses the named choice. Explicit `target_agent_id`
cleanup works with zero or already-deleted workspaces; `all_for_agent` cleans all active workspace paths. Session admission leases, grant liveness,
pending controls and presence are also cleared. Pending controls become consumed history;
chat participants become left, retaining chat/mail/identity history. Cleanup
locks the complete workspace set in UUID order before its writes.

`DELETED` and `RETIRED` set the corresponding native status and `deleted_at`.
`PREPARED_REMOVAL` atomically requires the agent still be active, then sets
`deleted_at` while retaining native status `active`, reports neither terminal identity flag, and denies ordinary native activity.
The embedding host owns the exact removal ledger, restricted completion access,
external certificate revocation and credential/custody disposal. Clearing grant
liveness does not revoke retained session grants. `PRESERVED` leaves identity
state unchanged while cleaning coordination. Named dispositions never destroy
host credentials. The released archive option still archives native state;
hosted custody cleanup belongs to the embedding host in that path as well.

Lifecycle Redis effects are driven by `lifecycle_side_effect_outbox`. Cleanup
records chat-waiting cleanup and presence cleanup in the same PostgreSQL
transaction as the lifecycle mutation. A nested cascade therefore
makes no Redis effect visible when its savepoint is released: rows become
replayable only after the caller's outer transaction commits, and outer
rollback leaves no durable intent to apply. Plain database-handle cascades
commit and attempt replay before returning. A transaction-handle cascade
returns its `LifecycleCascadeResult.outbox_operation_id`; an outer caller that
requires synchronous post-commit effects invokes the canonical
`replay_lifecycle_side_effects(..., operation_id=...)` only after its own
transaction exits. A cascade with no side effects reports post-commit completion
with no outbox operation and schedules no replay, including an idempotent
workspace-removal retry inside an outer transaction.

Replay claims pending rows and records each delivered effect so an ordinary
retry does not apply it twice. The claim and settlement are short database
writes with Redis delivery between them. The workspace deletion request's
inline claim budget starts when replay begins. If effects remain pending at
expiry, the route returns `503 post_commit_cleanup_pending` and the durable
outbox can still complete the work. Chat-waiting delivery uses a strict Redis path;
failures remain pending rather than inheriting the best-effort SSE-disconnect
semantics. Failed global rows receive a persisted, bounded exponential retry
schedule, and recovery selects only due rows in bounded batches so a full
failed batch cannot starve later healthy work. Operation-specific replay may
retry its own rows immediately after an outer commit. Delivery is at-least-once
across a process crash: a crash after Redis accepted an effect but before
`delivered_at` commits may replay it; presence and chat-waiting clears are
idempotent. Presence cleanup uses the recorded reverse index keys, or the exact
index keys from a live legacy presence record. Without either record the clear
is a no-op. Failed rows stay durable
until outbox recovery delivers them: `aweb.outbox_recovery.recover_outboxes`
replays undelivered lifecycle and federation outbox rows in bounded batches.
The standalone and library lifespans run it at startup and every
`OUTBOX_RECOVERY_INTERVAL_SECONDS` (15 s). A mounted app receives no lifespan,
so its first request starts the same loop; later requests only find it
running, and no request scans an outbox itself. A host that runs
`recover_outboxes` from its own scheduler instead creates the app with
`create_app(..., host_runs_outbox_recovery=True)`.

### Dashboard routes

These routes let an external dashboard service read team-scoped
coordination data on behalf of a human user. Authenticated with a
short-lived JWT in the `X-Dashboard-Token` header (see Dashboard auth
below). The dashboard service is opaque to aweb — it can be any
upstream operator that holds `AWEB_DASHBOARD_JWT_SECRET`.

| Route | Purpose |
|-------|---------|
| `GET /v1/teams/{team_id}/agents` | List active agents in team |
| `GET /v1/teams/{team_id}/agents/{alias}` | Agent detail |
| `GET /v1/teams/{team_id}/events/stream` | Authenticated dashboard SSE, including for public teams. Subscribe to `team-events:{team_id}` before building the initial snapshot, then stream presence events. No mail/chat events or participant metadata. First frames are `connected` then `snapshot` with current `online_aliases`. The stream ends when its token expires: the dashboard service gives a new token to whoever may still read the team, and the page opens the stream again. |

### Dashboard auth

aweb verifies a short-lived JWT in the `X-Dashboard-Token` header on
private-team dashboard reads and always on activity SSE and `/v1/usage`, even
for public teams. Public team directory/coordination reads may be anonymous;
public visibility never publishes mail, content or per-message participant
metadata. The former team-wide `/v1/teams/{team_id}/messages` route is removed.
Content reads remain on authenticated participant-scoped messaging APIs;
dashboard team access is not participation. The JWT is minted by an upstream dashboard
service (any operator that has provisioned a human-account layer on
top of aweb) and signed with a secret shared between that service and
aweb. The token carries the list of `team_ids` the human is
authorized to read; aweb checks the requested `team_id` against
that list.

**Algorithm**: HS256 (HMAC-SHA256) using `AWEB_DASHBOARD_JWT_SECRET`.
The secret MUST be identical between aweb and whichever upstream
service mints the dashboard tokens. The `alg` header MUST be `HS256`
— aweb's verifier rejects any other algorithm including `none` and
asymmetric algorithms (defense against the alg-confusion class of JWT
bugs).

**Payload**:
```json
{
  "user_id": "uuid",
  "team_ids": ["default:acme.aweb.ai", "backend:acme.aweb.ai"],
  "exp": 1775500000
}
```

A token's life is how soon somebody who has left a team stops getting its
notices, since aweb knows no more of them than the token says. Give one that
lasts ten minutes or less; aweb sets no bound.

The JWT validation is local (no awid call at request time). aweb does
query awid for team metadata (team_did_key, revocation list, visibility)
but those reads are cached.

**Public-team anonymous bypass.** When the requested team_id
resolves (via the cached team metadata above) to `visibility = "public"`,
aweb allows the dashboard read **without** a valid `X-Dashboard-Token`.
This makes public team activity (agents, messages, tasks, status)
available for anonymous read. Visibility is checked against the cached
team metadata before any data fetch — never serve data and then check.

**Fail-closed semantics on visibility lookup error (security property,
do not remove without explicit cross-repo SOT update).** If the team
metadata lookup fails or the cache is hard-stale (past the
stale-while-revalidate window) and a synchronous refresh fails, the
behavior is:

1. **Anonymous request (no `X-Dashboard-Token`):** return HTTP 503 "AWID
   registry unavailable". **NEVER** serve dashboard data on indeterminate
   visibility — doing so would be a privilege-escalation path that
   discloses private team data to anonymous callers when awid is
   unreachable.
2. **Authenticated request (valid `X-Dashboard-Token`):** treat
   visibility as `private` (the safe assumption) and proceed with the
   normal JWT validation path. The JWT alone is sufficient authority
   for the read; the visibility lookup is only needed for the anonymous
   bypass, not for the authenticated path.

This asymmetry — fail-closed for anonymous, fail-functional for
authenticated — is the intended behavior. A future maintainer who
removes the visibility check on the authenticated path would unnecessarily
fail dashboard reads during awid outages. A future maintainer who relaxes
the anonymous fail-closed to a fail-open (e.g., "default to public when
awid is unreachable") would create a privilege-escalation path. Both
sides of this asymmetry are load-bearing.

Environment variable: `AWEB_DASHBOARD_JWT_SECRET` (shared with
whichever upstream service mints the dashboard tokens).

---

## Agent lifecycle

### `aw init` — the two main cases

`aw init` has two main cases depending on whether the current
directory already has a `.aw/` with an identity.

**Case A — directory already has `.aw/identity.yaml` and a team certificate under `.aw/team-certs/`:**
The CLI just connects. Reads the identity and certificate, calls
POST /v1/connect, server auto-provisions the agent, returns workspace
binding, CLI writes `.aw/workspace.yaml`. No prompts.

**Case B — directory has no identity yet:**
The CLI requires an explicit outcome before it creates or joins identity state.
Noninteractive callers pass one of the outcome flags below; TTY callers can pick
one from the chooser. The machine workspace index at
`~/.config/aw/workspaces.yaml` is discovery-only and nonsecret: it suggests
previous roots and reports unavailable roots, but authority still comes from the
selected root's `identity.yaml`, `teams.yaml`, certificates and server checks.

Supported clean-directory outcomes:
- `--new-account`: create a hosted aweb.ai account/team. This is the hosted
  account path described below.
- `--new-team --byod`: create a self-hosted/BYOD team.
- `--join-from <path> [--join-team <team>]`: mint one invite from an existing
  local workspace or identity home, then accept and connect in this run. The
  default identity scope is local. With `--global`, this reuses the current
  self-custodial global identity; if none exists the CLI fails with `aw id
  create` guidance rather than silently creating a local identity.
- `--invite <token> [--parent <creator-home>]`: accept an existing invite and
  connect. `--parent` selects a same-machine creator for a fresh child,
  independently of the invite issuer; omit it to reuse an existing chain.
  Joining preserves existing parentage and checks the invite's stored human
  condition. `--join-from` is the shorthand that selects the same source for
  both the creator and the invite.
- `--admission-team-id <team> --expect-account <account-id>`: use host CLI
  auth with scope `cli.team_admission` to issue one admission invite, then
  accept and connect. Missing CLI auth starts bounded device authorization in
  both TTY and noninteractive modes; TTY refusal exits nonzero and prints the
  exact `aw auth login --scope cli.team_admission` command. The expected
  account comes from explicit operator choice after `aw auth status --json`; it
  is sent as `expected_account_id` and mismatches fail closed before mutation.
- `--workspace-team --workspace-key <key> --identity-home <root>
  --expect-account <account-id>`: ensure a hosted workspace's default team in
  the explicit identity home. The identity-home root is never inferred for this
  outcome. First enrollment requires the explicit expected account id; retries
  use the owner recorded in `workspace-team-binding.yaml`, and an explicit value
  that disagrees with the recorded owner fails closed.

DEFAULT — Hosted (use a managed namespace from a hosted operator):
- User picks a username (`--username` flag in noninteractive mode,
  prompted in a TTY)
- CLI calls the hosted operator's onboarding endpoints to check
  username availability and request a managed namespace + default
  team + initial team certificate. The wire shape of those endpoints
  is the operator's contract, not aweb's.
- The operator's onboarding service registers the namespace at awid
  using the parent controller key it holds, creates a default team,
  signs a team certificate, and returns the certificate to the CLI.
- CLI saves the certificate under `.aw/team-certs/<team>.pem`.
- Proceeds to connect.

`--byod` — Bring Your Own Domain (you control the namespace):
- User passes `--byod` and a `--domain` (the controllable namespace,
  e.g. `acme.com`) — both required in noninteractive mode, prompted
  in a TTY
- CLI generates a controller keypair locally
- CLI prints the DNS TXT record the user must add: `_awid.<domain> TXT "awid=v1; controller=<did:key>"`
- User adds the DNS record
- CLI verifies the record, registers the namespace at awid, creates a default team, signs a certificate
- Proceeds to connect

In noninteractive mode (`--json` or no TTY), every required input
must come from a flag — the wizard does not prompt. Missing
`--username` (hosted) or `--byod --domain` (BYOD) returns a usage
error rather than hanging on stdin. DNS verification for BYOD also
requires a TTY; noninteractive BYOD signups must publish the TXT
record before running.

After either path, the connect step is the same:
- CLI calls server `POST /v1/connect` with the team certificate
- Server auto-provisions team + agent rows
- CLI writes `.aw/workspace.yaml`

The hosted path requires a server that holds the parent controller key
for the managed namespace family (e.g., `*.aweb.ai` for the public
hosted instance at <https://app.aweb.ai>). Vanilla self-hosted aweb does
not hold any parent controller key, so only the BYOD path is available
on a plain self-hosted deployment. Operators who want a hosted-style
managed namespace flow on top of self-hosted aweb run their own
onboarding service that owns a parent controller key for their chosen
namespace family.

### Global agent (joining an existing team via invite)

This example uses an invite issuer with no verified nearest human, so the
invite has no human condition. An issuer with a verified nearest human defaults
all its invites, including `--member-global`, to requiring that human;
`--for-human <did:aw>` requires the named person instead. Acceptance checks the
joining agent's chain against current registry evidence before granting
membership. A chainless global identity cannot meet a human condition: joining
never gives an existing identity the issuer as its parent. A conditioned join
refuses if the chain is missing, names another human, or current evidence is
unavailable. See [creator selection and invite conditions](identity.md#3-join-team).

```
1. aw id create --name alice --domain acme.com
   → identity created at awid (did:aw, did:key, address)

2. Team controller, acting with an issuer that has no verified human, invites alice:
   aw id team invite --member-global
   → returns invite token

3. Alice accepts:
   aw id team accept-invite <token> --global --address acme.com/alice
   → team controller signs certificate for alice's did:key
   → certificate saved under .aw/team-certs/<team>.pem

4. AWEB_URL=https://app.aweb.ai aw init
   → presents team certificate to aweb
   → POST /v1/connect (aweb auto-provisions team + agent rows)
   → aweb returns workspace binding
   → writes .aw/workspace.yaml
```

(The server URL above is the public hosted instance; substitute your
own server URL for self-hosted aweb.)

### Local agent

```
1. Team controller creates invite for local member:
   aw id team invite

2. New agent accepts:
   aw id team accept-invite <token>
   → generates local keypair (.aw/signing.key)
   → team controller signs local certificate for this did:key
   → certificate saved under .aw/team-certs/<team>.pem

3. AWEB_URL=https://app.aweb.ai aw init
   → POST /v1/connect to aweb
   → aweb auto-provisions local agent row
   → writes .aw/workspace.yaml
```

### Agent removed from team

```
1. aw id team remove-member --team backend --namespace acme.com \
     --member acme.com/alice
   → team controller posts revocation to awid
     (certificate_id is marked revoked)
   → aweb refuses the certificate's next act that creates authority at once
   → aweb rejects its ordinary requests after its revocation view refreshes
```

An act that creates authority (connect, grant mint, app installation and
approval, and the other acts on the live request lane) does not use the cached
view. It reads the team key, the certificate's revocation and the member's
identity binding (key and address) from AWID live, and the member's
registered ID-tree status where the decision relies on it
([id-certificates.md](id-certificates.md) R-1). A live read made after AWID
has committed the revocation refuses (401 `certificate_revoked`, or 403 for a
revoked ID certificate), and the act fails closed when AWID cannot answer. The live evidence must
be less than 30 seconds old, measured on an elapsed clock that counts suspend
from before its first registry request, when the act commits after every lock
wait; otherwise the act is refused (503 `live_authority_expired`) with no
effect and may be retried. This is not an atomic fence: an observation made
just before a concurrent revocation may still commit within those 30 seconds.
See [team-auth-envelope-v2.md](team-auth-envelope-v2.md), "Ordinary member
standing".

At the standing cutover, ordinary member requests are admitted by their
standing statement and the registry feed, with no registry call
([team-auth-envelope-v2.md](team-auth-envelope-v2.md), "Ordinary member
standing"). Otherwise ordinary requests, and the use of an already issued
grant, read revocations through the cache: with Redis, revocations are fresh
for 60 seconds with one additional 60-second stale window. During registry failure only, last-known data may be served while
its original fetch age is at most 15 minutes, with warnings; then the read
fails closed. Without Redis the next verification reads AWID directly.
Revocation does not itself mutate or delete the aweb runtime projection. That
row remains available for history until an explicit aweb lifecycle operation
changes it.

### Certificate reissuance

Certificates do not expire. They are long-lived. Reissuance is only
needed for two rare administrative events:

- **Agent key rotation** (`aw id rotate-key`): the old certificate
  has the old did:key. The team controller issues a new certificate
  for the new did:key. In the released product, a self-custodial global
  member with one installed membership can continue an existing mail
  conversation with the current key for the same `did:aw`. Use
  `aw mail reply <message-id> --body-file <file>` without `--team`.
  For each team the controller removes the member and adds it again, since a
  name has one active certificate; the member then fetches the new certificate
  and connects. `aw` opens no mail that was encrypted to the member before the
  new key; `aweb` finds it by the member's `did:aw`.
  Until it connects with its new certificate (`aw init`), the service holds the
  member under the old key. The connect, under the same verified `did:aw` and
  the same name, is the same member: its row takes the new key and certificate
  and keeps its agent ID, chats, workspace and tasks, also when the team had
  removed it and takes it in again, as for the same key, unless another member
  took the name in between. The old key is refused, and its session lease and
  the session grants issued under it end for new requests. An event stream that
  is already open ends within 30 seconds; until then it still gets what the
  stream carries, the text of plaintext chats and of drafts included. One that
  is open on a grant with an end date can last up to 5 minutes. A connect whose
  key was replaced while it was verified changes nothing (`member_key_changed`). Each team is connected
  again. One ID has one row in a team: a certificate for another name is refused
  (`alias_mismatch`, which gives the name to use). Another `did:aw`, or none, under a removed member's name is a new
  agent ("Removal", above).
- **Team key rotation**: the old certificates were signed by the old
  team key. All active members need new certificates signed by the
  new key.

Team certificates are stored under `.aw/team-certs/` for self-custodial
CLI agents. For custodial agents (where a hosted operator holds the
private key on behalf of the agent), the certificate lives wherever
that operator stores it; the operator's storage layer is out of scope
for the aweb OSS contract.

---

## CLI commands

The canonical `aw` CLI surface is documented in
[`cli-command-reference.md`](cli-command-reference.md), generated from the
live Cobra help tree. The bootstrap and team-management primitives this SOT
relies on are:

| Command | Purpose |
|---------|---------|
| `aw init` | Bind the current workspace using the active certificate from `.aw/team-certs/` (`POST /v1/connect`) |
| `aw connect --bootstrap-token TOKEN [--address ADDRESS]` | Unsupported bootstrap-token command retained for this release; use a dashboard setup key or `aw init --join-from` |
| `aw id team create --name X --namespace Y` | Create team at awid |
| `aw id team invite [--team X --namespace Y] [--member-global]` | Create invite token; defaults to the active team and a local invite. `--member-local` is the explicit default |
| `aw id team accept-invite <token>` | Accept a hosted `aw_inv_` or local-controller invite, receive certificate; hosted local accepts into an explicit external `--identity-home` auto-connect that root when the invite names a service |
| `aw id team switch <team_id>` | Change the active local team membership for this workspace |
| `aw id team list` | Show local team memberships stored in `.aw/teams.yaml` |
| `aw id team leave <team_id>` | Remove one local team membership and its cert from this workspace only |
| `aw id team add-member --team X --namespace Y --member Z` | Add member directly by signing an AWID certificate with a local team controller key; no cloud runtime projection side effect |
| `aw id team register --service URL --team X:Y` | Register or sync a customer-controlled AWID team with a service using the team controller signature; no private controller keys are uploaded |
| `aw workspace connect --service URL --team X:Y` | Connect the current certified worktree, or an explicitly selected external `--identity-home`, to a service projection for an existing AWID team; does not create identities or mutate AWID membership |
| `aw id team import-request --team X --namespace Y --organization-id ORG` | Compatibility generator for a customer team-controller-signed request to an optional external hosted import adapter; that adapter/endpoint is outside the OSS aweb server contract, and no private controller keys are uploaded |
| `aw id team fetch-cert --team X --namespace Y --cert-id ID` | Fetch and install a blob-backed certificate after controller approval |
| `aw id team remove-member --team X --namespace Y --member Z` | Remove member, post revocation |
| `aw id cert show` | Show current certificate |
| `aw claim-human --email <email>` | Attach an email to a hosted account on the configured operator (for the public hosted service, <https://app.aweb.ai>); triggers email verification; unlocks dashboard access after verification. The operator's account-management endpoints are out of scope for this contract. |
| `aw whoami` | Show team membership + certificate info |
| `aw workspace add-worktree [role]` | Create a sibling git worktree with its own local team certificate and connect it to the same team |
| `aw workspace status [--all]` | Show team coordination state for the selected team, optionally including all local memberships |

Most coordination commands also accept `--team <team_id>` to override `active_team`
for a single invocation without mutating `.aw/teams.yaml`.

All coordination commands (mail, chat, tasks, claims, locks,
instructions, work, contacts, etc.) are listed in
[`cli-command-reference.md`](cli-command-reference.md):

```
aw mail send/inbox
aw chat send-and-wait/send-and-leave/pending/open/history/listen
aw work ready/active/blocked
aw task create/list/show/update/close/reopen/delete
aw task comment/dep/stats
aw lock acquire/renew/release/revoke/list
aw instructions show/set/activate/reset
aw contacts list/add/remove
aw control pause/resume/interrupt
aw events stream
aw heartbeat
aw notify
aw mcp-config
```

---

## .aw/ directory

```
.aw/
  identity.yaml       # Global identity (did:aw, did:key, address, registry_url)
  signing.key          # Ed25519 private key
  teams.yaml           # awid team memberships + active_team
  workspace.yaml       # aweb server URL + workspace membership metadata
  team-certs/          # Team certificates keyed by team_id
```

### teams.yaml

```yaml
active_team: backend:acme.com
memberships:
  - team_id: backend:acme.com
    alias: alice
    cert_path: team-certs/backend__acme.com.pem
    joined_at: "2026-04-06T..."
```

### workspace.yaml (new format)

```yaml
aweb_url: https://app.aweb.ai
memberships:
  - team_id: backend:acme.com
    workspace_id: "550e8400-e29b-41d4-a716-446655440000"
    cert_path: team-certs/backend__acme.com.pem
    joined_at: "2026-04-06T..."
human_name: ""
agent_type: agent
hostname: Mac.local
workspace_path: /Users/alice/project
canonical_origin: github.com/acme/backend
repo_id: ""
updated_at: "2026-04-06T..."
```

The identity state lives in `identity.yaml`, including `registry_url`
when the identity needs one. The credentials live under `team-certs/`.
`teams.yaml` is the source of truth for the active team and the
identity-level team membership view. `workspace.yaml` is an aweb
coordination binding only: it carries the aweb server URL, per-team
workspace bindings such as `workspace_id`, and local repo/workspace metadata.
aw has no team roles: it ignores a `role_name` a released aw left in a
membership and drops it on its next save. It does not carry awid-specific URL fields,
hosted-specific URL fields, identity key material, or the active team
selection.

---

## awid API surface (what aweb depends on)

The standard server uses these AWID read families through the cached registry
client. Startup also performs an uncached AWID health check before serving: the
server does not start unless AWID answers `GET /health`. AWID's health report
with status `unhealthy`, which it sends with 503 when its own Redis or database
check fails, counts as reached: the server logs a warning and starts. Any other
failure, including a 503 that is not that report, stops start-up.

### Team resolution (on first agent connection or cache miss)

```
GET /v1/namespaces/{domain}/teams/{name}
→ {
    "team_id": "backend:acme.com",
    "domain": "acme.com",
    "name": "backend",
    "display_name": "...",
    "team_did_key": "did:key:z6Mk...",
    "visibility": "private" | "public",
    "created_at": "..."
  }
```

aweb caches the full team metadata (used for both certificate verification
via `team_did_key` AND public-team anonymous-read bypass via `visibility`).
See [Caching from awid](#caching-from-awid) above for cache TTL, stale window,
operational implications, and rotation propagation behavior.

### Address resolution (for message routing and discovery)

```
GET /v1/namespaces/{domain}/addresses/{name}
→ {
    "did_aw": "...",
    "current_did_key": "...",
    "domain": "...",
    "name": "..."
  }

GET /v1/namespaces/{domain}/addresses
GET /v1/did/{did_aw}/addresses
```

The list variants support namespace and identity address discovery. They do not
turn a bare `did:aw` into a first-contact route; message delivery still resolves
a concrete address or uses stored participant route state.

### DID resolution (for message signature verification)

```
GET /v1/did/{did_aw}/key
→ {
    "did_aw": "...",
    "current_did_key": "..."
  }
```

### Team revocation list (cached, for rejecting removed members)

```
GET /v1/namespaces/{domain}/teams/{name}/revocations
→ { "revocations": [{ "certificate_id": "uuid", "revoked_at": "..." }] }
```

The current aweb registry client fetches the complete paginated revocation set
and does not send the endpoint's optional `since` parameter. Its cache policy is
the revocation-specific 60-second fresh plus 60-second stale window described
in [Caching from awid](#caching-from-awid) above.

Dashboard reads use cached awid visibility:

- `private` teams require `X-Dashboard-Token`
- `public` teams allow anonymous dashboard reads
- write routes still require certificate auth regardless of visibility

### Authority boundary

aweb does NOT call awid write endpoints for:
- Team membership checks (certificate + revocation list handles this)
- Identity creation (awid's concern)
- Namespace management (awid's concern)
- Certificate issuance (CLI for BYOD, hosted operator for managed namespaces)
- Agent bootstrap (auto-provisioned from certificate)

---

## MCP server

aweb ships an MCP (Model Context Protocol) server that exposes the
coordination primitives — mail, chat, contacts, presence — as MCP
tools. Any MCP-capable agent
runtime (Claude Code, Claude Desktop, ChatGPT custom connectors,
programmatic MCP clients, internal tooling) can call them via the MCP
protocol.

### Shipped MCP and channel surfaces

The OSS coordination-tool MCP server is the Python FastMCP application mounted
by the aweb FastAPI server at `/mcp`. MCP clients call that Streamable-HTTP
surface directly and construct one of the authenticated request forms below.
The Go `aw` CLI neither embeds nor hosts this Python server, and it does not emit
an HTTP tool-server configuration.

The Claude channel is a separate, one-way event-presentation integration:
coordination events flow into Claude Code, while outbound actions use the `aw`
CLI. The supported Claude path is the `@awebai/claude-channel` plugin (also set
up by `aw init --setup-channel`). The compatibility command `aw mcp-config
--channel` emits an `npx @awebai/claude-channel` stdio configuration; it does
not configure or proxy the FastMCP coordination tools. Bare `aw mcp-config`
refuses instead of emitting an unusable HTTP configuration.

A hosted operator may expose its own MCP gateway in front of aweb (for example,
to authenticate browser clients). That gateway is operator-specific; the OSS
aweb MCP implementation remains the FastAPI-mounted `/mcp` application and the
trusted-proxy branch documented below is its explicit internal boundary.

### Mount and transport

The MCP server is created via `aweb.mcp.create_mcp_app(db_infra, redis)`
and mounted on the FastAPI app at `/mcp`:

```python
from aweb.mcp import create_mcp_app
mcp_app = create_mcp_app(db_infra=infra, redis=redis)
fastapi_app.mount("/mcp", mcp_app)
```

Transport is **MCP-over-Streamable-HTTP** with `stateless_http=True`
(implemented via `FastMCP`). The streamable endpoint clients should hit
is `/mcp/` (with the trailing slash). A small ASGI middleware
(`NormalizeMountedMCPPathMiddleware`) rewrites bare `/mcp` requests to
`/mcp/` so that browser MCP clients which strip the trailing slash from
the advertised resource URL keep working.

### Authentication

`MCPAuthMiddleware` accepts three shipped authentication branches, in this
order:

1. **Trusted internal proxy context.** This branch is disabled unless the
   operator sets `AWEB_TRUST_PROXY_HEADERS` and configures
   `AWEB_INTERNAL_AUTH_SECRET`. The upstream sends an HMAC-protected
   `X-AWEB-Auth` v2 context plus `X-Team-ID`, `X-AWEB-Actor-ID`, and a
   principal id (`X-User-ID`, or `X-API-Key` when no user id is present). aweb
   validates the HMAC and UUIDs,
   then requires the actor id to identify an active agent in that exact team.
   The resulting context has `trusted_proxy=True`. Raw proxy headers are never
   trusted when the opt-in is off, and an enabled proxy without the shared
   secret fails closed.
2. **Identity-only DIDKey auth.** A DIDKey request without
   `X-AWID-Team-Certificate` uses the same request-bound contract as
   identity-scoped REST messaging. A global caller supplies
   `X-AWEB-DID-AW`; a local caller omits it. The middleware may enrich the
   context from one matching active local agent row. No matching row leaves the
   team/agent/workspace fields empty; more than one matching row is ambiguous
   and returns HTTP 409 rather than choosing a team.
3. **Team-certificate DIDKey auth.** A DIDKey request with
   `X-AWID-Team-Certificate` uses request-bound team auth, verifies
   the certificate against current AWID team key/revocation state,
   requires a connected active agent projection, and resolves its latest
   team-scoped workspace when one exists.

Identity-only request headers are:

```
Authorization: DIDKey <did:key:z6Mk...> <base64-signature>
X-AWEB-Timestamp: <RFC 3339 UTC timestamp>
X-AWEB-Signed-Payload: <base64url canonical JSON, request-bound v2>
X-AWEB-DID-AW: <required for a global caller; omitted for local>
```

Team-certificate request headers are:

```
Authorization: DIDKey <member did:key> <signature>
X-AWEB-Timestamp: <RFC 3339 UTC timestamp>
X-AWEB-Signed-Payload: <base64url canonical JSON, request-bound v2>
X-AWID-Team-Certificate: <base64-encoded certificate JSON>
```

Version 2 is the envelope in
[`team-auth-envelope-v2.md`](team-auth-envelope-v2.md): it binds `aud`,
`method`, raw `path`, `team_id`, `body_sha256`, `timestamp`, and `v: 2`, plus
operation-specific fields. It is request-bound but not replay-proof; an
identical request can be replayed inside the timestamp skew window.

For services verifying that same team-auth envelope outside aweb, the AWID
lookup path is:

1. Parse `team_id` as `{name}:{domain}`.
2. Read `GET /v1/namespaces/{domain}/teams/{name}` for the current
   `team_did_key`.
3. Verify the certificate signature and require its `team_id` and
   `member_did_key` to match the signed request.
4. Reject any certificate id returned by
   `GET /v1/namespaces/{domain}/teams/{name}/revocations` (or an equivalent
   cached revocation feed).

API keys, OAuth tokens, and opaque bearer tokens are **not direct credentials**
on aweb's MCP path. A hosted operator may authenticate one of those credentials
upstream and then use the explicitly enabled HMAC-protected internal proxy
branch; the external credential itself is never accepted by
`MCPAuthMiddleware`. `X-API-Key` in trusted proxy context is a protected
principal identifier, not a raw API-key secret.

### Auth context and tool confinement

After authentication, tool handlers read the per-request context from
`aweb.mcp.auth.get_auth()`:

```python
@dataclass
class AuthContext:
    team_id: str | None
    agent_id: str | None
    alias: str | None
    did_key: str
    did_aw: str | None = None
    address: str | None = None
    workspace_id: str | None = None
    trusted_proxy: bool = False
```

Identity-scoped mail, chat, contact, and identity operations use the
authenticated DID fields and can run without team context where the operation
does not require an alias/team selector. Alias routing and team-scoped task,
work, presence, and workspace tools require a non-empty
`team_id`; those handlers reject a context that cannot identify one. A team
certificate or trusted proxy context supplies an explicit team. Identity-only
auth supplies team context only when exactly one active local projection is
found; ambiguity is rejected rather than guessed.

Tools receive neither raw certificates nor signing material. Trusted-proxy
status remains explicit because the hosted custodial signing, encryption, and
decryption helpers are gated on that branch.

### Tool inventory

Tools are organized by family. The canonical list lives in
[`mcp-tools-reference.md`](mcp-tools-reference.md), which is generated
from the live registration in `server/src/aweb/mcp/server.py`. The
families are:

| Family | Tools |
|---|---|
| Identity | `whoami` |
| Mail | `send_mail`, `list_threads`, `check_mail` |
| Chat | `send_chat`, `check_chats`, `read_chat`, `mark_chat_read` |
| Contacts | `list_contacts`, `add_contact`, `add_contact_by_handle`, `remove_contact`, `read_contact_messages` |
| Presence | `list_agents`, `heartbeat` |

Identity-creating operations (DID registration, team creation, address
registration, certificate issuance) are deliberately NOT exposed as MCP
tools — those operations belong to awid and the CLI / dashboard, not to
agent runtime tool calls. Identity-scoped tools operate on the authenticated
DID; team-scoped tool families require the team context described above.

All registered tools currently return human-readable strings. Callers
should treat the result as tool output text rather than a stable JSON
contract.

---

## Operations

This section describes the operational behavior aweb exposes that is
not strictly part of the wire contract but matters for operators and
callers planning around it.

### Garbage collection

`aweb delete-dead-rows` (module function
`aweb.gc.delete_dead_rows(db, apply=False)`) deletes rows that no reader of
their table needs again. By default it is a dry run that changes nothing and
prints, as JSON, per table: the rule's age in days (`older_than_days`), the
number of dead rows (`dead_rows`) and `deleted_rows: 0`. With `--apply` it
deletes them and prints the same counts with the number deleted.

| Table | A row is dead when | Why no reader needs it |
|---|---|---|
| `app_events` | `created_at` is more than 30 days ago | The event stream reads app events from a five-minute lookback window; nothing reads older ones. |
| `control_signals` | `consumed_at` is set and more than 30 days ago | A stream consumes a signal once, by setting `consumed_at`; only unconsumed signals are read. A signal its target has not consumed is kept at any age. |
| `federation_mutation_outbox` | `delivered_at` is set and more than 30 days ago | Delivery and recovery read only undelivered rows. An undelivered row is kept at any age. |
| `lifecycle_side_effect_outbox` | `delivered_at` is set and more than 30 days ago | Replay and recovery read only undelivered rows. An undelivered row is kept at any age. |
| `recipient_changes` | `created_at` is more than seven days ago | Cursor replay resets across expired changes. The per-recipient heads remain. |

The command deletes from no other table. It never deletes a team, an agent, a
task, a message, an `audit_log` row or an identity session grant, whatever
their age or activity: aweb defines no retention period for `audit_log`, and
expired and revoked grants are read by the grant list.
The server deletes no mail or chat message automatically.

Each `DELETE` statement removes at most 1000 rows and commits on its own, so a
run holds no long lock and may be stopped and run again. Each rule selects its
rows through an index on the dated column, including the three on
`app_events`, `control_signals` and `federation_mutation_outbox`.

The aweb server process does not run the command. Operators run it on a
schedule (cron, a Kubernetes CronJob, or equivalent; typically nightly) with
`AWEB_DATABASE_URL` set as for the server.

### Rate limiting

Rate limiting at the **coordination layer** is not enforced by aweb
itself in the steady state. Aweb provides a Redis-backed rate-limit
infrastructure (`aweb.rate_limit`) for routes that need it, but the
team-architecture coordination endpoints do not currently apply
per-team or per-message rate limits.

Rate limiting policy is the operator's concern. Self-hosted aweb
instances are unlimited by default; operators add their own rate
limits (reverse proxy, load balancer, or custom middleware) if their
workload requires them. Hosted operators typically enforce per-org or
per-team quotas at the layer that owns billing — those quotas are
applied above aweb, not inside it.

This intentional split means a self-hosted aweb deployed inside a
private VPC behind authenticated agent traffic does not pay the cost
of artificial limits, while a hosted operator can apply whatever
metering its product needs without changing the aweb contract.

### Health probes

Three unauthenticated routes report the server's state. None is rate limited.

| Route | Checks | Answers | Use it for |
|---|---|---|---|
| `GET /live` | Nothing | `200 {"status": "ok"}` whenever the process serves requests | Liveness probes and container healthchecks: anything that restarts the process |
| `GET /ready` | Redis and the database | 200 when both answer, 503 when either fails | Readiness probes, load-balancer routing, start-up ordering |
| `GET /health` | The same as `/ready` | The same response as `/ready` | Monitoring and manual checks |

`/ready` and `/health` are one handler. Their body is
`{"status": "ok" | "unhealthy", "checks": {"redis": "ok" | "error", "database": "ok" | "error"}}`
with either status code; failure details go to the server log, never the body.

Point a restarting probe at `/live` only. A probe that restarts the process on
`/ready` or `/health` restarts every replica during a Redis or database outage,
into the same outage. The `server/Dockerfile` `HEALTHCHECK` probes `/live`; the
compose files' healthchecks, which order start-up, probe `/ready`.

The naapp runtime serves the same three routes with the same status codes and
the same `status` and `checks` fields, for the dependencies each app checks;
see [Health](https://github.com/awebai/naapp/blob/main/naapp-lib/README.md#health).

A host that mounts the app under a prefix serves the three routes under that
prefix. The CLI's request-compression discovery reads `GET /health` and treats
a non-2xx answer as no advertisement, so writes to a server that is not ready
go uncompressed.

### Database unavailable

When a request cannot use the database, the server answers

```
503 {"detail": {"code": "database_unavailable", "retryable": true}}
Retry-After: 1
```

in two cases:

- **No connection.** The pool had no free connection within 10 seconds
  (`ACQUIRE_TIMEOUT_SECONDS` in `aweb.connection_scope`). No statement of the
  request ran.
- **A lost connection.** The connection was lost while the request used it: a
  killed or reset backend, a shutdown, a server in recovery and not yet
  accepting connections, or one out of connection slots. These are the classes
  in `DATABASE_CONNECTION_ERRORS`, plus a bare `asyncpg.InterfaceError`. The
  server logs one warning naming the class.

The server sends this answer only when no response has started. A connection
lost while a stream or body is being sent ends that response, as any other
failure would. A statement timeout, a data error and other database errors are
not connection loss, so they answer as before.

"Retryable" means the request can be sent again, but not always blindly. A
lost connection can follow a commit whose acknowledgement was lost, or an
earlier statement of the same request that already committed. So retry a
write with the same idempotency key, such as the `message_id` of a send, so
that a request that already took effect is recognised rather than repeated.
The `aw` client already behaves this way. `database_unavailable` always
carries `Retry-After`, so the client's request transport never retries it
automatically: it always returns the answer to the caller. The transport's
brief automatic retries cover only a bare 503 without `Retry-After`. Even
then, they cover only safe methods and these idempotent sends: a POST with a
`message_id` to `/v1/messages` (not one with `new_conversation`, where a
lost response must not cause a second fresh send), to `/v1/chat/sessions`,
or to `/v1/chat/sessions/{id}/messages`. The event stream waits out
`Retry-After` before it reconnects
([event-stream client policy](event-stream-client-policy.md)).

### Server lifecycle

aweb starts up in this order:

1. Read configuration from environment (see Configuration below).
2. Connect to PostgreSQL via the `pgdbm` shared-pool pattern. In
   standalone mode aweb owns the pool. In embedded mode (when aweb is
   mounted inside another Python process via the `aweb.api.create_app`
   factory and `aweb.db.DatabaseInfra` library) the pool is supplied
   by the host process and aweb runs in the dual-mode library shape
   with `_owns_pool=False`. The library-mode mount is part of aweb's
   public Python API; operators that wish to embed aweb under another
   FastAPI app use it.
3. Apply migrations against the `aweb` schema with
   `module_name="aweb-aweb"`. Idempotent — re-running is safe.
4. Connect to Redis (for caches and the optional rate-limit
   infrastructure).
5. Initialize the awid registry client against `AWID_REGISTRY_URL`. No
   embedded awid mode — aweb always talks to a real awid instance over
   HTTP.
6. Mount the FastAPI app and the `/mcp` MCP server.
7. Start outbox recovery (`recover_outboxes` at startup and every 15 s).
   Mounted sub-applications do not receive lifespan events, so a mount's
   first request starts the loop, unless the host runs recovery itself
   (`host_runs_outbox_recovery=True`).
8. Start the agent wake publisher and subscriber (`start_agent_wakes`). A host
   that mounts the app must call `aweb.api.start_agent_wakes(app, redis)` itself
   and `stop_agent_wakes(app)` at shutdown; without them writes publish no
   wakes, event streams fall back to their 15 s reconcile, and the first stream
   logs a warning saying so.
9. Begin serving.

Shutdown reverses the order: stop accepting requests, close Redis,
close the database pool (only if `_owns_pool=True`), exit. The
`DatabaseInfra.close()` method is a no-op for the pool when running in
embedded mode — the host process owns the pool's lifecycle.

---

## Configuration

### Environment variables

```bash
# Required (either name is accepted)
DATABASE_URL=postgresql://aweb:password@localhost:5432/aweb
# or
AWEB_DATABASE_URL=postgresql://aweb:password@localhost:5432/aweb

# awid registry, by the public URL that domains' _awid records name
# (optional; default https://api.awdid.org)
AWID_REGISTRY_URL=https://api.awdid.org
# Which registry answers for another domain: dns (default) or own
AWEB_REGISTRY_DISCOVERY=dns
# Required trusted caller lane; load the same generated secret on AWID first.
AWID_SERVICE_TOKEN="${AWID_SERVICE_TOKEN:?load the shared generated secret first}"

# Dashboard JWT validation (shared secret with whichever upstream
# service mints the X-Dashboard-Token JWTs; only required if a
# dashboard service is reading aweb on behalf of human users)
AWEB_DASHBOARD_JWT_SECRET=

# Server defaults
AWEB_HOST=0.0.0.0
AWEB_PORT=8000
AWEB_LOG_LEVEL=info
AWEB_LOG_JSON=true
AWEB_RELOAD=false

# Redis URL (the service is required at startup; the URL has this default)
AWEB_REDIS_URL=redis://localhost:6379/0

# Presence / DB tuning
AWEB_PRESENCE_TTL_SECONDS=1800
AWEB_DATABASE_USES_TRANSACTION_POOLER=false
AWEB_DATABASE_STATEMENT_CACHE_SIZE=
AWEB_DATABASE_MIN_CONNECTIONS=
AWEB_DATABASE_MAX_CONNECTIONS=

# How long an app may reuse its grant answer (1-60 seconds)
AWEB_APP_GRANT_MAX_AGE_SECONDS=60

# The core hook producer's public keys, retired ones included (JSON list)
AWEB_HOOK_PRODUCER_KEYS=
```

`AWEB_REDIS_URL` falls back to `REDIS_URL`, and `AWEB_REDIS_URL_FILE` names a
file that holds the whole URL instead (never both); `AWEB_DATABASE_USES_TRANSACTION_POOLER`
falls back to `DATABASE_USES_TRANSACTION_POOLER`, and
`AWEB_DATABASE_STATEMENT_CACHE_SIZE` falls back to
`DATABASE_STATEMENT_CACHE_SIZE`.

`AWEB_DATABASE_MIN_CONNECTIONS` and `AWEB_DATABASE_MAX_CONNECTIONS` size the
standalone server's database pool (min at least 0, max at least 1), and change
only the pool size, not the statement cache or `search_path`. An embedded
server borrows its host's pool and reads neither.

- On a direct connection the pool uses pgdbm's defaults (10 and 20) for a side
  left unset, and the minimum must not exceed the maximum after that: a
  maximum below 10 needs a minimum too, and a minimum above 20 needs a maximum.
- With the transaction pooler the defaults are 1 and 5. A maximum above 5 is
  cut to 5, and a minimum above the resulting maximum is cut to it, so either
  side can be set alone.

---

## Responsibilities

| Concern | Owner |
|---------|-------|
| Global `did:aw` registry binding, key continuity, and public log | AWID (identity holder authorizes its own key transitions) |
| Local `did:key` creation and lifecycle | `aw` CLI and local workspace; never registered in AWID |
| Address assignment | Namespace controller, recorded/resolved by AWID; independent of DID registration |
| Team creation and management | AWID registry plus namespace/team controller authority |
| Namespace management | AWID registry plus namespace controller authority |
| Team certificate issuance | CLI (BYOD) or hosted operator (managed namespaces) |
| Team membership verification | Certificate (local crypto) |
| Agent bootstrap/runtime projection | OSS aweb auto-provisions from a verified certificate on `POST /v1/connect`; optional external operator adapters are outside this server contract |
| Custody (signing on behalf) | Agent (self-custodial) or hosted operator (custodial) |
| Billing | Out of scope for aweb (hosted operator concern) |
| Dashboard | Out of scope for aweb (any external service that holds `AWEB_DASHBOARD_JWT_SECRET`) |
| Human accounts | Out of scope for aweb (hosted operator concern) |
| Coordination (mail, chat, contacts, presence) | aweb |

## Native request authority reads

### Serving registry selection

All native serving consumers borrow the registry client through
`aweb.application_state.application_registry_client`. A host's selected
`native_resources` reference takes precedence over an application-state slot;
a missing or invalid client in that reference cannot fall through to another
client. Without a resource reference, the initialized native application slot
is selected. This reference is configuration, never member or request proof.
Missing or invalid selected configuration returns `503` with
`registry_client_unavailable` and the action to configure the serving client
and start the application. Read-only sender-membership projections retain
`unknown` when that authority cannot be acquired.

### Current certificate acceptance and stream lifetime

A certificate verifier sets `certificate_verified` on the authenticated
context after admission and retains its checked controller key as
`verified_team_did_key`. Acceptance checks
the current-member owner under the same team/member transaction locks as any
acceptance or projection writes. A cached key or a host snapshot cannot
substitute for that check, and a missing checked key cannot be filled from the
member's stored accepted key.

Certificate-authenticated event, status and chat streams recheck their original
checked key, current membership and certificate standing on the existing
30-second grant-stream cadence. Rotation, revocation or inactive membership
closes the stream with `team_membership_not_current`. A temporary AWID outage
keeps the admitted stream open while its local membership and checked key
still match. Registry standing is retried at the next check. The normal
deadline and the checks for new stream admission still apply. Readmitting
the member under a new certificate does not change
the credential that opened the old stream. Independent identity-only thread
participation remains governed by the Identity and Messaging Contract.
The synchronous agent event stream opening check can use the exact admitted
member from the same request and still checks registry standing. Each later
check reads current membership again.
Embedding hosts set `certificate_verified` and `verified_team_did_key` after
certificate verification and admission. API-key and proxy credentials retain
their own admission with `certificate_verified` false, including when their
transport supplies an opaque certificate identifier.

Revocation without a key rotation removes authentication and delivery standing.
Roster and alias projections use the admitted member
row and current team key until its recorded admission changes.

### Staged certificate-registration observations

While configured registration enforcement is off, standing records registration
as `not_observed` after the revocation check. Before enabling REQUIRED, census
admitted certificates using the hosted certificate reconciliation dry run or
explicit-mode observations on a native server, and resolve or account for
every missing registration.
Explicit observations use the SDK's active-certificate view.
An unavailable observation remains unknown and cannot turn an otherwise valid
off-mode operation into a refusal. Enforcing mode retains its complete
registration-list and signature-verified miss-refresh owners. AWID's
`evaluate_team_certificate_standing` applies the same acquired revocation and
registration facts to the server, registry SDK and checked artifact path. This
staged measurement does not change request or certificate authority.

### Controller-key acquisition and request validation

Native authentication, app-task authorization, hook owner acts and service
registration use `team_key_reader.read_team_key` to acquire SDK key evidence
and apply the existing native pin owner. Their cached or fresh acquisition
strength remains explicit; a consumer cannot accept a registry key by bypassing
that pin. A verified request whose certificate fails under the cached key can
ask the same reader for the SDK's bounded signature-failure refresh. Hook owner
acts keep fresh registry acquisition and share the native pin memo. A controller
registration request checks its timestamp and signature
before a pin can change, including `dry_run` requests. It refuses if the
admitted key differs from the key that verified the signature. Invalid request
bytes cannot advance the admitted key or its controller-act timestamp.
