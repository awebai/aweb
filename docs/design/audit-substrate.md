# Audit substrate: aw-hooks and logs

Hooks carry signed records of effects to owner-authorized targets. Logs is an
app that verifies, stores and serves those records. The
[hook contract](../hook-events.md) defines the catalog, signed bytes and
delivery credentials. The [logs chain contract](../logs-chain.md) defines the
stored chain and its signed artefacts.

## Authority

The layer that effects an action supplies its record. An app attests to its
own actions, including external calls it mediates. A producer signature
identifies the signing key. Custody is read from the address the signer's
certificate names (`identity_custody`, [awid-sot.md](../awid-sot.md#addresses)),
and a person is told from an agent by the kind of their registered ID.

The current AWID team key authorizes an [owner act](../owner-act.md). A BYOT
owner signs with their controller key. A custodian who holds that key signs
only on the owner's own confirmation of that exact act, as
[Who signs](../owner-act.md#who-signs) sets out. Binding activation can send
sensitive activity to a new destination, so installation and member authority
are insufficient. Production activation also requires an owner act because
it lets an app contribute records to the log.

A managed team's controller custodian can exercise its controller authority,
including designating a reader or changing a target. Keeping the controller
key in the owner's custody and running Logs on their own origin gives the
owner control of both authorities.

## Part A — aw-hooks

### A1. Terms

A **catalog** defines hook names, producer classes, strict payload schemas and
audit-critical effects. A **registration** binds a hook-only tool to a hook.
A **production** authorizes an app to emit a hook. An **event** represents one
effect and has a stable `event_id`. A **delivery** carries that event to one
eligible binding and can be retried.

### A2. The catalog, v1

An `aweb.hooks` v1 binding names a catalog id, version and hook. The
[public catalog](../vectors/hook-catalog-v1.json) fixes the five hooks, their
producer classes, precedence and closed field and code lists.

| Hook | Effect recorded |
| --- | --- |
| `post-secret-use-hook` | Use, refusal, approval, dispatch and outcome of a secret-mediated operation |
| `post-governance-hook` | App governance, with widening or narrowing fixed by the act |
| `post-manifest-command-hook` | Mutating tool calls, attributable refusals and reads named by the production |
| `post-mutation-hook` | The catalog's core mutation types |
| `post-command-hook` | The catalog's local command effects, reported by the member |

A more specific hook takes precedence for the same effect. Secret use and
governance have their own hook even when invoked as a manifest tool. Consumers
reject unknown catalog tuples and payload fields. A payload change requires a
new catalog version. Refs, bounded values and commitments carry the
audit information without copying message text, task titles or credentials.

For secret use, `use_ref` is an optional opaque correlation value also
returned to the requesting member. Refusal codes include
`dispatch_in_flight` and `generation_superseded`. The
[secret-use allowlist](../hook-events.md#post-secret-use-hook) specifies the
exact fields and their action requirements. The request and parameter
commitments are separately keyed HMACs. They bind the original authenticated
request and the validated typed parameters. Retries preserve the accepted
commitments, and a conflicting submission records its own attempted bytes.
A refusal can be recorded after the admission savepoint rolls back, omitting
an optional commitment if its input was unavailable.

A manifest command's `request_sha256` field is a keyed HMAC-SHA-256. The
[request commitment contract](../hook-events.md#post-manifest-command-hook)
defines its framing and installation context. A producer uses a dedicated
key because request bytes can contain credentials. The runtime requires a
valid key for this production at startup. Consumers verify provenance and
the commitment's shape. Retries carry the original signed bytes.

A [passkey evidence commitment](../hook-events.md#passkey-evidence-commitments-and-console-actors)
binds the exact assertion, credential key, challenge preimage and frozen
verification context. A verifier with the independently trusted public key can
check the retained proof after credential rotation. Raw proof and
credential-bearing request data stay in restricted storage. The commitment
survives proof deletion, which ends retrieval. A console governance event
uses a system actor and names the affected subject in its payload. Secret
use retains the requesting member as its actor.

### A3. Registration and owner activation

A [manifest](../app-manifest.md) declares
`hooks: {registration_version: 1, registrations, productions}`. Registrations
select a catalog tuple, a local tool with `invocation_contexts: ["hook"]` and
its scopes. A production can name distinct local non-mutating tools in
`reads`. An ordinary tool listing or call cannot invoke a hook-only tool.

The team server writes bindings from the digest-pinned manifest in the
installation transaction. A binding records the team, app id, origin,
installation id, generation, digest, catalog tuple and kind. It also carries
the registered tool, resolved method and raw path, scopes or production
reads, state and owner-act hashes. It starts pending. A new generation
supersedes the prior bindings and requires activation for the new digest.
Uninstall revokes its bindings.

`POST /v1/apps/hook-bindings/{binding_id}/activate` and
`POST /v1/apps/hook-bindings/{binding_id}/revoke` verify the signed owner act
against that exact binding. Production activation requires origin-verified
manifest bytes and a `hook-event` key declared in them. The owner-act
verifier reads the current team key fresh and consumes the single-use nonce
in the same transaction as the accepted effect. The app approval primitive
can retain the verified owner-act evidence.

`aw hooks bindings` reads bindings. `aw hooks activate` and
`aw hooks revoke` sign with the controller key. The client checks the
manifest bytes against the pinned digest, resolves the tool and shows the
hook, target, scopes and reads before signing an activation. Scopes and reads
are sorted and unique in the signed subject. `aw app role designate`,
`aw app role revoke`, `aw app credential register` and
`aw app credential replace` use the [app approval holdings](app-approvals/human-role-holders.md)
and [owner-act delivery](../owner-act-delivery.md) contracts.

Activation sets `active_from` to `activated_at` plus the resolution cache
bound. An ordinary event is eligible only when it occurred at or after
`active_from`. Revocation takes effect in the binding transaction. Producers
recheck before delivery and cancel delivery to a revoked target. A cached
view can still authorize a send until its freshness bound expires.

### A4. Server-side target resolution

The [app-to-team-server API](app-team-server-api.md) defines the discovery
chain, routes and `hook-resolve` credential.

1. An active production can list active registrations for its exact team
   and catalog tuple. An active registration can list active productions
   for that tuple. An app can read its own bindings by binding id or hook.
2. Results bind each target or producer to the app, installation, generation,
   origin and digest. Registration results supply the resolved method and
   raw path. Production results include its `hook-event` and
   `hook-delivery` keys with declared purposes.
3. The resolver uses the verified team server and the app's purpose-scoped
   credential. An event-supplied URL or ordinary member credential supplies
   no resolution authority.
4. Each response has `as_of` and `max_age_seconds`, capped at 60 seconds.
   When a view expires, callers require a successful refresh before using
   it. The same bound sets the activation pad in §A3.

The team server publishes core producer keys at
`GET /v1/hooks/producer-keys`. The consumer reaches that origin through the
verified team server record. The response lists validity windows, including
retired keys for historical verification. The operator supplies these keys
separately from controller, member and app keys.

### A5. The firing rule

Each effect has one logical event and one `event_id`. The caller's request
alone never establishes that the action happened. The app runtime emits
`post-manifest-command-hook` for admitted mutations and attributable
refusals, and for the production's named reads. It resolves the exact tool
under the pinned manifest and applies the catalog's precedence.

The catalog assigns core mutations and local command effects different
producer classes. A member-signed event is agent-reported. The member
controls its client process and can omit its own events. A mediated effect's
audit evidence comes from the producer that controls the effect.

### A6. The canonical envelope

An Ed25519 signature covers `aweb.hook-event/1\n` followed by the canonical
JSON envelope. The [envelope contract](../hook-events.md#event-envelope)
defines its exact encoding, producer and actor rules. The event id is fixed
at enqueue. Server-producer sequence numbers are scoped by producer, team
and hook and allocated with the event in the effect transaction. A consumer
can judge authenticated sequence gaps only inside the applicable binding
interval. The resolved producer key and the actor's evidence have separate
roles. In a client event the actor's key and certificate identify its signer.

Go's `internal/hookevent` and Python's `aweb_naapp.hooks` use the shared
catalog, envelope and delivery vectors. An app signs the envelope with a key
declaring `hook-event` and authenticates delivery with a key declaring
`hook-delivery`. A signature for one purpose grants no authority for the
other.

### A7. Delivery

The shared outbox stores the exact signed event in the producer's database
under the `hooks` channel in the effect transaction. The drain materializes
one delivery per eligible binding and sends identical event bytes to each.
It uses the resolved target origin and the shared egress guard, which checks
the destination and follows no redirects.

The [delivery credential](../hook-events.md#the-delivery-credential) signs
the audience, method, raw target and exact body hash, together with the team,
binding, event and producer. The receiver returns `appended` or `duplicate`
and any signed receipt. Different bytes for the same team and event id
return `409 event_conflict`. The producer retries transient failures with
bounded backoff. A conflict is surfaced and ends retry. A delivery that
passes the configured horizon is stalled and surfaced. The receiver
deduplicates logical events because the transport can deliver them more
than once.

`HookProducer.require_admission` requires a fresh view with at least one
eligible target whose backlog is within the configured bound. That backlog
includes owed work before delivery rows are materialized. One current target
suffices alongside a stalled secondary. A gated effect refuses when no target
qualifies or its event cannot commit. Secrets commits the durable dispatch
intent and its event before the external action. The
[audit gate](../hook-events.md#the-audit-critical-gate) defines which steps
require admission. `enqueue_refusal` bypasses only target and backlog gates
for refused secret use. It preserves signing and atomic storage and issues
no effect authority. When no target is eligible, it records zero deliveries
owed. `enqueue_lifecycle` preserves post-dispatch facts and non-authorizing
approval decisions without a target or backlog gate. Narrowing governance
likewise requires the local record but can proceed during delivery outages.

The outbox prunes eligible drained rows after 30 days. It keeps undrained
rows, tracked faults and each target's latest receipt. The receipt witnesses
the target's chain prefix even after older delivery rows are pruned.

### A8. Stream separation

Hooks use their own credentials, routes and outbox. Verified app events use
the `app-event` wake path. Logs subscribes to hooks. The in-process
[`on_mutation` callback](../aw-hooks-sot.md) drives best-effort wakes after
commit and carries no audit authority.

### A9. Trace correlation

A trace id is 16 bytes as 32 lowercase hex characters, excluding all zero.
A producer uses a valid `trace_id` from the signed team-auth v2 payload
with `trace.origin: "signed_request"`, or supplies a producer trace when
one is absent or invalid. The manifest-command runtime reads the verified
request payload. Unsigned controls cannot choose a signed trace. A trace
correlates effects and supplies neither authority nor deduplication.

### A10. Core mutation catalog

The [core mutation catalog](../hook-events.md#post-mutation-hook) fixes the
mutation types and redacted fields a core event can attest to. The
`on_mutation` callback is separate. The
[core signer rules](../hook-signer-unavailable.md) specify signer authority
and local accounting when an owed firing cannot be signed. The
[terminal delivery contract](../hook-terminal-delivery.md) specifies the
separate authority for a binding's final record.

### A11. Conformance vectors

- [Hook catalog and schema cases](../vectors/hook-catalog-v1.json)
- [Binding cases](../vectors/hook-binding-cases-v1.json)
- [Event envelope](../vectors/hook-event-envelope-v1.json)
- [Delivery credential](../vectors/hook-delivery-credential-v2.json)
- [Owner act](../vectors/owner-act-v1.json)
- [Signed team-auth trace](../vectors/team-auth-envelope-v2.json)
- [Passkey evidence](../vectors/passkey-evidence-v1.json)
- [Logs chain](../vectors/logs-chain-v1.json)

## Part B — Logs

### B1. The installation

Logs runs on a pinned app origin and a separate console origin with its own
schema. Its manifest registers `ingest` as a hook-only tool for the five
catalog hooks. The ingestion route is `POST /v1/hooks/ingest` on the app
origin. Console reads use reader sessions at the console origin.

### B2. Ingest

1. Verify the transport signature, configured audience, exact raw target,
   body hash and timestamp.
2. Resolve `binding_id` to this installation's active registration in
   the signed team and hook. Enforce `active_from`. Unavailable authority
   returns 503 so the producer can retry.
3. Verify the event signature and its binding to the transport signer.
   An app producer needs an active production and an authorized key for that
   generation. A core producer uses a key published at the team's verified
   server. A client producer requires a current team certificate and an
   event from the client class with the signer as actor. New client events
   are subject to per-member event and byte quotas, defaulting to 30 events
   and 128 KiB per minute.
4. Check the catalog and payload allowlist and enforce the occurrence-time
   bound.
5. Deduplicate on `(team_id, event_id)`. Identical bytes return the original
   receipt. A conflict preserves the stored event and records a fault that
   verification can report.
6. Append the verified bytes and key and binding evidence in one
   transaction, then return the signed receipt. The evidence records
   `kid`, the key, its declared purposes, the installation generation and
   the applicable binding ids so a retained event can be checked after a
   key or installation changes.

### B3. Chain and checkpoints

The team head is locked while Logs allocates the next gap-free team sequence,
commits the producer bytes with a fresh salt and links the event hash to the
prior position. A signed `aweb.logs-receipt/1` witnesses that exact position.
Producers keep the latest receipt for each target. Logs emits signed
`aweb.logs-checkpoint/1` checkpoints for moved heads on a configurable
interval, 300 seconds by default. Manifest key purposes `logs-receipt` and
`logs-checkpoint` govern those signatures.

The [chain contract](../logs-chain.md) specifies genesis, epochs, commitments,
receipt and checkpoint bytes, verification and export. A witnessed receipt or
checkpoint lets a verifier detect a conflicting history. Before an
independent witness exists, anyone controlling Logs' key can replace the
chain. A producer with signing authority can still report a false effect.

### B4. Event projections

Read projections select identifiers, timestamps, event and result types,
trace, actor and operation references from the verified envelope. Mediation
is derived from verified producer evidence. The event carries custody only
where the verifier read it from the registry
(`identity_custody`, [awid-sot.md](../awid-sot.md#addresses)). A member
signature alone cannot establish who holds its key.

### B5. Owner-gated reads

The controller designates `logs.reader` through
[app approval holdings](app-approvals/human-role-holders.md). The holding
binds a current human member and a credential made for Logs' console origin.
Credential replacement retires the previous credential. Revocation ends the
holding. A reinstall scopes holdings to the new installation, and a
team-auth removal refuses to remove the last reader.

The console's short-lived sessions authenticate `GET /v1/events`,
`GET /v1/tail`, `GET /v1/export` and `GET` or `POST /v1/verify`.
Reader operations check the current installation and holding.
`POST /v1/reader-removals` refuses to remove the last reader with
`last_reader_protected`. A member or app delivery key supplies no reader session. An owner can govern reader
credentials without using the controller key as a read credential.

### B6. Append-only, retention and erasure

Logs appends accepted events and governance records. Retention and erasure
remove event content, signature, salt and the associated read projections
while preserving the chain position, links and content commitment. Removing
the salt prevents verification of guesses about purged content. Verification
reports purged ranges and their governing act. Exports retain the chain
skeleton and witness evidence.

The [owner-act contract](../owner-act.md) defines the exact team-bound
subjects for retention, erasure and legal hold. The retention worker
honours holds. A separate purge ledger preserves purge facts across a
content database restore. Startup reapplies those facts before serving, and
redelivery preserves a previously purged event's content boundary. Backups
require a disclosed expiry deadline for content.

### B7. Self-hosting

A team can activate an installation at its own Logs origin. A second origin
requires its own app id while the first is installed. To switch targets
while maintaining an audit-critical destination, activate the new target,
wait for its `active_from`, then revoke the old one. During the overlap,
each target receives the events owed to it and maintains its own chain.

### B8. Mediated facts and agent-reported activity

Logs' integrity checks can show how a recorded event was authenticated and
whether its position agrees with witnessed history. A client event remains
agent-reported. Activity outside a mediated path, including arbitrary
process and filesystem use, is outside the producer's evidence.

## Shared implementation

The shared `aweb_naapp` kit owns catalog validation, signing, owner-act
verification, resolution, commitment framing and the transactional outbox.
The `hooks` extra can run without the console stack. A runtime uses its one
verified resolver across admission and delivery. The shared signing-key
loader accepts a 64-hex Ed25519 seed and refuses unsafe or non-regular key
files without putting key bytes in errors. The commitment helper takes
complete bounded input from the caller and holds separate keys for audit
commitments and artifact signing.

The team server owns installation bindings and public producer key metadata.
The app runtime owns its effects and producer transactions. Logs owns
ingestion, reader policy, chain storage and verification.
