# Terminal hook delivery

Status: proposed consistency amendment to [hook events](hook-events.md),
assigned by the secrets coordinator on 2026-10-23. It requires receiver,
resolution and producer fit, then independent review and Athena. Until the
amendment and its shared implementation are accepted, active-only admission
continues. This document specifies the exception; it does not claim it ships.

## Authority and scope

The team controller authorizes a registration. The operator's separate core
hook key attests the binding's end and authorizes delivery of its final record.
Neither an app key, a member key nor a controller key is a core producer key.
The receiver discovers core authority through the team's current
`TeamServerDirectory` anchor. An event-supplied origin, a self-signature or a
bare key listing never establishes that authority.

An `active` registration that becomes `revoked` or `superseded` is owed exactly
one logical `post-mutation-hook` event with `mutation_type=hook_binding.revoked`.
It receives that event even if registered for another hook. This is also a
deliberate exception to the `active_from` pad: an owner-activated registration
ended inside the pad receives its own final record, and no earlier activity.
A never-active `pending` registration receives nothing. A production has no
target endpoint and receives no terminal delivery. Their state changes still
produce the ordinary governance evidence owed to other active registrations.

The exception is limited to that event and that exact old binding. It neither
reactivates the registration nor grants reads, production, general ingest or a
new generation's activation. The new generation starts pending. Existing
event envelopes, catalog event identity and ordinary delivery v1 stay intact.

## Producer transaction and backlog

The lifecycle service calls one shared `aweb_naapp` end-binding operation in
the transaction that ends the binding. Core supplies the locked old binding
and verified transition; the kit supplies outbox storage, cancellation,
terminal materialization and transport. Core has no second outbox or custom
network sender. Any schema additions are new ordered kit migrations, applied
to core through the kit's migration module.

The signed path below requires a usable core signer. If it is unavailable,
the [signer-loss correction](hook-signer-unavailable.md#terminal-obligations)
keeps the end, old target and local accounting durable with a sequence
reservation and an outstanding terminal obligation. Its local cancellation
counts do not become receiver-verifiable explanations without signed evidence.

Under a per-producer/team/binding fence shared with enqueue and materialization:

1. Preserve the old registration's identity, installed digest, resolved tool
   endpoint, activation evidence and active interval. Never resolve its
   destination from a later installation or from the incoming event.
2. Account for outstanding local events owed to that binding. This includes
   eligible events not yet materialized: retain an explicit cancelled
   `(event_id, binding_id)` tombstone for each, alongside cancellation of its
   materialized pending/stalled deliveries. Do not mark an entire event
   materialized or drained just to cancel one target; its other deliveries
   remain owed. Already acknowledged events are not counted as cancelled.
   Retain rejected/conflicting delivery faults distinctly; cancellation must
   not erase them or relabel them as delivered.
3. Allocate one terminal event ID and core sequence, build and sign the normal
   revocation envelope, and retain one terminal authorization capsule below.
   Persist its fixed old target with the event in the hooks outbox, even when
   ordinary registration resolution returns no target. The terminal event is
   excluded from cancellation and cannot be lost by an empty normal resolver.
4. Commit the binding transition, local cancellation evidence, immutable event,
   capsule and terminal obligation together. A rolled-back transaction exposes
   none of them. Ordinary active post-mutation registrations receive the same
   signed event bytes through ordinary delivery; the ended target receives a
   different wrapper around those unchanged bytes.

This requires the shared-kit extension in **aweb-acgh.16.30** before terminal
S2 wiring. Today's delivery loop holds a row lock across network transport;
calling today's `outbox.cancel` alone would wait for an ACK and is insufficient.
Use nonblocking end fencing plus attempt-result CAS/leases, or an equivalent
shared design: do not hold a cancellation-conflicting lock across transport,
and serialize multi-binding operations in deterministic binding-ID order within
the existing team/installation lock order.

The fence closes the race with a drain that already selected an event. A
committed cancellation cannot be overwritten by an in-flight attempt's later
ACK/retry result. A request already on the wire may reach the receiver; the
receiver seal below resolves that race. No network operation or receiver ACK
holds the transition transaction open. Containment does not wait for remote
availability. A database failure is a failed local commit, not a reason to
retain active authority while waiting for a target.

The event's optional cancellation count and sequence range describe **core's
own** exact cancellations, including unmaterialized owed events. A range is
per producer, team and source hook; it never describes all producers. Newly
emitted core revocation payloads with nonzero cancellations carry
`cancelled_seq_ranges`: an ascending list of exact maximal disjoint inclusive
ranges, each a canonical `first:last` decimal string, with no leading zeros.
Both endpoints are positive safe integers, `first <= last`, ranges neither
intersect nor touch, and `cancelled_count` equals the sum of their lengths.
Thus cancelled 10 and 12, with 11 acknowledged, is exactly
`["10:10", "12:12"]`, count 2. Every remaining mutation sink receives both
ranges inside the **one unchanged signed terminal event**. The list has the
safe-integer sequence-space bound, not an arbitrary smaller fragmentation cap;
transport resource limits still apply, and evidence is never truncated.
A zero count omits the list. Never emit legacy first/last fields alongside it.

Legacy contiguous `cancelled_seq_first/last/count` remains parseable for the
existing vector and retained evidence. It explains an exact range only when
count equals the inclusive width. Sparse legacy bounds alone do not identify
which gaps were cancelled and must not silently explain them. The new shared
semantic verifier checks ordering, bounds and total arithmetic; the generic
catalog reader checks the list/item schema and exclusion rules.

Each other producer applies the same shared-kit fence to its own outbox when
it learns the binding has ended, within the existing 60-second resolution
bound. It retains cancelled tombstones for unmaterialized owed events too.
Events committed through a stale view inside that window are cancelled, never
backfilled into the ended target or a new generation. Other targets keep their
own delivery obligations. Each app producer records its own cancellation
governance evidence as specified below. There is no cross-database atomic
count. A gap without its producer's explaining evidence remains unexplained.

## Immutable authorization capsule

Use the hook envelope's strict canonical JSON, depth and scalar rules, strict
unpadded base64url for byte strings, and its unique 86-character unpadded
standard-base64 Ed25519 signature spelling. No field permits free text or
credential values. Unknown fields, duplicate keys, nulls, floats and alternative
encodings are refused.

Let `E` be the **ordinary** canonical delivery body containing exactly
`hook_event` (the base64url of the event's complete signing bytes, prefix
included) and `signature` (its detached signature). Define:

```text
event_sha256 = hex(SHA-256("aweb.hook-terminal-event/1\n" || E))
capsule_signing_bytes = "aweb.hook-terminal-authorization/1\n" || canonical(C)
```

`C` has exactly these required fields:

| Field | Meaning |
| --- | --- |
| `v` | Integer `1`. |
| `team_id`, `binding_id`, `event_id` | Exact team and old registration, and its one terminal event UUID. |
| `event_sha256` | The commitment above, including the immutable event signature. |
| `authorized_at`, `ended_at` | Canonical millisecond UTC times. `ended_at` equals the event's `occurred_at`; `authorized_at` equals `fired_at` and is no earlier. |
| `ended_state`, `reason` | `revoked` with `owner_act` or `uninstalled`; `superseded` with `superseded`. |
| `issuer` | Exactly `{origin, kid, did_key}` of the core event signer. |
| `target` | The exact old owner-activated registration snapshot below. |

`target` has exactly `kind` (`registration`), `app_id`, `installation_id`,
`generation`, `digest`, `origin`, `tool`, `method`, `path`, `catalog_id`,
`catalog_version`, `hook`, `activated_at`, `active_from`,
`activation_act_sha256`, and `receipt_keys`. `receipt_keys` is the exact list of
`{kid, did_key, purposes}` authorized at the end transaction for the narrow
`hook-terminal-receipt` purpose, derived from the old digest-pinned manifest
and the old generation's authorized keys immediately before this same
uninstall/update retires them. Independently revoked keys are excluded.
Ordinary registration activation remains valid without this new purpose;
there is no new activation gate. If the old pinned manifest authorizes no such
key, use an empty set: containment still commits, while terminal completion
remains unacknowledgeable and surfaced for reconciliation. Never resurrect a
live-key lookup after uninstall or substitute keys from a new generation. Types and spellings are those of the binding and
owner-act contracts. `path` is the resolved external raw path and query;
`method` is `POST`. The snapshot is derived from stored owner-activated bytes,
not installer-supplied substitute keys or a new tool resolution. Its IDs,
catalog and original hook equal the event payload's binding identity. The
envelope's team and producer equal the capsule's team and issuer. The event
has `result_status=success`; its reason equals the capsule's reason. The
event's owner-act commitment remains required for an owner-act revocation.

With a valid signer, the core key that signs the event signs the capsule in
the same transaction. If the signer is unavailable at the end, the
[signer-unavailable correction](hook-signer-unavailable.md#terminal-obligations)
commits containment and a durable outstanding terminal obligation instead.
No unsigned reservation or later ordinary event can stand in for this event,
capsule or receiver completion.
The capsule is never rebuilt on retry or after an install changes. Persist
its bytes and signature with the terminal target. It is authority only for
the committed old-binding transition and the committed event hash, not a
general assertion that this target is active. It is carried with delivery;
no public binding-history endpoint or restored `hook-resolve` grant is needed.

## Separate terminal request credential

Dispatch by an exact new scheme and auth value. Ordinary v1 delivery continues
to require its two-field body, matching event/transport signer and active
binding. It never accepts a terminal wrapper or silently relaxes a check.

The terminal HTTPS request to the pinned old endpoint has canonical body:

```text
{hook_event, signature, terminal_authorization, terminal_signature}
```

The first two fields are unchanged from `E`. `terminal_authorization` is strict
base64url of the complete capsule signing bytes; `terminal_signature` is its
detached signature. It uses these headers:

```text
Authorization: AWEB-Hook-Terminal DIDKey <current-core-did:key> <signature>
X-AWEB-Signed-Payload: <strict base64url canonical credential payload>
```

The signed credential payload has the ordinary delivery fields, with `v=1`,
`auth=hook-terminal-delivery`, and `producer=core`. Its `kid` and `did_key`
identify the **current transport signer**; `body_sha256` commits to the whole
four-field body. Its team, binding and event IDs equal the capsule's. Audience,
method and raw path bind the actual old endpoint; timestamp is canonical UTC
to the second with the existing 300-second skew bound. Signature and canonical
encoding checks follow ordinary delivery. There is no client certificate.

Unlike ordinary v1, this scheme permits a different **core transport key**
from the immutable core event/capsule key. It permits no different producer
kind, team or core origin. A parsed terminal body under `AWEB-Hook`, or an
ordinary body under `AWEB-Hook-Terminal`, is refused. No fallback to the other
scheme occurs after refusal. Existing HTTPS, no-redirect and egress rules apply.

### Key windows and authority changes

Resolve the team's current core server and public key set through the shared
`NaappRuntime.team_server_directory()` and `hook_resolver()` accessors. Do not
construct a parallel resolver or use the event/capsule origin to select one.
Fetch evidence outside chain/authority locks; fail closed if its freshness
expires before admission. No expired cache is an authority fallback.

Require both immutable signatures to verify under the same listed core
`kid/did_key`, whose validity interval covers event `occurred_at`, `fired_at`
and capsule `authorized_at`. Intervals are `[valid_from, valid_until)`, with
null `valid_until` denoting no end. A retired public key can establish those
historical signatures; it cannot authorize a fresh retry signature. The
transport key must be listed and valid both at the signed request timestamp
and at receipt. Rotation therefore retains historical public evidence while
the active private key signs fresh retries. No retired private key is needed.

The current anchored origin must equal both event origin and capsule issuer
origin. A controller rotation with the same server triggers normal fresh
discovery and key checks; the old controller key is not a producer verifier.
After a team-server move, deletion or unverifiable predecessor anchor, this
contract does **not** infer historical authority from a cached old record or
automatically re-sign/re-route the event. The terminal obligation remains
pending/stalled with `terminal_reconciliation_required`, surfaced to the
owner. It is not delivered, ordinarily cancelled, silently expired, or proved
complete. A supported migration/reconciliation must establish authority before
any dispatch resumes; this amendment invents no historical registry service.

Uninstall and app origin changes do not remove the capsule or historical core
evidence. They never change the old destination. If that endpoint no longer
exists or cannot accept the record, retries remain outstanding and surfaced.
Keeping the old endpoint reachable until terminal receipt is orderly rollout,
not a condition that delays revocation. Terminal retries continue to the pinned
old origin while the obligation is outstanding. If that domain changes hands,
its new holder can receive the final record, including team and binding
identity, cancellation ranges and the owner-act commitment. The terminal
record must remain value-free; pinning the origin does not establish continuing
receiver ownership. A new domain holder without the old receipt key cannot
produce a valid binding-seal acknowledgement, so the obligation remains surfaced.
Supersession of an already-ended binding creates no second terminal event;
its first obligation remains for that old binding. A later-active new generation
has its own independent end.

## Receiver admission, dedup and sealing

For terminal requests, validate the new transport credential and immutable
envelope/capsule under the fresh anchored evidence above. Require the exact
`post-mutation-hook/hook_binding.revoked`, core producer, successful transition,
matching event commitment, old binding identity and reason. Compare capsule
target app ID/origin/tool/method/raw path to the receiving app's configured
hook-only endpoint. Retain its digest as authenticated historical binding
evidence; do not demand the now-deleted installed grant or current generation.
An active registration on some other team/hook is never substitute evidence.
The only bypasses are ended registration state, its original hook, and the
pad for this one event. All schema, team, endpoint and provenance checks remain.

Serialize ordinary admission and terminal sealing under the same per-team,
per-binding transaction fence, with consistent lock ordering before the chain
head. The ordinary path checks this durable seal even with an otherwise fresh
active cache. An ordinary transaction either appends before sealing or refuses
after it; it cannot commit later using a pre-seal check.

Within that transaction:

1. Reject a different terminal event/hash/capsule for an already-sealed binding
   with `409 terminal_conflict`. Same event ID with different immutable event
   bytes is the existing `409 event_conflict`. Nothing is overwritten.
2. Dedup the event on **`(team_id, event_id)`**, as for ordinary ingest. If it
   already arrived through another active registration, return its original
   receipt and do not append it again. This duplicate path still seals the
   addressed old binding atomically. Dedup never skips the seal.
3. Otherwise append the immutable event once to the team chain. Insert the
   binding seal, capsule and historical/current key evidence with that append
   in the same transaction. Retain the original receipt and the exact evidence
   mapping binding to event, including for a duplicate through another binding.

Before committing the seal, generate and store the receiver-signed binding-seal
acknowledgement below, including on the event-duplicate path. Only after commit
return the normal appended/duplicate result and original event receipt,
plus that signed acknowledgement. Unsigned `binding_id`/`terminal_sealed`
flags are not completion evidence. Identical terminal retries return the same
stored acknowledgement and original receipt; no second append or new seal
signature/time is generated. A legitimate retry's current transport key or
timestamp does not change event/capsule/seal identity. No receipt claims
exactly-once network delivery.

### Receiver-signed binding-seal acknowledgement

Its signing bytes are `"aweb.hook-binding-seal/1\n" || canonical(S)`, with the
same canonical and signature encodings as the capsule. `S` has exactly:

- `v=1`, `team_id`, `binding_id`, `event_id`, and `event_sha256`;
- `capsule_sha256`: SHA-256 of `"aweb.hook-terminal-capsule/1\n"` followed by
  the canonical object containing the exact `terminal_authorization` and
  `terminal_signature` strings;
- `event_result_sha256`: SHA-256 of `"aweb.hook-terminal-result/1\n"` followed
  by canonical `{event_id, receipt}` with the exact original signed event
  receipt returned to the producer. If a generic target issues no ordinary
  receipt, its canonical result contains only `event_id`. Logs always includes
  its unchanged original chain receipt. Exclude retry-varying disposition and
  all terminal fields from this commitment;
- `sealed_at`: the canonical millisecond UTC time of the first seal transaction;
- `receiver`: exactly `{app_id, installation_id, generation, digest, origin,
  kid, did_key}`, matching the capsule's old target and one of its authorized
  receipt keys.

Return strict base64url of these complete signing bytes as `binding_seal`, and
its detached signature as `binding_seal_signature`. The configured receiving
app key signs, never a core, controller or member key. `hook-terminal-receipt`
is a separate generic app-key purpose; Logs may declare the same physical key
for it and `logs-receipt`. The capsule's authenticated old-key snapshot grants
only this exact event/capsule's completion acknowledgement after uninstall or
supersession, not general signing or restored app privileges. A receiver must
retain that private key until the first seal acknowledgement is durably
stored; after that, retries use the stored bytes without the old private key.
Key loss before signing or an empty snapshot is a surfaced outstanding
obligation, not permission to substitute a new unregistered key. A later-key
rotation does not rewrite an existing seal.

The producer verifies the signature, exact capsule-authorized key/purpose and
receiver identity and all event/binding/hash/result fields. Apply the existing
**300-second** clock-skew policy across the core and receiver clocks:
`sealed_at >= ended_at - 300 seconds` and
`sealed_at <= producer_received_at + 300 seconds`, where
`producer_received_at` is the producer's live clock when it receives this
terminal HTTP response. It is **not** the original event's chain receipt time,
which may precede sealing through another binding. A stored acknowledgement
need not be fresh on retry; its immutable lower bound stays tied to this end,
while the request transport credential is freshly timestamped each attempt.
A lagging receiver clock and a delayed response carrying an old original
receipt therefore cannot permanently strand a legitimate stored seal. It retains
the signed seal plus the original receipt and capsule/key evidence in its
outbox acknowledgement. Offline export/verify checks the same evidence.
An old event receipt plus a capsule **without this receiver signature** proves
an authorized, still-unacknowledged terminal obligation, never completion.
Changing a binding, capsule, receipt, receiver key or seal bytes must fail.
The seal, acknowledgement bytes/signature and any first event append commit
atomically; rollback exposes none of them. The duplicate path stores the same
seal acknowledgement without a second team-chain append.

The seal closes only that registration. Other registrations of this logs
installation, other teams and the team's continuing chain remain open. The
terminal event may precede its seal in global chain order when it arrived
through another binding; the authenticated binding-to-event seal evidence,
not a second copy of the event, records completion of that binding. Export and
`verify` retain and check that relation and distinguish an outstanding final
obligation from an acknowledged seal.

Ordinary delivery after sealing returns `410 binding_ended`; the producer
cancels only that ordinary delivery, retaining the reason. A terminal request
never treats that response as completion. Missing/stale anchor or key evidence
returns 503 without append/seal; malformed signatures return 401, unauthorized
target/event/capsule combinations 403, and conflicts 409. All failures are
distinctly logged without event content or credentials. Permanent faults remain
surfaced; network/5xx retries and the disclosed stalled horizon remain durable.

## Each app producer's cancellation evidence

An app with an active `post-governance-hook` production emits the generic
`hook_delivery.cancelled` act from its local end-binding transaction. Direction
is `narrowing`, authority is `outbox_state`, and actor is exactly
`{"authority_mode":"system","attestations":[]}`. The app signs only its own
outbox facts, not the owner's revocation or another producer's activity. This
act grants no new production authority. Unsupported or no-longer-authorized
producers leave a visible unexplained gap; they do not fabricate a record.

Required fields are `source_binding_id` (UUID), `source_hook` (one of the
three app-produced server hooks), `source_seq_first`, `source_seq_last` and
`cancelled_count` (positive safe integers), plus `reason_code=binding_ended`.
The event's team and complete app producer identity identify the source
sequence namespace. One record describes one contiguous range, with
`first <= last` and `count = last - first + 1`, derived from persisted
cancellation tombstones. Disjoint cancellations produce separate records.
No resource/role/approval fields, owner/passkey commitments, human identity,
raw requests or cancelled event contents are included. These fields and this
authority are forbidden on all other governance acts.

The shared kit atomically enqueues each summary with its local cancellation
and preserves an emission marker so recovery cannot mint the summary twice.
No target/backlog gate delays this narrowing transition; without targets its
record persists without retroactive delivery to future registrations. The
remaining active governance registrations receive it under ordinary app
production/key verification. `verify` attributes an explained gap only to the
matching producer/team/source hook and affected binding; the source producer
must match, and the range arithmetic must hold. An unrelated summary never
explains another producer's missing events. No summary means unexplained.

## Deliberate catalog re-freeze and implementation evidence

The coordinator authorized an in-place v1 re-freeze under decision 93 on
2026-10-23 (`c00d8528-4b9d-457e-8c53-e2e3e8d2f0cb`). Its evidence receipt is
`e09dce11-f2dc-4baa-8a3b-3fdcbb9790ed`, against public main `38cc429d2c0f`:
the only concrete governance producer is Secrets; Folio/Library/core have no
emitter; no mounted Logs receiver is landed; the coordinator's DNS/manifest
checks find neither hosted Secrets nor Logs, and no hosted Secrets deployment
has been authorized. Open tasks and published parser packages alone are not
deployment evidence. These are scoped first-party findings, not a claim to
have inventoried every third-party source checkout. A third party could
self-host unreleased public source; that residual is explicit in the ruling.
If a deployed v1 consumer is found, stop this re-freeze and use the next catalog
version with Juan's decision. No previously accepted payload is removed.

A second in-place re-freeze bounds the `host` type at 253 characters
(aweb-acgh.16.47, coordinator ruling `5c4aa58d-e112-4213-aa88-412cf247e569`): no
secrets or logs installation is deployed, and the secrets broker already
refuses a longer host name, so no previously accepted payload a producer emits
is refused. The catalog's `max_length` key and its accept/refuse cases at 253
and 254 characters carry it ([hook events](hook-events.md#payloads)).

A third adds logs' own governance acts, `logs.retention.shortened`,
`logs.retention.lengthened`, `logs.erased`, `logs.legal_hold.set` and
`logs.legal_hold.released`, with their fields (aweb-acgh.16.23): no logs
installation is deployed, and no other act may carry the new fields, so no
previously accepted payload is refused
([hook events](hook-events.md#post-governance-hook)).

A fourth adds `session.handoff_completed` and its `session_ref` field, the
event the fallback `session` handoff of
[human confirmation from `aw`](design/human-confirmation-from-aw.md#the-handoff)
requires. It meets each condition:

- No deployed v1 consumer or producer: coordinator ruling
  `72a6722f-a63c-4ee2-8bdf-68d798355e7d` (2026-11-09), on these receipts,
  each with its own reach:
  - hosted: a read-only inventory of the Cloud database replica and the
    hosting account finds no secrets or logs installation, registration, hook
    binding, hook event or service as of 2026-11-09 16:51Z
    (`b8e5deb1`); the AWID database and the lab host are not covered, and the
    lab holds no registration;
  - OATS customer deployments: the records show no known secrets or logs
    installation and no v1 hook emission or ingest (`2a5a9bbc`); this is not
    an independently verified empty host;
  - releases: no secrets, logs or secrets-runner artifact has been published
    (no tags; `aweb-secrets`, `aweb-logs` and `aweb-secrets-runner` are absent
    from PyPI; `807662e5`); the published `aweb-naapp` parsers (0.1.0 to
    0.5.1) are not a secrets or logs deployment;
  - Folio and Library have no hook emitter or consumer.

  As with the first re-freeze, a third party could self-host unreleased
  public source; this is not a proven fleet-wide "none". If a deployed v1
  consumer is found, this stops and the act goes to the next catalog version
  with Juan's decision.
- No previously accepted payload is refused: the act is new, and
  `session_ref` is forbidden on every other act, which no producer emits.
- No accepted payload, enum value, envelope or signature format, or existing
  signed vector changes: the act enum, `act_directions` and the field set
  only gain entries, and every existing positive and negative case is
  unchanged.
- The public catalog and its byte-identical packaged copy change together,
  with positive and refusal cases for the act and for `session_ref` on
  other acts; activation still needs the producer and receiver packages that
  carry this catalog.

A fifth adds three `post-secret-use-hook` refusal codes, `run_expired`,
`run_withdrawn` and `member_removed` (aweb-aeir item 3; seat secrets' ruling
`46c24e83`, on aweb-fable's `c66c78ce`). Secrets uses them when it closes an
admitted run that no runner has claimed: the run's claim lifetime lapsed, its
requester withdrew it, or its requester is no longer a team member at claim.
It meets each condition as far as this was verified, with this reach:

- Deployment, as verified by seat secrets from the repositories on
  2026-12-22: no hosted descriptor exists for Secrets or Logs. The only
  servers install is pinned to naapp `ee3666aa`, and upgrading it is not
  supported. The only tags, `secrets-v0.1.0` and `logs-v0.1.0`, are at that
  same commit. Secrets and Logs images are always built from one naapp commit.
  This is weaker than the earlier "no deployed consumer" findings: a
  `logs-v0.1.0` build carrying the 33-code catalog exists, but no Secrets
  build that emits the new codes can reach it. From this amendment on, Logs
  is upgraded with or before Secrets (naapp `naapp/secrets/deploy/RELEASE.md`).
  If a v1 consumer is found that a newer Secrets can reach, stop, and the codes
  go to the next catalog version with Juan's decision.
- No previously accepted payload is refused: the refusal-code enum only gains
  three values. No field, rule, type, envelope, signature format or existing
  case changes.
- The public catalog and naapp's copies (the packaged naapp-lib catalog and
  naapp's `docs/vectors` copy) are byte-identical to naapp `92b7a854`. Logs'
  acceptance of each new code is tested in naapp
  (`test_a_run_closed_before_claim_is_accepted_with_its_refusal_code`).

A sixth adds the optional payload field `answering_person` to
`post-secret-use-hook` and `post-governance-hook` (aweb-aeka; Protocol's ruling `b41aeb42`):
the person who answers for a member actor, or one of three words
([hook events](hook-events.md#the-person-who-answers-for-a-member-actor)).
It meets each condition with this reach:

- Deployment, as verified again by seat secrets on 2026-12-23, after hosted 0.5.1 (`22163fe6`, `f09fb8ab`):
  the hosted names for Secrets, its console and Logs do not resolve, so there
  is no hosted Secrets or Logs. No Secrets or Logs release has been cut since
  the tags `secrets-v0.1.0` and `logs-v0.1.0`. The servers seat runs no
  Secrets, and the team bundle that vendors both is unreleased, with producer
  and receiver at one pin. Not checked: whether a lab host still runs that
  old pair; there both sides are at the same pin. A consumer that does not
  know the field refuses an event that carries it (`unknown_field`), so the
  rule of the fifth holds here too: Logs is upgraded with or before Secrets.
  If a v1 consumer is found that a newer Secrets can reach, stop, and the
  field goes to the next catalog version with Juan's decision.
- No previously accepted payload is refused: the field is optional, and the
  two hooks' field sets and the type list only gain one entry each. No rule,
  enum, envelope, signature format or existing case changes.
- The catalog reader needs no change: the new type is a string with a
  pattern, as the others are. naapp's strict reader
  (`aweb_naapp.hooks.catalog`) loads this file and gives every case its
  expected result.
- naapp's byte-identical copies (the packaged naapp-lib catalog and naapp's
  `docs/vectors` copy) follow at one naapp commit, at its next pin move to an
  awid-service release that contains this commit; owner aweb-aeka. Until
  then no build can emit the field: the only producer is Secrets, in naapp,
  which reads the same packaged catalog as Logs, and Logs refuses the field.
  Secrets is not built or released with the field before both copies are at
  that one commit.

This delta updates the public catalog and its byte-identical packaged copy,
adds positive and single-fault payload cases for the new act and exact core
range lists, and preserves
the existing signed-envelope and ordinary-delivery vectors. Range arithmetic
and system-actor coupling additionally require shared semantic verification;
the generic catalog rule language alone does not prove them.

Before enabling the exception, the shared kit must implement the capsule,
terminal credential and receiver-signed binding-seal acknowledgement with
Go-generated public conformance vectors and Python verification against those
same bytes. New terminal vectors cover each
signature, framing/hash, alternate scheme, key rotation/window and mismatch;
seal cases also reject a pre-existing event receipt/capsule without signed
completion, wrong receipt/key/binding/capsule, and rollback/duplicate resealing.
Time cases include a receiver clock lagging 20 seconds, both 300-second
boundaries, an outside-skew seal, and a delayed response whose original event
receipt predates sealing through another binding. Activation cases preserve
an existing pinned manifest/valid owner act with no terminal-receipt purpose;
its later terminal completion stays visibly unacknowledgeable.
Existing ordinary v1 cases stay byte-identical. Shared lifecycle cases cover
never-active refusal, pad-only final entry, cold uninstall, supersession,
different original hook, rollback, unmaterialized cancellation, drain/ACK
races, terminal retry, duplicate-via-another-binding sealing, seal/append
rollback, ordinary ingress racing a seal, independent new generation, and
unanchorable authority remaining an outstanding reconciliation obligation.
App cancellation cases cover multiple/disjoint ranges, incorrect count,
wrong producer/hook, forbidden fields/authority/actor, unavailable targets and
unexplained gaps. Core range-list cases cover sparse 10/12 around acknowledged
11, ordering, adjacency, overlap, arithmetic, safe-integer limits and conflicting
legacy fields. S2 supplies core integration, L2 supplies receiver integration;
neither copies the shared implementation. Production activation waits for the
reviewed paired implementation and real revocation end-to-end acceptance.
