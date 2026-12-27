# aw-hooks: catalog, bindings and delivery

Status: **experimental public contract**. Owner: the aweb OSS hooks lane
(aweb-acgh.16). Anything unmarked is on main; a part that is not carries its
release status and task id. This document is the source of truth for the
`aweb.hooks` catalog, version 1, for owner-activated hook bindings, and for how
a producer signs and delivers hook events. Its machine-readable authority is
five vectors:

- `docs/vectors/hook-catalog-v1.json`: the hooks, their payload allowlists and
  rules, with positive and negative cases;
- `docs/vectors/hook-binding-cases-v1.json`: binding states, activation, the
  `active_from` pad and revocation, as replayable cases;
- `docs/vectors/hook-event-envelope-v1.json`: the signed event envelope;
- `docs/vectors/hook-delivery-credential-v2.json`: the request credential that
  carries an event to a target.
- `docs/vectors/passkey-evidence-v1.json`: the passkey evidence commitment
  bytes of [the decision 84 proof contract](#passkey-evidence-commitments-and-console-actors).

The strict catalog reader is `aweb_naapp.hooks.catalog`
([`naapp-lib/src/aweb_naapp/hooks/catalog.py`](https://github.com/awebai/naapp/blob/main/naapp-lib/src/aweb_naapp/hooks/catalog.py)). The envelope and credential
authority is the Go package `cli/go/internal/hookevent`, which regenerates both of
their vectors byte for byte. The Python reading is `aweb_naapp.hooks.envelope`
and `aweb_naapp.hooks.delivery`, behind the dependency-light `hooks` extra, and
passes the same vectors with the same refusal codes. The design and its rationale are
in [the audit substrate design](design/audit-substrate.md).

This contract adds named, owner-activated extension points beside the
in-process [`on_mutation` seam](aw-hooks-sot.md), which is unchanged. They do
not replace each other. `on_mutation` is post-commit and best effort, so it
never carries a hook event.

## What a hook is

A hook is a named, versioned point at which an effect is recorded. An installed
app registers one of its hook-only tools as a hook's target, and the team owner
activates that registration. From then on, the layer that **effects** an action
fires the hook for it:

- the core server fires for the core coordination state it changes;
- a naapp server fires for its own state and its brokered external calls;
- `aw` fires only for purely local effects, which reach no server.

Each effect produces exactly one logical event, with one `event_id`. The event
is delivered at least once to every target owed it. A layer that only requests
an action never fires for it.

Server-fired hooks are the audit guarantee, because the agent cannot route
around them. Client-fired hooks are cooperative. A patched `aw`, a direct HTTP
call or a deleted local outbox skips them, so consumers record and show them as
agent-reported, never as mediated fact.

## The catalog, `aweb.hooks` version 1

| Hook | Class | Producer | Audit-critical | Fires for |
| --- | --- | --- | --- | --- |
| `post-secret-use-hook` | server | an app with an active production | per action/decision (below) | Every brokered use of a secret: refusal, approval request and decision, admission, the durable dispatch intent, the result, and an unknown outcome and its reconciliation. |
| `post-governance-hook` | server | an app with an active production | widening acts only | App-side governance: roles, credentials, grants, resources, policy, runners and the installation-wide switch. The catalog fixes each act as widening or narrowing. |
| `post-manifest-command-hook` | server | an app with an active production, for its own tools | never | Every admitted mutation tool call and every attributable refusal. Reads fire only for tools the production lists in `reads`. |
| `post-mutation-hook` | server | the core server | never | The core mutations listed under [`post-mutation-hook`](#post-mutation-hook). **Open (aweb-acgh.16.11):** the core producer. |
| `post-command-hook` | client | `aw`, signed by the member | never | The local effects of an `aw` command (see [`post-command-hook`](#post-command-hook)). **Open (aweb-acgh.16.17):** `aw` emission. |

**One effect, one hook.** A more specific hook takes its effects away from the
generic one. A tool call whose effect is a secret use fires only
`post-secret-use-hook`, and one whose effect is a governance act fires only
`post-governance-hook`. Neither also fires `post-manifest-command-hook`. The
catalog records this in `precedence`.

**Versioning.** A binding names `(catalog id, catalog version, hook)`. Any change
to a payload, an addition included, is a new catalog version. A binding that
names an unknown catalog id, version or hook cannot be activated, and a consumer
refuses its events. **Open (aweb-acgh.16.35):** the activation refusal (see
[Bindings](#bindings)). Decision 93 permits the explicitly reviewed pre-deployment
re-freeze documented in [the terminal amendment](hook-terminal-delivery.md#deliberate-catalog-re-freeze-and-implementation-evidence); it is not a general versioning exception.
Blocking `pre-*` hooks do not exist in version 1.

## Payloads

Every hook's payload is a **flat allowlist**:

- a JSON object whose values are strings, integers, booleans or lists of
  strings, with no nested objects, floats or nulls;
- each field has a type with a pattern and bounds, or an enum; a list has
  bounds and unique items. A string type whose pattern does not bound its
  length also gives `max_length`: `host` allows at most 253 characters, the
  DNS name limit;
- an unknown field is refused, so a producer cannot leak data through an extra
  field;
- conditional rules say which fields an event of a given kind needs or must not
  carry.

The `host` bound was added to v1 in place, under decision 93's
pre-deployment exception (coordinator ruling for aweb-acgh.16.47): no secrets
or logs installation is deployed, and the secrets broker already refuses a
host name over 253 characters ([`naapp-lib/src/aweb_naapp/egress/urls.py`](https://github.com/awebai/naapp/blob/main/naapp-lib/src/aweb_naapp/egress/urls.py)), so
the bound refuses nothing a producer emits.

Values are references, identifiers, enums, digests and bounded integers. A
payload never carries a secret value, a message body, a subject, a preview, a
task title or comment text, or any other free text. A `ref` is an opaque typed
identifier such as `task:<uuid>`: at most 128 characters, with no spaces, `@`,
`+` or `=`, so it cannot carry an email address or a padded base64 token.

**Digest rule.** No payload digest is ever unsalted over bytes that contain, or
may echo, a credential. For `post-secret-use-hook`, the historical names
`request_sha256` and `params_sha256` mean separate producer-keyed HMAC-SHA-256
commitments to the initial inbound request and typed parameters, as specified
below (decision 73). Pre-injection bytes may already contain a credential. For
`post-manifest-command-hook`, the historical field name `request_sha256`
means a producer-keyed HMAC-SHA-256, as specified below: even an uninjected
generic tool request may contain a credential. Response bytes are committed
only through a producer-keyed HMAC (`upstream_response_hmac`, `returned_hmac`).
See [audit-substrate §A2](design/audit-substrate.md#a2-the-catalog-v1),
"Manifest request commitment".

**Check order.** A consumer checks an event's payload in this order and reports
the first fault:

1. the hook is known (`unknown_hook`);
2. for `post-mutation-hook`, the `mutation_type` value (`missing_field`,
   `invalid_value`);
3. unknown fields (`unknown_field`);
4. missing required fields (`missing_field`);
5. each value against its type, bounds and constants, in field-name order
   (`invalid_value`);
6. the rules, in their listed order (`rule_violation`);
7. a governance act's catalog direction (`direction_mismatch`), or a command
   class's local effects (`rule_violation`).

The catalog vector gives the exact fields. The sections below give their
meaning.

### `post-secret-use-hook`

`action` is one of `refused`, `approval_requested`, `approval_decided`,
`admitted`, `dispatching`, `completed`, `not_sent`, `outcome_unknown` and
`reconciled`. `dispatching` is the durable intent, committed before any byte of
the external call is sent. `op_kind` is `broker` or `run_job`.

- A broker call names its target by method, host, port and path template, plus
  `operation_id` and `operation_digest` for a named operation.
  `target_path_template` is the owner-configured destination or operation
  template, such as `/v1/charges/{id}` or `/v1/charges/**`, and never the
  request's concrete path or query: a concrete path can carry a credential, as
  in `/bot<id>:<token>/sendMessage`. The type refuses `@`, `%` and paths over
  256 characters, but only the producer can guarantee a template, so producers
  test that a request whose concrete path holds a credential-shaped segment
  emits only its configured template. A runner job names `runner_id`, `job_id` and
  `job_digest` instead, and the two sets exclude each other.
- `refused` requires `refusal_code`, from the catalog's 36 codes; no other
  action carries one. `run_expired`, `run_withdrawn` and `member_removed` close
  an admitted run that no runner has claimed; they were added to v1 in place
  under decision 93's pre-deployment exception
  ([its conditions](hook-terminal-delivery.md#deliberate-catalog-re-freeze-and-implementation-evidence)).
- `completed` requires `disposition` (`returned`, `withheld` or
  `stored_as_secret`) and `undeclared_credential`. A returned result carries
  `returned_hmac`, a withheld one never does, and a stored one names
  `derived_secret_id` and `derived_grant_id` together. Both fields are forbidden
  on every other disposition or action. `grant_id` remains the authorizing
  source grant; `derived_grant_id` is the child's actual newly minted grant,
  never a grant template. The pair is emitted only in the transaction that
  commits the child, custody value, new grant, result and outbox. A rollback or
  lost recording fence emits no creation pair; replay preserves the committed
  pair. An undeclared credential in the response forces
  `withheld`.
- `approval_decided` requires `approval_id` and `approval_decision`.

A withheld value and an undeclared credential are properties of the `completed`
event, not separate events.

**Public use correlation.** Optional `use_ref` is an opaque producer-assigned
reference, using the existing `ref` type. For an admitted broker or runner
use it is exactly the server-minted `request_ref` returned by the supported
member API. Preserve it across approval wait/decision, resubmission, transport
retry, replay, outcome and owner settlement. Distinct executions of the same
job have distinct references; `job_id`/`job_digest` still name the definition,
and `dispatch_id` still names the actual dispatch.

For an attributable pre-admission refusal with no intent/dispatch, mint a
fresh reference from at least 128 random bits, with a fixed safe ASCII prefix
and at most 128 characters. Commit the event, reference and local correlation
in the same refusal transaction; return that `use_ref` in the authenticated
refused response only after commit. A repeated refusal is a new attempt/ref,
not a replay of an uncommitted intent. A refusal belonging to an existing use
keeps its original reference and returns it as `use_ref` if no `request_ref`
is returned. No intent, rate claim, dispatch or credential operation is
created by this correlation. Unattributed or uncommitted failures return no
audit-reference claim.

Never derive `use_ref` from caller `request_id`, parameters, reason, contact or
credential material, including an unsalted hash; reject an injected input
`use_ref`. It grants no authority, deduplication or lookup rights. An owner
joins the actual response reference to retained signed `payload.use_ref`,
scoped by producer installation/generation, team and canonical actor DID,
through authorized Logs reads. Each event stays separate; a trace, alias or
job ID is not this join. Legacy events may omit the field and acquire no
retrospective mapping. Catalog syntax cannot prove producer assignment,
response association or privacy: producer canary/rollback/replay tests and the
real delivery/ingest/read journey must establish them.

This optional addition is an in-place catalog v1 change, by Juan's ruling on
`use_ref` in catalog v1. Stable `aweb-naapp` releases publish catalog v1
without the field; the ruling accepts that compatibility break instead of a
new catalog version. A receiver
whose packaged catalog v1 lacks the field refuses events that carry it and must
upgrade before receiving them; `CHANGELOG.md` lists the affected releases.
Events without the field remain valid. Updated readers and catalogs are
published before new emission. The change adds catalog cases only; all prior
cases and the signed event and delivery vector bytes are unchanged.

**Request and parameter commitments (decision 73).** These two optional
fields retain their historical names and 64-character lowercase hexadecimal
shape, and are never plain SHA-256 values. The producer computes:

```text
request_sha256 = hex_lower(HMAC-SHA-256(K_request,
    "aweb.post-secret-use.request/1\n" || canonical(context) || "\n" ||
    canonical_request_bytes))
params_sha256 = hex_lower(HMAC-SHA-256(K_params,
    "aweb.post-secret-use.params/1\n" || canonical(context) || "\n" ||
    frame(canonical_params_bytes)))
```

`context`, `frame` and `canonical_request_bytes` use the exact definitions
under [the manifest-command hook](#post-manifest-command-hook). The context
comes from authoritative installation and matched tool data. The request is
the **initial authenticated inbound tool HTTP request**, with its original
external raw target, received content-type values and exact body bytes. It
is captured before injection and before rendering any upstream request. An
upstream request may depend on a dispatch ID and need not exist at refusal.

`canonical_params_bytes` is the canonical UTF-8 JSON of the validated typed
operation/job input, using B2's integer-only canonical-JSON value rules but
without B2's domain prefix or policy/request wrapper. Values have already
been coerced to the operation/job's declared types. Open requests have no
typed parameter object and omit `params_sha256`; they do not invent `{}`.
Malformed or unavailable typed parameters on a refusal also omit that MAC.
An otherwise attributable refusal with no complete input omits the
corresponding optional commitment, never substitutes a plain digest or partial
bytes, and still records its required audit event.

`K_request` and `K_params` are separate independent random 32-byte secrets.
Each is single-purpose and separate from the manifest-command K, signing
seeds, team keys and the response/returned-value HMAC keys. They use the
manifest-command key-file format, startup refusal and destruction-on-rotation
rules. New commitments after rotation use the new key. All replicas of a
producer share each configured purpose's key. A target verifies the signed
producer statement and field shape; it cannot recompute the commitments or
compare them across producers or key rotations.

The producer computes and persists each available MAC and its context once
with the initial logical use, before asynchronous approval or dispatch.
Approval transitions, same-request re-submission, status and outbox retries
reuse those stored commitments; they never recompute from later headers or a
rotated key. The S8 local equality hash (`UseRequest.request_sha256`) and B2's
approval request hash remain distinct from these audit MACs. Neither local
hash is copied into these hook fields, and an audit MAC is never used as the
idempotency comparator or passkey approval hash.

An `idempotency_conflict` refusal describes the **attempted** request: it uses
that attempt's MACs when the complete inputs exist and otherwise omits them.
It neither borrows nor replaces the accepted use's persisted commitments.
Refusals can roll back the inner admission savepoint, leaving no intent or
claimed request key. Their required event is enqueued in the outer transaction
without requiring an intent row. Existing configuration refusals
`installation_identity_required` and `authority_unavailable` retain their
no-use-event treatment; their installation/tool authority is not proven.

**In-place re-freeze.** Decision 73 records that no deployed producer or
consumer uses `post-secret-use-hook`, and there are no deployed pending uses.
The catalog stays at version 1: its public file and package copy are
byte-identical, and transition fixtures and consumer expectations match them.
S13 emits this shape ([`naapp/secrets/src/aweb_secrets/broker_audit.py`](https://github.com/awebai/naapp/blob/main/naapp/secrets/src/aweb_secrets/broker_audit.py)); there
is no parallel catalog or cutover. Once a consumer is deployed, the normal versioning
rule applies to subsequent payload changes.

### `post-governance-hook`

`act`, `direction` and `authority` are required. The catalog fixes each act's
direction, and a consumer refuses an event whose `direction` differs:

| Widening | Narrowing |
| --- | --- |
| `role.designated`, `credential.enrolled`, `credential.recovered`, `grant.created`, `grant.changed`, `resource.created`, `resource.changed`, `resource.version_added`, `resource.enabled`, `policy.changed`, `runner.registered`, `installation.enabled`, `logs.retention.lengthened`, `logs.legal_hold.set`, `session.handoff_completed` | `role.revoked`, `credential.revoked`, `grant.revoked`, `resource.disabled`, `resource.replaced`, `resource.version_observed`, `runner.deregistered`, `installation.disabled`, `hook_delivery.cancelled`, `logs.retention.shortened`, `logs.erased`, `logs.legal_hold.released` |

`grant.changed` is widening whatever the change, so a change that only narrows
a grant is still gated. A producer that must contain without waiting uses
`grant.revoked`. `resource.replaced` is narrowing: replacing a compromised value
is containment and must not wait on audit availability. It still takes the
strongest authority: `owner_act` or `passkey_session`, never `team_cert`.

`resource.changed` records a revision of an existing secret's metadata or
`approve_only` setting, including descriptive edits. Like `grant.changed`, it
is always widening and audit-critical, even for an edit that tightens control.
It requires `resource_type: secret`, `resource_ref` equal to the secret ID,
and distinct opaque `before_ref` and `after_ref` bound durably to the locked
before/after metadata states. These are metadata-state handles, not value
versions, value fingerprints, raw metadata or provider identifiers. It adds
no custody value and increments no credential/value version;
`resource.version_added` remains the actual value/backend-version addition
path, including owner-confirmed backend credential/reference versions. Only `owner_act` or
`passkey_session` with the actual existing artifact/proof commitment can
authorize it; no owner-act verb or privilege is added. In secrets' change/1
path, the actually admitted owner APPROVE evidence, approval association and
system actor remain mandatory; an owner act cannot bypass that path.
The metadata revision and signed event enqueue are one gated transaction.
Ship the reader's distinct-state validation with the paired public/packaged
catalog before a producer or receiver activates this act.

This act is an in-place v1 addition under decision 93, on the same
pre-deployment conditions as the
[terminal amendment](hook-terminal-delivery.md#deliberate-catalog-re-freeze-and-implementation-evidence).

For a job resource, `resource.created` records first creation;
`resource.version_added` records a newly admitted revision of its CURRENT
definition. Use `resource_type: job` and the actual `job_id` as `resource_ref`
in the event's team/installation. An update requires distinct opaque
`before_ref`/`after_ref` durably bound to the locked CURRENT revisions and their
definition digests. A new revision may select an immutable body already
stored: its receipt and state handle are new, without claiming a newly
inserted body or a secret-value version. The actual admitted approval,
system actor, widening gate and atomic transition/enqueue remain mandatory;
the receipt grants no execution or historical-fallback authority. See the
[job consumer mapping](https://github.com/awebai/naapp/blob/main/docs/design/secrets.md#115-operational-record-and-the-post-secret-use-hook-outbox).

**Logs' own acts.** Logs records the owner's retention, erasure and legal-hold
acts (audit-substrate §B6) as `logs.*` acts, each with `authority`
`owner_act` and none of the other acts' fields:

- `logs.retention.shortened` and `logs.retention.lengthened` carry
  `event_class` (`all` or a hook) and `retention` (`keep`, or `days` with
  `retention_days`, 1 to 36500). The producer compares the new setting with
  the class's current one, `keep` being the longest and a first setting being
  measured from `keep`: shorter is `shortened`, which is never `keep`;
  anything else is `lengthened`.
- `logs.erased` carries `erase_scope`, `erased_count`, `reason_code` and either
  `actor_ref` (scope `actor`) or `chain_epoch`, `team_seq_first` and
  `team_seq_last` (scope `range`), the owner act's own scopes.
- `logs.legal_hold.set` carries `hold_id`, `hold_scope` (`all`, or `actor`
  with `actor_ref`) and `reason_code`; `logs.legal_hold.released` carries
  `hold_id` only.

Keeping content readable longer widens exposure, so lengthening and setting a
hold are widening; shortening, erasing and releasing a hold are narrowing.
These acts and fields were added to v1 in place under decision 93's
pre-deployment exception (aweb-acgh.16.23); no logs installation is deployed.

**The fallback session handoff.** An app that completes a `session` handoff
through the typed-code fallback
([Human confirmation started from `aw`](design/human-confirmation-from-aw.md#the-handoff))
emits `session.handoff_completed`. It carries `role` (the holder scope's
role), `subject_ref` (the app-local subject that logged in) and
`session_ref`, an opaque reference to the issued session that is neither its
session id nor its CSRF token. The producer derives it so that it cannot be
turned back into the session id: a random reference stored with the session,
or a keyed hash, never a plain hash of the id. `subject_ref` is the B3
app-local subject, as for the `credential.*` acts, never a DID. Its `authority` is `passkey_session`, and
`approval_evidence_sha256` commits to the login proof the handoff page
retained (`binding_kind` `login`, purpose `login`). It carries none of the
other acts' fields, and no other act carries `session_ref`. A handoff through
the loopback emits nothing. The act is widening: the session it opens can
confirm in `aw`, so the producer enqueues the event in the transaction that
releases the result, and a handoff whose event cannot be admitted releases
nothing. This act and `session_ref` were added to v1 in place under decision
93's pre-deployment exception
([its conditions](hook-terminal-delivery.md#deliberate-catalog-re-freeze-and-implementation-evidence)).

`authority` is how the act was authorized:

- `owner_act` requires `owner_act_sha256`;
- `passkey_session` requires `approval_evidence_sha256`, the independently
  verifiable proof commitment defined below;
- `team_cert` is allowed only for a narrowing act, and never for
  `resource.replaced` or `resource.version_observed`;
- `backend_observation` is allowed exactly for `resource.version_observed`,
  which requires that authority. It records the producer's validated backend
  observation under the already-authorized immutable reference, without a new
  owner act or passkey confirmation;
- `outbox_state` is allowed exactly for `hook_delivery.cancelled`, which requires
  it. The [cancellation evidence contract](hook-terminal-delivery.md#each-app-producers-cancellation-evidence)
  fixes its source binding/hook/count/contiguous-sequence fields, system actor,
  arithmetic and per-producer attribution. It is narrowing and never authorizes
  delivery to the ended binding. **After the first release (aweb-acgh.16.30,
  aweb-acgh.16.32):** producers emit `hook_delivery.cancelled`; the catalog
  defines it.

**Contact-bound credential completions.** A designated contact's one-use TOFU
enrolment, or proof of an already-authorized pending contact, completes the
original authorization; it is not a fresh passkey assertion. Before issuing
the enrolment or contact-proof capability, retain an immutable association
between the original authorization and its app, team, installation, designated
subject, role/scope, contact binding and one-use completion. The authorization
is the exact consumed owner act or actually admitted owner APPROVE proof.
For a pending contact, also bind the candidate's opaque
resource reference, state and effective time. Keep the signed artifact, its
original proof/context and commitment in restricted storage; an actor string,
evidence locator or lookup of the current designation is not that association.

The completion receipt uses the original `authority: owner_act` and
`owner_act_sha256`, or `authority: passkey_session` and the original
`approval_evidence_sha256` (with its approval association where applicable).
Do not re-label or reconstruct that proof. The original signer authorized
designation or the contact change, not a new assertion over its completion.
The producer attests the later completion, whose envelope actor is the
identity-free system actor. This does not impersonate the original signer or
claim the newly registered key supplied APPROVE evidence. A contact-proof
token proves reachability of that candidate, never independent owner authority.

In the completion transaction, require the retained association, current
unsuperseded designation, correct contact/candidate, unspent capability and
the original recovery/effectiveness constraints. Never re-admit an expired
owner act or consume its nonce again. A missing or mismatched association
refuses the completion. Widening completion still requires a fresh eligible
audit target and acceptable backlog, and its state, capability consumption
and signed outbox event commit or roll back together. Obtain any network
registration view before entering the transaction; check its freshness at
enqueue without network under the locks. A prior successful designation or
scheduling receipt cannot substitute for the completion's audit gate.

The exhaustive B3 consumer stage mapping is in
[secrets §11.5](https://github.com/awebai/naapp/blob/main/docs/design/secrets.md#115-operational-record-and-the-post-secret-use-hook-outbox).
It uses the existing acts, directions and authority values; operational B3
audit notifications are not automatically governance effects.

### Observed backend versions (decision 92)

Decision 93 re-freezes these pre-deployment entries in catalog v1, after
verification that no deployed hook producer or consumer exists. The artifact
and deployment findings are recorded in the freeze commit. Published parser
or envelope libraries alone do not establish a deployed producer or consumer.
Once such a deployment exists, a payload addition requires the next ordered
catalog version with explicit consumer updates. Secrets emits
`resource.version_observed`
([`naapp/secrets/src/aweb_secrets/onepassword_reconciliation.py`](https://github.com/awebai/naapp/blob/main/naapp/secrets/src/aweb_secrets/onepassword_reconciliation.py)).

For a 1Password-backed secret, the grant authorizes the immutable vault, item
and field reference. The vault is the owner's value-ingress and rotation path.
A newly observed value under that same reference may become the next monotonic
local version for **later fresh admissions**, without a new owner passkey,
provided it validates against the secret's immutable kind and placement
parameters (decision 65). It changes neither who may use the reference, where
the value may go, nor the permitted operation. Decision 92 therefore assigns
`resource.version_observed` to the catalog's non-widening `narrowing` class.
This is a value-version change, not an authority widening. The original attempt
and every approval bound to the old version refuse; a later use follows the
existing policy, including a fresh approval for `approve_only` or any per-use
approval requirement.

The payload is exactly this field set:

```json
{
  "act": "resource.version_observed",
  "direction": "narrowing",
  "authority": "backend_observation",
  "resource_type": "secret",
  "resource_ref": "sec_19ab42",
  "before_ref": "sv_38b8149372e841309188c09c50e46104",
  "after_ref": "sv_6220f33627bf41049cef7a9ba04e7c9b",
  "reason_code": "external_version_changed"
}
```

`resource_ref` is the existing opaque minted secret ID. `before_ref` and
`after_ref` are distinct, randomly allocated `sv_<UUID-hex>` handles, persisted
for the old and new local versions in the installation/team/secret scope.
They are never display references, provider vault/item/field identifiers,
provider versions, value-derived identifiers or fingerprints. No value material
or hash of a value enters the event. The catalog requires these refs and the
fixed resource type/reason; it forbids `role`, `subject_ref`, owner/passkey
evidence, `approval_id` and `policy_digest` on this act. The producer is
responsible for the refs' authoritative scope, allocation and correspondence to
the committed versions. The envelope actor is exactly
`{"authority_mode":"system","attestations":[]}`: the signed app producer
attests its own observation, without attributing a new owner/member ceremony.
Ordinary production activation, signature and installation/generation checks
still apply.

The SDK observation and immutable-shape validation happen outside authority
locks. A separate transaction before the S3 dispatch fence takes the complete
installation, forest, grant and B2 prelocks (decision 78), then checks a CAS over
installation/team/secret, current local version, immutable reference identity
and active credential version. It advances the monotonic local version and
applies the replacement consequences, including voiding old-version approvals
and token-cache authority. Cache eviction after commit is cleanup; stale cache
entries cannot bypass the version/authority fence. No SDK I/O, late B2 lock or
reconciliation consequence write belongs in the final dispatch checker.

The local transition, invalidations and required shared-outbox insert commit
in **one transaction**. A stale CAS changes nothing and emits nothing; a replay
does not emit a second transition event. Outbox-storage failure rolls back that
transaction and the use still fails closed without releasing the value.
Target or delivery unavailability never gates the invalidation/transition;
the non-widening classification does not waive durable recording. This
governance effect and the attempted use's refusal are distinct effects, each
with its own required hook, and neither also emits a manifest-command event.

An invalid value, deleted item or unresolved reference **never activates** a
version and emits no successful `resource.version_observed` event or invented
`after_ref`. On the pre-S3 path, its required `post-secret-use-hook` event has
`action: refused`: invalid immutable shape uses `secret_value_invalid`, while
a deleted or unresolved backend reference uses `custody_unavailable`. The
producer exposes a safe cause to the owner through the audit event and console,
without provider errors, references or value material. A final SDK reread that
fails **after `dispatching` commits but before any upstream byte or runner
release** instead produces the existing phase-correct `not_sent` event; it
must not add `refusal_code` (forbidden there) or fabricate a pre-S3 refusal.
The exact late failure cause stays in safe console/operational state. Neither
failure path emits a successful version transition.

This additive catalog delta preserves all existing accepted payloads. Producers
must use the reviewed shared codec and update the receiving catalog support
before emitting the new act/code; an older consumer refuses unknown entries.
It does not authorize producer-local hook actions.

### Passkey evidence commitments and console actors

**Decision 84.** The proof is kept: secrets §10.4's promise of later checking
with the approver's public key stays intact. B3 implements it in
[`naapp-lib/src/aweb_naapp/runtime/passkeys/proof.py`](https://github.com/awebai/naapp/blob/main/naapp-lib/src/aweb_naapp/runtime/passkeys/proof.py) (`RetainedPasskeyProof`,
`passkey_evidence_commitment`). S13/S14 use that shared helper; they build no
local serializer.

`approval_evidence_sha256`, in both governance and secret-use hooks, is
**SHA-256 of the retained proof and frozen verification context**, encoded as
64 lowercase hexadecimal characters. It is not a digest of an evidence ref,
a verification summary or a reconstructed assertion, and it is not keyed.
The target ordinarily receives only this commitment. An authorized reviewer
who also receives the restricted evidence can recompute it and independently
verify the assertion under the reviewer's trusted approver public key.

**Restricted retention.** On successful verification B3 retains, atomically
with the credential-counter CAS and evidence insertion:

- the exact decoded `authenticatorData`, `clientDataJSON` and `signature`
  bytes, credential ID, and exact COSE public-key bytes used by the verifier;
- the exact domain-prefixed challenge preimage, its expected challenge bytes,
  and the frozen context `C` and metadata `M` below;
- for an approval, the exact `StoredRequest.canonical` covered-request bytes
  used by B2, including the existing policy wrapper. These are a restricted
  sidecar, transitively bound by the signed challenge's request hash;
- the commitment and its immutable association to the evidence record and
  authorization. A session or approval refers to that association, not a
  caller's later headers, live policy, new key or recomputed request.

These fields form `RetainedPasskeyProof`, a record separate from the
summary-only `PasskeyEvidence`. B3's verification seam carries scope, original
challenge state and B2 covered bytes into it. Existing credential-ID
lookup and summary data may remain restricted store columns. Neither is a
substitute for the proof. No raw proof, subject, scope, key, credential ID,
locator or counter is added to a hook payload. The raw authenticator data
necessarily contains its signed counter: stripping or normalizing it would
change the signature input. Contacts, session/CSRF tokens, private keys, device
labels and request headers are not retained by this proof contract.

**Context `C`.** Exactly these fields, resolved from authoritative state:

| Fields | Frozen value |
| --- | --- |
| `app_id`, `team_id`, `installation_id`, `generation` | The producer's installation; generation is a positive safe-range integer. |
| `scope` | The verified login or approval-candidate scope, not a browser body or the affected payload's `role`/`subject_ref`. |
| `origin`, `rp_id` | The expected app WebAuthn origin and RP ID used in verification. |
| `require_up`, `require_uv` | Both JSON `true`; user presence and verification are required. |
| `binding_kind` | `approval` or `login`, selecting the challenge construction below. |

**Metadata `M`.** Required fields are `evidence_ref`, `subject`, `purpose`,
`verified_at`, `challenge_issued_at`, `challenge_expires_at`,
`sign_count_before` and `sign_count_after`. Subject is the app-local
authorizing principal. Purpose is B3's verified `approve`, `reject`, `view`
or `login`. Counters are integers from 0 through 2^32-1,
never booleans; the after value must equal the counter in authenticator data.
`sign_count_before` is the counter supplied to the verifier, not an independent
proof of prior database history. Optional `approval_id`, `request_sha256`, `policy_ref`, `policy_version` and
`task_answer_ref` are present exactly when non-null in the verified approval
record; otherwise they are omitted. `policy_version` is a positive safe-range
integer. Login records have no approval fields. An approval requires
its approval ID, request hash and policy ref/version; its task answer may be
absent. Record, candidate/session subject, purpose, scope and approval bindings
must agree before the helper produces a commitment.

`C` and `M` use canonical UTF-8 JSON: keys sorted by Unicode code point, no
insignificant whitespace, literal Unicode without normalization, no floats or
nulls. Quote and backslash are escaped; backspace, tab, LF, form feed and CR
use `\b`, `\t`, `\n`, `\f`, `\r`; other U+0000–U+001F characters use lowercase
`\u00xx`; slash is not escaped. Identifier strings are nonempty valid UTF-8.
Times are the original timezone-aware instants, converted to UTC and written
`YYYY-MM-DDTHH:MM:SS.ffffffZ`, with exactly six fractional digits and no
precision loss; naive times are refused. `verified_at` must be within the
retained challenge lifetime. No extra fields enter either object.

**Challenge and covered request.** Keep the existing constructions unchanged:

- `approval`: `aweb.approval-challenge/1` plus LF, then B2's canonical JSON of
  exactly `approval_id`, `candidate_subject`, `candidate_subject_type`, `nonce`,
  `policy_ref`, `policy_version`, `purpose`, `request_sha256`, `task_answer_ref`.
  The subject type is `app_local`; the fresh nonce is 32 bytes as lowercase hex.
  **An absent task answer is JSON null here**, as the existing challenge
  contract requires. Do not rebuild these bytes with `M`'s omission rules.
- `login`: `aweb.passkey-login/1` plus LF, then canonical JSON of exactly
  `nonce`, `scope`, `subject`.

The expected challenge is SHA-256 of these **exact preimage bytes**. It must
match both retained expected-challenge bytes and the decoded challenge in the
raw client data. The nonce is the one consumed by that successful ceremony,
not a new nonce generated for audit. Preimage fields must agree with `C`/`M`.

The approval sidecar is exactly `aweb.approval-request/1` plus LF and canonical
`{"policy":{"ref":R,"version":V},"request":Q}`. Hash the entire sidecar,
including domain and wrapper; compare it to `request_sha256` in the challenge
and metadata, and compare the wrapper's policy pin. For secrets, also compare
Q's team/installation/generation to `C` using the frozen secrets request
contract. This neither changes B2 hashing nor serializes a live `ActionPolicy`.
B2's rules allow null in its existing covered bytes; `C`/`M`'s no-null rule
does not rewrite them. The approval sidecar itself may contain agent-entered
credentials: it stays restricted and is **not appended directly** to the
public-hash input. Its existing B2 hash in the verified challenge binds it
transitively.

**Commitment bytes.** Let `frame(B) = u64be(len(B)) || B`, using byte lengths.
The fixed order is:

```text
approval_evidence_sha256 = lowerhex(SHA-256(
  UTF8("aweb.passkey-evidence/1\n") ||
  frame(canonical(C)) || frame(canonical(M)) ||
  frame(challenge_preimage) || frame(credential_public_key_cose) ||
  frame(credential_id) || frame(authenticator_data) ||
  frame(client_data_json) || frame(signature)
))
```

Binary fields are the exact retained bytes, never their transport base64,
JSON, hex spelling, re-encoded COSE key or parsed/re-serialized client data.
An export/vector uses strict lowercase hex for those bytes and verifies every
length. Missing proof/sidecar, malformed encodings, inconsistent bindings and
unverified assertions are refused, never replaced by a summary/hash fallback.
`passkey_evidence_commitment` is the sole canonical helper. The existing request/params
HMAC helpers and their key rules are unchanged.

**Why unkeyed (§A2).** Decision 84 treats the verified assertion and frozen
verification context as non-secret proof artifacts. They contain no signing
private key, session token, secret-use body or raw parameter value. The input
commits the full signature and fresh challenge nonce, not an enumerable
subject/device/counter tuple. A digest alone does not expose those bytes for
public dictionary testing; installation and RP context prevent identical
preimages across apps. Privacy still requires restricted proof disclosure;
someone given the proof can of course recompute its commitment. Reusing one
login's proof links its governance effects, and that is intentional. Raw B2
request bytes remain outside this input. §A2 still requires producer-keyed
HMAC for the manifest/secret-use request and params fields: this is no exception
for arbitrary agent bytes.

**Retention and rotation.** There is no commitment key to keep or destroy.
Compute and persist the proof, context and commitment once; reuse the original
association and signed outbox bytes. Hook signing-key rotation and credential
replacement/revocation never rewrite them or substitute a current public key.
The historical public key remains with the retained proof. A new installation
or generation requires a new authorization, not relabeling old evidence.
Retention, deletion, backup erasure and disclosure follow the app's data
lifecycle. Proof storage is its own ordered migration
(`runtime/passkeys/migrations/003_retained_proof.sql`). A legacy summary without proof cannot be upgraded into proof or used
as a summary-HMAC fallback. After lifecycle deletion the hook/chain commitment
may remain, but the deleted proof is unavailable and later proof retrieval is
not promised. A retained/exported proof verifies without any live service or
retired HMAC/signing secret.

**Independent review.** Given a producer-signed hook, restricted proof export,
the reviewer's independently trusted approver public key and expected app/RP
context, a reviewer performs these checks without accepting B3's verdict:

1. Verify the hook's producer provenance and extract its commitment; bind
   `C`'s app/team/installation/generation to that event. Where present, match
   the hook's approval ID/decision to `M`'s approval ID/purpose. Compare the retained
   COSE key's algorithm and public values with the trusted approver key, and
   the origin/RP/scope with the reviewer's expected authorization context.
   A key or context supplied only by the evidence record is not its own anchor.
2. Check the closed record, canonical encodings and bindings. For an approval,
   recompute the exact B2 sidecar hash and policy pin; check Q against the
   intended frozen operation and installation. Recompute the exact challenge
   preimage hash; match it to the retained challenge and raw client data.
3. Apply [WebAuthn assertion verification](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#sctn-verifying-assertion):
   check client-data type, challenge and expected origin; RP ID hash, UP/UV and
   other required authenticator checks; verify the signature over exact
   `authenticator_data || SHA-256(client_data_json)` under that trusted key.
   Check the signed counter against the frozen before/after values using B3's
   existing rule (strict increase unless both are zero), not the live counter.
4. Independently rebuild all framed commitment bytes, hash them and compare
   to the signed hook field. A substituted assertion/context/key fails this
   binding even if its signature happens to verify. Keep the exact original
   signature bytes; never normalize a signature before hashing.
5. Report separately what is proved: the trusted credential signed the
   request-bound assertion; its exact retained proof matches the hook. Service
   timestamps, prior-counter history, scope eligibility and one-time effect
   consumption are service/audit-state claims, not extra authenticator-signed
   facts. A login proves authentication to its scope, not a fresh signature
   over every later console action. No named-human or custody claim is added.

**Console actor.** For governance authorized solely by an app-local passkey
session, actor is exactly `{"authority_mode":"system","attestations":[]}`.
The app producer identifies the executor; payload `authority: passkey_session`
and the commitment link its verified authorization. No team DID, alias,
certificate, grant or invented principal attestation is added. The authorizing
subject stays restricted; payload `subject_ref` identifies the affected
subject and `role` the affected role, not the authorizing scope. They need not
be equal. For secret-use the actor remains the requesting member, not the
approver. Do not copy retained credential IDs into `approval_credential_id`,
or the authorizing B3 subject into `approver_id`, as an evidence-disclosure
shortcut. No envelope actor mode or field is added.

Narrowing actions remain ungated on audit target/delivery availability. The
proof convention changes no containment authorization or audit gate.
The conformance vector is [passkey evidence v1](vectors/passkey-evidence-v1.json).

### The person who answers for a member actor

A `post-secret-use-hook` or `post-governance-hook` event may carry
`answering_person`: who answers for the acting identity when the event is
made. A producer writes it only when `actor.authority_mode` is `team_cert`,
and a consumer that sees it on any other actor ignores it. It is a string,
and exactly one of:

| Value | Meaning |
| --- | --- |
| a canonical `did:aw` | The person who answers for the acting identity. For a human member it is the member's own `did:aw`. |
| `no_person` | The registry answers that no person stands behind this identity. |
| `not_known` | Neither source below names a person, as for an ephemeral local agent that presented no ID chain. |
| `could_not_check` | The registry could not be read when the event was made. |

The three words are distinct on purpose: "no person", "not known" and "could
not check" are never one blank. No other value validates: not a `did:key`,
not a `member:` reference, not an empty string.

The producer takes the value from a verified source, and never from an
unverified value of the caller. The sources are:

- its reading of the registry for the request's signer;
- an ID chain presented with the request and verified with the request's
  authenticated key as the leaf ([ID certificates](id-certificates.md)). A
  presented chain that does not verify refuses the request, so it never
  gives a value.

The catalog checks the shape of a `did:aw` and cannot tell that it names a
human: the producer writes a `did:aw` only for an identity its source says is
a person.

The field is optional, so an event made before it stays valid, and a consumer
reads an event without it as one that says nothing about the person; it is
not `not_known`. When present it is signed with the rest of the payload. The
envelope and its `actor` do not change. No other hook carries the field.

The field was added to v1 in place under decision 93's pre-deployment
exception (aweb-aeka;
[its conditions](hook-terminal-delivery.md#deliberate-catalog-re-freeze-and-implementation-evidence)).

### `post-manifest-command-hook`

`app_id`, `tool`, `operation_kind` (`mutation`, `read` or `refusal`),
`request_sha256` and `http_status` are required. For this hook,
`request_sha256` is a producer-keyed HMAC-SHA-256 commitment, encoded as 64
lowercase hexadecimal characters. The historical name is retained; a plain
SHA-256 is never emitted here. Surface-only secret ingress does not prove
that a generic tool's parameters contain no credentials.

The producer computes:

```text
request_sha256 = hex_lower(HMAC-SHA-256(K,
    "aweb.post-manifest-command.request/1\n" || canonical(context) || "\n" ||
    canonical_request_bytes))
```

`context` contains exactly `app_id`, `team_id`, `installation_id`, `generation`
and `tool`, from the admitted installation and matched manifest tool, encoded
with the envelope's canonical JSON rules.

`canonical_request_bytes` is the following binary encoding of the request
received by the producer, before any downstream credential injection:

```text
frame(method) || frame(raw_target) || u64be(content_type_count) ||
    frame(content_type_1) || ... || frame(content_type_n) || frame(body)
frame(bytes) = u64be(length_in_bytes(bytes)) || bytes
```

`u64be` is an unsigned 64-bit integer in big-endian byte order, with no textual
separators. The fields are:

- `method`: the uppercase ASCII HTTP method matched by tool admission.
- `raw_target`: the ASCII external raw path plus raw query used by team-auth
  verification, including any mount prefix. It uses the same request-target
  reconstruction as admission; it is never percent-decoded, re-encoded or replaced
  with the tool's path template. Query order and percent-encoding spelling
  are preserved.
- `content_type_1` through `content_type_n`: every received `Content-Type`
  field value as bytes, in request header order, without parsing, case folding
  or trimming by the producer. An absent header has count zero; one empty
  value has count one and a zero-length frame. Header names match
  case-insensitively. Normal manifest requests supply the mapping's explicit
  content type (`application/json` or `body.content_type`).
- `body`: the exact received pre-injection body bytes, including an empty
  body. In JSON mode these are the bytes the manifest dispatcher serialized
  and team-auth authenticated, without parsing and reserializing. In raw mode
  they are the exact raw body, including binary bytes, without text decoding
  or newline normalization.

The framing binds field boundaries even when a value contains delimiters or
binary bytes. K4 tests require identical inputs to yield the same MAC and
independent changes to method, concrete path, raw query, content type or body
to change it, with both JSON and raw-body cases. Only the commitment leaves
the producer; parameter values and concrete paths or queries are never copied
into event fields.

`K` is an independent, randomly generated 32-byte producer-local secret,
persisted in the producer's private configuration. K is used for no other
purpose, including `returned_hmac` or `upstream_response_hmac`. It is never a signing seed,
a public key, a team key or a manifest field, and is never sent to a target.
The runtime loads it through the shared key-file reader as 64 hexadecimal
characters, with one trailing newline allowed. A runtime configured to produce
this hook fails startup if the key is absent or malformed. All
replicas of that producer use the same key. Rotation changes subsequent
commitments and destroys the old K; retries deliver the already-signed outbox
bytes without recomputing them. Cross-key comparisons have no meaning.

**Attributable refusals require a complete body.** The producer must have
received the entire body within its configured request-size bound, verified
the request's authentication, matched a declared tool and resolved its
installation before a refusal can fire this hook. An oversized, interrupted
or otherwise early refusal made before the body is fully read is not
attributable for this hook and emits no manifest-command event. Its ordinary
refusal status is preserved. The producer never drains an unbounded body to
make a refusal attributable, and never substitutes a partial body, an empty
body or a caller-supplied body digest for the complete bytes. K4 tests cover
both an authenticated refusal with its complete body and an early refusal
without one.

The shared runtime prepares this evidence through B1's exact declared-tool
mapping after authentication and fresh installation resolution. The handler
passes its actual effect/outcome transaction to
`runtime.record_manifest_command`; `runtime.authorized()` and a completed
HTTP response do not supply an effect transaction. A required enqueue failure
rolls back the local effect. Attributable authorization refusals have no
admitted effect and are recorded in the guard's separate refusal transaction.
Tools assigned to a specific hook through the runtime's `hook_tool_effects`
configuration never also emit this generic hook. This changes no hook payload,
owner-activation prerequisite, authorization decision or dispatch fence.

The target verifies the event's signature and the commitment's shape. It
cannot recompute this HMAC and does not obtain proof of the request's contents;
the commitment is the authenticated producer's statement. A refusal carries
no `result_ref`.

### `post-mutation-hook`

**Open (aweb-acgh.16.11):** the core server's producer, which signs and
enqueues these events in the mutation transaction. The catalog, its reader and
the server's binding registry are on main; no core code emits this hook.

Every event has `mutation_type` and `target_ref`, and optional `before_ref` and
`after_ref`. Each mutation type adds its own fields:

| `mutation_type` | Its own fields |
| --- | --- |
| `task.created` | `task_ref`, `status`, `task_type`, `priority`; optional `assignee_alias`, `parent_ref` |
| `task.updated` | `task_ref`, `changes` (the names of the changed fields, never their text); optional old and new `status`, assignee alias and `priority`, each in pairs |
| `task.deleted` | `task_ref` |
| `task.comment_added` | `task_ref`, `comment_ref` |
| `task.dependency_changed` | `task_ref`, `change` (`added` or `removed`), `depends_on_ref` |
| `task.answered` | `task_ref`, `answer_ref` |
| `mail.sent` | `conversation_ref`, `recipient_refs`, `priority`, `content_mode`, `federated`; optional `attachment_count` |
| `mail.acknowledged` | optional `conversation_ref`, `sender_ref` |
| `chat.message_sent` | `session_ref`, `recipient_refs`, `content_mode`, `federated` |
| `identity_grant.minted` | `grant_did_key`, `scopes`, `expires_at`; optional `subject_did_aw`, `issued_by_certificate_id` |
| `identity_grant.revoked` | `grant_did_key` |
| `app.installed` | `app_id`, `origin`, `digest`, `scopes`; optional `installation_id`, `generation` |
| `app.updated` | as `app.installed`, plus `previous_digest` |
| `hook_binding.activated` | the binding's identity (`binding_id`, `kind`, `app_id`, `installation_id`, `generation`, `catalog_id`, `catalog_version`, `hook`), `active_from`, `owner_act_sha256` |
| `hook_binding.revoked` | the binding's identity, `reason` (`owner_act`, `uninstalled` or `superseded`); `owner_act_sha256` when an owner revoked it; optional `cancelled_count` with exact `cancelled_seq_ranges` (canonical `first:last` strings, including sparse sets); legacy contiguous first/last stays parseable |
| `app_key.revoked` | `app_id`, `kid`, `purposes` |
| `membership.connected` | `member_alias`, `member_did_key`; optional `member_did_aw`, `workspace_ref` |
| `membership.workspace_retired` | `member_alias`, `workspace_ref` |
| `membership.certificate_issued`, `membership.certificate_revoked` | `certificate_id`, `certificate_sha256`, `member_did_key`, `member_alias`, `registry_origin`, `registry_recorded_at`, `observed: true`; optional `member_did_aw` |

App `scopes` use the app registry's scope pattern, such as `folio:write`;
identity-grant `scopes` are grant scope tokens, such as `mail.send`.
`task.answered` fires once the conditional task answer exists in core.
`membership.certificate_*` events are registry facts that core **observes** at
the team's registry; it does not effect them. They carry the registry's own
timestamp and `observed: true`. Reservations are not core mutations for this
hook: they are operational locks. The catalog lists them under
`excluded_core_events`. The frozen catalog also lists `agent.status` there, an
event aweb emitted for agent status reports before status publishing was
removed; aweb no longer emits it.

### `post-command-hook`

**Open (aweb-acgh.16.17):** `aw` emits no client events. The catalog and the
envelope library (`cli/go/internal/hookevent`) are on main.

`command` is the canonical command path, such as `aw id rotate-key`. `flags`
lists flag names only, never values. `exit_status` is the command's exit status.
`command_class` names one class, and `local_effects` lists effects of that class
only:

| `command_class` | `local_effects` |
| --- | --- |
| `identity_key` | `identity_key_created`, `identity_key_rotated` |
| `team_certificate` | `team_certificate_stored`, `team_certificate_removed` |
| `app_approval` | `app_approval_recorded`, `app_approval_revoked` |
| `grant_snapshot` | `grant_snapshot_stored`, `grant_snapshot_removed` |

A command with both local and server effects produces one client event for its
local effects, and the server produces one event per server effect. The two
share the command's `trace_id` and are not duplicates. Reads fire nothing.
**Open (aweb-acgh.16.16):** `aw` minting and propagating the command's
`trace_id`.

## Bindings

An app declares hook bindings in its manifest v2 `hooks` slot:
`registrations` bind one of its tools, declared with
`invocation_contexts: ["hook"]`, as a target; `productions` name the hooks it may
emit, with optional `reads`. Version 2 of the manifest is defined in
[the app manifest](app-manifest.md#manifest-version-2). A binding is a child of the team's install record, keyed by the
installation and its generation.

| State | Meaning |
| --- | --- |
| `pending` | Declared by the installed bytes, not yet activated. Nothing is delivered to it, and its producer's events are refused. |
| `active` | Activated by the owner. Owed events from its `active_from` on. |
| `revoked` | Revoked by the owner or by uninstall. Terminal. |
| `superseded` | Replaced by a new generation of the install. Terminal. |

- **Install never activates.** An install or update by an admin creates its
  bindings as `pending`.
- **Only the team owner activates or revokes**, with an `aweb.owner-act/1`
  signed by the team's current controller key ([owner act](owner-act.md)). An
  act signed by any other key, an admin's or a rotated-out team key, is refused
  with `owner_required`. The verifier proves the key, not the person holding
  it; signing only for the organization owner, on that owner's own
  confirmation of the act ([Who signs](owner-act.md#who-signs)), is the
  signing deployment's obligation. Activation
  compares the act's subject, including the manifest digest the owner's client
  fetched, with the stored pending row. `aw hooks activate` and
  `aw hooks revoke` sign owner acts (aw-v1.36.57); the Go library
  `cli/go/awid/owneract.go` builds them.
  Ordinary activation remains valid without a `hook-terminal-receipt` key.
  Under the [terminal contract](hook-terminal-delivery.md), that optional
  pinned-manifest purpose authorizes only the target's signed completion
  evidence. Missing key authority leaves terminal completion outstanding;
  it neither refuses ordinary activation nor delays ending the binding.
  A registration for `post-mutation-hook` also follows the separate
  [core-signer readiness rule](hook-signer-unavailable.md#authority-and-failure-policy):
  no currently valid core signer gives `409 core_hook_producer_unconfigured`
  without consuming the nonce or activating the row. **Open (aweb-acgh.16.36):**
  server activation (`server/src/aweb/hook_bindings.py`) does not check signer
  readiness.
- **A new generation supersedes.** Every binding of the old generation becomes
  `superseded`, and the new generation's bindings start `pending`. Activation is
  never inherited, however similar the new bytes are.
- **Unknown catalogs stay pending.** Activating a binding whose catalog id,
  version or hook is unknown is refused with `unknown_catalog`.
  **Open (aweb-acgh.16.35):** server activation (`server/src/aweb/hook_bindings.py`)
  does not check the catalog; consumers refuse the events of an unknown
  catalog.
- **The `active_from` pad.** Activation sets `active_from` to the activation
  time plus 60 seconds, which is the resolution freshness bound. Every producer
  has refreshed by then. An event is owed to an `active` registration only when
  `active_from` is at or before the event's `occurred_at`, so a new target is
  never fed history.

**Revocation** is the exfiltration remedy. It takes effect immediately: a
revoked binding leaves the team's registration view, and a producer whose fresh
view lacks it cancels each delivery to it with reason `binding_revoked`
([`naapp-lib/src/aweb_naapp/hooks/transport.py`](https://github.com/awebai/naapp/blob/main/naapp-lib/src/aweb_naapp/hooks/transport.py)). **After the first release
(aweb-acgh.16.30, aweb-acgh.16.32):** the terminal record, tombstones,
cancellation records and receiver seal below, which explain each gap a
revocation leaves. Without them, `verify` reports such a gap as unexplained.

1. A previously active registration is owed one final `hook_binding.revoked`,
   whatever its original hook, through the separately authenticated
   [terminal delivery](hook-terminal-delivery.md). This deliberately permits
   only its own final record inside the `active_from` pad. Pending registrations
   and productions receive no terminal delivery. The obligation survives
   uninstall/supersession; an unavailable or unanchorable target remains
   outstanding and surfaced for reconciliation, never silently complete.
2. Its other undelivered events are cancelled, including explicit per-target
   tombstones for unmaterialized owed events. Core records its own exact count
   and exact source-sequence range list inside the one core event, not a
   global atomic count or an enclosing span that swallows acknowledged events.
3. Other eligible `post-mutation-hook` registrations receive that unchanged
   core event. Each other app producer cancels locally within the freshness
   bound and emits its own `hook_delivery.cancelled` governance records to
   remaining governance registrations. `verify` explains a gap only from its
   own producer’s matching record; otherwise the gap is unexplained. The
   amendment specifies the shared-kit fence, accounting and receiver seal.

Producers stop delivering within the freshness bound, so the revoked target may
receive redacted activity for up to 60 seconds after revocation. Owner-facing
copy says so. **After the first release (aweb-acgh.16.32):** a committed
receiver seal refuses further ordinary delivery even from a still-fresh cached
view. Uninstall and generation supersession apply the
terminal rule to each previously active registration; new-generation activation
is never inherited. Revocation never waits for a receiver acknowledgement.

**Switching targets** follows a fixed order: activate the new target, wait for
its `active_from`, then revoke the old one. Audit-critical effects then always
have a target.

## Delivery

**Outbox.** A producer writes the event to its own durable outbox **in the same
transaction as the effect**. If the event cannot be written, the effect does not
commit. `event_id` is minted once there, as a random UUID with no derivation,
and a retry never mints another. `producer.seq` counts events per producer,
team and hook, without gaps, in the same transaction.

**Materialization.** A producer turns an event into deliveries when it drains
the outbox, from a view of the team's registrations no older than 60 seconds:
one delivery per registration owed the event. A stale view leaves the event
pending, and it is never dropped. Every target receives byte-identical signed
bytes.

**Transport.** Each delivery is an HTTPS `POST` to the binding's origin and
path, authenticated by the `hook-delivery` credential, which binds the request
to that binding and event (see [The delivery credential](#the-delivery-credential)).
Only the final lifecycle record uses the distinct `hook-terminal-delivery`
credential and wrapper specified by [the terminal amendment](hook-terminal-delivery.md);
ordinary v1 signer equality, body shape and active admission are unchanged.
**After the first release (aweb-acgh.16.32):** the terminal credential.
Egress takes
the destination only from the activated binding. It uses HTTPS only and follows
no redirects. Private and internal destinations are refused unless a
self-hosted operator allows them; a hosted deployment always refuses them.

**Acknowledgement.** A target answers:

| Response | Producer's outcome |
| --- | --- |
| 2xx with `{event_id, disposition: "appended" \| "duplicate", receipt?}` | `delivered` or `duplicate`. The producer keeps the receipt, and at least the highest receipt per team and binding. |
| `409 event_conflict` (same id, different bytes) | `conflict`: never retried, surfaced as a fault. |
| `413 request_too_large` (a body over the receiver's bound) | `rejected` at once and surfaced, never retried: no retry makes the same bytes smaller. A producer that keeps the envelope bound never meets it. |
| A schema or authorization refusal | Retried with bounded backoff, in case a registry view is stale, then `rejected` and surfaced. |
| A network error or 5xx | Retried with capped exponential backoff and never dropped. After the operator's disclosed delivery horizon it is `stalled` and surfaced to the owner. |
| The binding is no longer active when the producer sends | Ordinary delivery is `cancelled`, with its reason. The durably authorized terminal obligation retries independently; inactive state never cancels it. **After the first release (aweb-acgh.16.32):** the terminal obligation. |

Delivery is at least once. Consumers deduplicate on `(team_id, event_id)`.

## The audit-critical gate

For an audit-critical effect (authorizing secret-use steps and widening `post-governance-hook`
acts), the producer refuses the effect, with
`audit_target_unavailable` and the real error logged, unless:

- a registration view no older than 60 seconds holds an `active` registration
  for the hook whose `active_from` is at or before the event's `occurred_at`;
  and
- the event row commits before any external dispatch.

**Refusal recording (decision 94).** A dedicated shared
`HookProducer.enqueue_refusal(tx, ...)` path records only
`post-secret-use-hook` with `action: refused` and envelope `result_status:
denied`. It is exempt only from target-availability and backlog gating; the
catalog, complete envelope, producer key, trace rules, sequence allocation and
atomic outbox write still apply. It does not authorize any external effect.
The caller records the refusal in its own operational record in the same
transaction, for the console's activity view. A failed admission savepoint may
leave no intent row; this recording path requires none.

**A legal hold logs records itself (ruling ed36580d).** One widening act is
recorded without the target-availability and backlog gate:
`logs.legal_hold.set`, so that a hold takes effect when the owner needs it,
even while no target admits widening acts or logs' own delivery is stalled.
The exemption is fixed in the app's reviewed code (a constant passed to the
shared credential recorder), never configuration, and adding an act to it is
a reviewed change. The recorder refuses it unless the app writes each event to
its own record in the transaction that enqueued it; logs appends it to its
own chain there. The event is still enqueued through the narrow
`HookProducer.enqueue_self_recorded(tx, ...)` and owed to every eligible
target; only the gate is not applied. Every other widening act, including
lengthening retention and designating a reader, stays gated.

Delivery eligibility does not change. A refusal owed to an existing stalled
target is delivered after that target recovers. With no target owed at
`occurred_at`, the refusal is recorded with zero deliveries owed. A later
target whose `active_from` is after that time receives nothing retroactively.
The ordinary outbox lifecycle and fault reporting remain in force; the
producer's operational record is not a claim that logs received the event.
Ordinary `enqueue` retains its gate, so an effect cannot obtain this exception
by passing a caller-selected bypass flag.

**Secret-use lifecycle recording (aweb-acgh.18.41).** The catalog fixes the
complete action/decision classification, through `audit_critical: action_rules`
and `action_audit_critical`. Each action has a boolean, or a `field` naming
an enum and `values` classifying every value of that enum. Missing/extra
actions, missing/extra enum values, non-booleans and unknown metadata refuse
the catalog; payload validation precedes classification and sequence allocation.

| Action | Target/backlog availability |
| --- | --- |
| `approval_requested`, `approval_decided: approved`, `admitted`, `dispatching` | gated; fresh dispatch and every retry still require their admission/fence checks |
| `approval_decided: denied`, `expired` or `revoked` | recorded without availability gating; requester withdrawal and containment cancellation map to `revoked` |
| `completed`, `not_sent`, `outcome_unknown`, `reconciled` | recorded consequences, without availability gating |
| `refused` | retains its existing critical classification and exclusive `enqueue_refusal` exception above |

`HookProducer.enqueue_lifecycle(tx, ...)` fixes `post-secret-use-hook` and
accepts only the two recording rows. It has no view or bypass input and calls
the same internal enqueue/signing/outbox implementation. Ordinary `enqueue`
also follows the catalog's per-action classification. Approved decisions and
every other action refuse on the lifecycle method before any sequence/outbox
write; catalog, full envelope, producer kind/key, timestamps, result status and
atomic storage checks still apply. The actor remains the original requesting
member, with the frozen use scope and signed trace; a deciding or revoking
human does not replace that actor. Actual passkey decisions retain the sole
B3 evidence commitment contract.

This records an already decided or attempted effect. It cannot authorize
child/grant creation (including a `completed: stored_as_secret` receipt),
result or runner-credential release, a new upstream reconciliation call or a
retry. Those effects keep their independent scope, lineage, policy and fence
checks. No new availability gate is placed on storing an already observed
result. A `not_sent` record does not authorize another send; the fresh
`dispatching` transition is gated again. Local outbox failure rolls back the
recorded transition; an already dispatched request remains available for
reconciliation, never silently resent. No record is represented as delivered
until it is acknowledged. These events still count in an eligible target's
backlog, and eligibility never becomes retroactive.

The v1 metadata/vector re-freeze is deliberate under decision 93, on the
first-party deployment evidence and third-party limitation in
[the terminal contract](hook-terminal-delivery.md#deliberate-catalog-re-freeze-and-implementation-evidence).
No accepted payload, enum, envelope/signature format or existing signed vector changes.
Both public/packaged catalogs and their strict reader change together; an
older strict reader cannot load the new metadata. Producer and receiver
package publication/deployment must include that reader/catalog pair before
activation; a source merge alone establishes neither receiver support nor
production activation.

**Admission backlog (decisions 11 and 94).** The shared
`HookProducer.require_admission(tx, *, team_id, hook, occurred_at, view,
max_backlog_age)` requires a fresh matching view with at least one eligible
active target. Fetch that view outside authority locks. The check performs
only local DB reads in the admission transaction and never substitutes for
authorization, the dispatch fence or event validation. No eligible target
gives `audit_target_unavailable`. If every eligible target has an owed event
older than the configured positive backlog-age bound that it has not received,
it gives `audit_delivery_stalled`. One current target suffices; a stalled
secondary alone does not block admission. Equality at the bound is current.
The query returns each target's oldest outstanding local enqueue timestamp;
view freshness and backlog ages are rechecked against the live clock after
that awaited read returns, with no further wait before the result. A query
blocked beyond either deadline must refuse rather than use its starting clock.

Age is measured from the producer outbox's local `created_at`. Eligibility
still uses `active_from <= occurred_at` for each event. Both unmaterialized
events and materialized deliveries count, scoped to the team, hook and hooks
channel; successful `delivered` or `duplicate` acknowledgements remove a
delivery from backlog. Cancelled, rejected or conflicting deliveries are not
treated as received. Events that precede a target's activation are never owed
to it. This reads the existing shared outbox, with ordered migration indexes,
and maintains no second backlog tracker. A refusal of this check is recorded
with the dedicated path above, preserving every other refusal constraint.

A registration still inside its pad does not count. Narrowing acts are enqueued
in their own transaction and never refused by this gate, because containment
must not wait. Revocation can still race the drain, so an audit-critical event
whose deliveries all end `cancelled` or `rejected` is a **surfaced fault**: the
owner learns that an effect happened with no surviving audit record.

`post-mutation-hook` is not audit-critical. **Open (aweb-acgh.16.11):** the
core producer and missing-production reservation this paragraph describes.
With a valid core signer, core
signs/enqueues its owed event in the mutation's transaction whenever its fresh
view shows an eligible active registration. It never requires a target before
a mutation. If the signer is unavailable, the mutation and a typed local
[missing-production sequence reservation](hook-signer-unavailable.md) commit
together. A later authenticated higher sequence can expose an unexplained
hole; an absent trailing event alone cannot prove loss remotely. No unsigned
event or fabricated terminal completion is delivered. The separate registration
readiness refusal, terminal obligation and operator diagnostics are specified
in that correction.

## Event envelope

Every event is one envelope, signed by its producer:

```json
{
  "v": 1,
  "type": "aweb.hook-event",
  "catalog": {"id": "aweb.hooks", "version": 1},
  "hook": "post-mutation-hook",
  "event_id": "0192f0c4-6f1e-7c3a-9a51-3d2b8e0f4c11",
  "trace": {"id": "4bf92f3577b34da6a3ce929d0e0e4736", "origin": "signed_request"},
  "team_id": "demo:example.com",
  "producer": {"kind": "core", "origin": "https://aweb.example.com", "kid": "hook-2026-10", "did_key": "did:key:z6Mk...", "seq": 812},
  "actor": {"did_key": "did:key:z6Mk...", "certificate_id": "c_41", "alias": "bond", "authority_mode": "team_cert", "attestations": []},
  "occurred_at": "2026-10-20T12:00:00.412Z",
  "fired_at": "2026-10-20T12:00:00.415Z",
  "result_status": "success",
  "payload": {"mutation_type": "task.updated", "target_ref": "task:...", "task_ref": "demo-aa1", "changes": ["status"], "old_status": "open", "new_status": "in_progress"}
}
```

**Signing bytes** are the ASCII prefix `aweb.hook-event/1` and a newline,
followed by the envelope's canonical JSON. Canonical JSON here means:

- object keys sorted, with no insignificant whitespace;
- every string is printable ASCII (0x20 to 0x7E), and only `"` and `\` are
  escaped;
- integers lie within plus or minus 2^53 - 1;
- there are no floats and no `null`: an absent value is an absent field;
- objects and arrays nest at most eight deep. The bytes are parsed before any
  signature is checked, so deeper input is refused before it is read.

A verifier re-encodes what it parsed and requires identical bytes, so every
language produces and accepts the same bytes. The signature is a detached
Ed25519 signature by the producer's `did:key`, written exactly one way: 86
characters of the standard base64 alphabet, with no padding and zero trailing
bits. Every other spelling of the same bytes is refused (`signature_encoding`).

**ASCII by construction.** Every catalog payload type is an identifier, an
enum, a digest, a bounded integer or a pattern-bounded ASCII string, and every
envelope field is an identifier or a timestamp. A producer fills payloads from
its own identifiers and never from user text, so an ASCII-only envelope never
makes an effect unsignable. On `post-command-hook`, `command` is the command's
path in `aw`'s own command tree and `flags` are the parser's declared flag
names; argument values never enter the event. If `aw` cannot express an event
in these types, it records nothing for that command, and the command itself
still runs: client events are cooperative and never block the command they
describe.

**Fields:**

- `event_id` is minted once, in the effecting transaction (see
  [Delivery](#delivery)).
- `trace.id` is a W3C trace id (32 lowercase hex characters, not all zero), and
  `trace.origin` is `signed_request` when the producer took it from a signed
  request, or `producer` when the producer minted it. A trace correlates; it is
  never authority and never a deduplication key.
- `producer` depends on its kind:
  - `core`: `origin`, `kid`, `did_key`, `seq`;
  - `app`: `origin`, `app_id`, `installation_id`, `generation`, `kid`,
    `did_key`, `seq`;
  - `client`: `did_key` and `certificate_id`, with no `seq`, because a client's
    events are bypassable and their gaps prove nothing.

  `seq` counts the producer's logical firings per team and hook from 1.
  An unavailable core signer reserves an owed firing's sequence under the
  [missing-production rule](hook-signer-unavailable.md); no signed event is
  emitted for that number, so authenticated later evidence can expose a gap.
  Other producers' ordinary gap-free enqueue semantics are unchanged.
  **Open (aweb-acgh.16.11):** the core signer's missing-production
  reservation.
- `actor` always carries `authority_mode` (`team_cert`, `identity_grant`,
  `app_key`, `link_capability`, `owner_act` or `system`) and `attestations`.
  - Every authority but `system` names the actor's `did_key`, and may add
    `did_aw`, `certificate_id` and `alias`. A `system` actor carries no
    identity.
  - `grant_id` is present exactly when the authority is `identity_grant`.
  - `attestations` holds at most four strict unpadded base64url strings. Each
    is the signed bytes of an attestation. They are untyped at this layer: a
    consumer verifies each one under its own contract before it relies on it,
    and custody and principal facts appear only there.
- Every `did_key` is an Ed25519 `did:key`.
- `occurred_at` is when the effect happened and `fired_at` when the event was
  built: UTC with exactly three fractional digits, in their one canonical
  spelling, with `fired_at` never earlier.
- `result_status` is `success`, `denied`, `failed` or `outcome_unknown`.
- `payload` is the catalog payload for the hook.
- The signing bytes, prefix included, are at most 262,144 bytes (256 KiB). A
  producer never builds a larger event: it refuses one before it spends a
  sequence number or enters an outbox. The catalog's largest possible event,
  computed from its bounds, is under 46 KB.

**Verification** requires the team the verifier expects; without one it
refuses (`verifier_misconfigured`). It then checks, in this order, and reports
the first fault:

1. the size of the signing bytes (`envelope_too_large`), before they are
   read;
2. the prefix (`wrong_prefix`);
3. a strict parse (`duplicate_key`, `float_value`, `null_value`,
   `string_not_ascii`, `too_deep`, `invalid_json`);
4. canonical bytes (`not_canonical`);
5. the envelope's fields, top down (`unknown_field`, `missing_field`,
   `invalid_value`), with the catalog (`unknown_catalog`) and the hook
   (`unknown_hook`);
6. a flat payload of strings, integers, booleans and lists of strings
   (`invalid_value`);
7. a producer kind the hook allows (`producer_not_allowed`), so a member can
   never sign a server hook;
8. for a client event, an actor equal to its signer (`actor_not_signer`), so
   one member cannot file events as another;
9. the team the verifier expects (`team_mismatch`);
10. the signature's spelling (`signature_encoding`), then the signature
    (`bad_signature`).

The catalog reader then checks the payload against its hook's allowlist (see
[Payloads](#payloads)).

**What verification proves.** A verified envelope is well formed, belongs to
the expected team, and was signed by the key it names as its producer. That is
self-consistency, not authority. Authority comes from elsewhere:

- A server producer signs with a key whose declared purposes include
  `hook-event`: an app's v2 `app_keys` entry, or the core server's hook key. A
  consumer resolves both through the team's server (aweb-acgh.7), requires an
  active production for the hook, and records the key it verified against at
  ingest.
- A client signs with its member key, and its delivery carries the member's
  team certificate (see below). The target checks it with the one check of a
  team certificate ([its vectors](vectors/README.md#team-certificate-verification-v1json)): signed by the team's
  current key, not revoked, and registered. The `team_did_key` a certificate
  carries is not authority; the registry's key is.

## The delivery credential

A delivery is an HTTPS `POST` of the canonical JSON body
`{"hook_event": <strict unpadded base64url signing bytes>, "signature": <envelope signature>}`
with these headers:

- `Authorization: AWEB-Hook DIDKey <did:key> <signature>`, the signature over
  the signed payload, spelled as event signatures are (86 standard base64
  characters, no padding, zero trailing bits);
- `X-AWEB-Signed-Payload`, the canonical signed payload, in strict unpadded
  base64url;
- for a client producer only, `X-AWID-Team-Certificate`, the member's team
  certificate, encoded as team-auth encodes it. A server producer sends none.

The signed payload is:

```json
{
  "v": 1,
  "auth": "hook-delivery",
  "aud": "https://logs.example.com",
  "method": "POST",
  "path": "/v1/hooks/ingest",
  "body_sha256": "<hex SHA-256 of the body>",
  "team_id": "demo:example.com",
  "binding_id": "6f9619ff-8b86-4011-b42d-00c04fc964ff",
  "event_id": "0192f0c4-6f1e-7c3a-9a51-3d2b8e0f4c11",
  "producer": "core",
  "kid": "hook-2026-10",
  "did_key": "did:key:z6Mk...",
  "timestamp": "2026-10-20T12:00:01Z"
}
```

- `aud` is the target's origin and `path` its raw path and query.
- `team_id` is a non-empty team id, and `timestamp` is UTC to the second in its
  one canonical spelling.
- `producer` is `core`, `app:<app_id>` or `client:<certificate_id>`.
- `kid` is the server producer's key id, or `member` for a client.
- The credential's purpose, `hook-delivery`, is separate from the event's
  content signature, from `app-event` and from `hook-resolve`, so none of them
  can be replayed as another.

The target holds facts of its own: its public origin, the binding the delivery
must name, its clock and, for a client's certificate, what the team's registry
says, read fresh: the team's current controller key, its revoked certificate
ids and its registered certificate ids. Without an origin or a binding it
refuses (`verifier_misconfigured`), as it does for a client delivery without
the team key or the registered certificate ids. It checks, in this order:

1. the body is at most 524,288 bytes (512 KiB), read no further than that
   (`request_too_large`, answered 413). An event of the largest size an
   envelope may have fits well within it, so a producer never meets this
   refusal, and a delivery it refuses is never retried;
2. the `AWEB-Hook DIDKey` scheme (`wrong_scheme`), so an app-event or
   `hook-resolve` credential is refused at a hook target;
3. the signed payload is strict base64url and strict canonical JSON, and its
   signature is spelled exactly (`signature_encoding`) and verifies under the
   header's `did:key` (`bad_signature`);
4. `auth` is `hook-delivery` (`wrong_auth`);
5. the payload's fields, its `did_key` is the header's (`signer_mismatch`), and
   its `team_id` is well formed (`invalid_value`);
6. `aud` is the target's own origin (`audience_mismatch`);
7. method and path are the request's (`request_mismatch`);
8. `body_sha256` matches the body (`body_mismatch`);
9. the timestamp is within 300 seconds of the target's clock
   (`timestamp_outside_window`);
10. `binding_id` is the target's own binding (`binding_mismatch`);
11. the body carries a valid envelope of the credential's team, through the
    envelope checks above;
12. the envelope's `event_id` (`event_mismatch`), and its producer, `kid` and
    `did_key`, are the credential's (`producer_mismatch`);
13. for a client producer, the team certificate is present
    (`certificate_missing`), names the event's team, producer key and
    certificate id (`certificate_mismatch`), and passes the one check of a team
    certificate under the team's current key, revoked ids and registered ids
    (`certificate_invalid`, with the check's reason as the detail: `malformed`,
    `unsupported_version`, `invalid_field`, `bad_signature`, `revoked` or
    `unregistered`).

The ordinary target then checks that the binding is its own active registration,
and that an app producer holds an active production for the hook (aweb-acgh.7).
Ordinary admission is active-only. **After the first release
(aweb-acgh.16.32):** the target also checks the durable per-binding seal in its
append transaction, and the
[terminal credential](hook-terminal-delivery.md#separate-terminal-request-credential)
has a separate exact verifier dispatch that permits only the capsule-bound core
revocation event. It never weakens this v1 verifier.
