# Trust Conformance Vectors

These vectors define shared trust-verification contract cases that must pass in
both the Go CLI verifier and the channel TypeScript verifier.

The vector files cover crypto signatures, sender registry verification, TOFU
pin continuity, and recipient binding. New passes should use
`<pass>-v<N>.json` names so schema changes are explicit.

## `crypto-sig-v1.json`

Crypto signature vectors cover Pass A. They assert signature verification over
the server-supplied canonical `signed_payload` bytes, before recipient binding,
sender registry checks, or TOFU pinning.

Top-level fields:

- `schema`: must be `aweb.trust.crypto-sig.v1`.
- `description`: human-readable summary.
- `vectors`: ordered list of crypto-signature cases.

Vector fields:

- `name`: stable test case identifier.
- `signed_payload`: canonical JSON string that was signed.
- `signature`: base64 Ed25519 signature over `signed_payload`.
- `from_did`: claimed sender `did:key`.
- `signing_key_id`: optional equality guard. `null` means omitted, `""` means
  present but empty; both are treated as absent.
- `expected_status`: canonical status after crypto-signature verification.

`signing_key_id` does not select an alternate public key. A non-empty value
must equal `from_did`; otherwise the status is `failed`. Verification uses the
public key extracted from `from_did`.

## `registry-v1.json`

Sender registry vectors cover Pass C. They start after crypto has already
produced an upstream status and before local TOFU pinning. The registry can
confirm that the sender's stable `did:aw` currently maps to the presented
`did:key`, reject a hard mismatch, or degrade without changing the upstream
status.

Top-level fields:

- `schema`: must be `aweb.trust.registry.v1`.
- `description`: human-readable summary.
- `vectors`: ordered list of sender registry cases.

Vector fields:

- `name`: stable test case identifier.
- `initial_status`: input status from the upstream crypto pass.
- `trust_address`: canonical sender address passed to the registry resolver.
- `from_did`: sender `did:key` from the verified envelope.
- `from_stable_id`: sender stable `did:aw` from the verified envelope or server metadata.
- `registry_state`: stub resolver map keyed by `from_stable_id`; each entry has:
  - `outcome`: `verified`, `hard_error`, or `ok_degraded`.
  - `current_did_key`: registry current key for `verified` results, or empty.
- `expected_status`: canonical status after sender registry verification.
- `expected_confirmed_current_key`: whether the registry proved that the
  current key exactly matches `from_did`, for downstream pin disambiguation.

Registry harness stubs must fail closed on unexpected lookup keys. Skip vectors
therefore prove the resolver was not called, instead of silently degrading.

## `tofu-v2.json`

TOFU vectors cover Pass D. They start after crypto, recipient binding, and
sender registry verification, and assert mutable pin-store continuity behavior.
Production time is not overridden by the harness. Announcement cases that
depend on the seven-day freshness window generate real Ed25519 signatures at
test runtime from deterministic seed bytes and `timestamp_delta_seconds`.

Top-level fields:

- `schema`: must be `aweb.trust.tofu.v2`.
- `description`: human-readable summary.
- `vectors`: ordered list of TOFU pin-continuity cases.

Vector fields:

- `name`: stable test case identifier.
- `initial_status`: input status from upstream passes. `verified_legacy` names
  a signed envelope without a conversation claim, not a trust result: it runs
  the same checks as `verified`, and stays `verified_legacy` only when they
  pass.
- `raw_address`: sender wire-form address.
- `trust_address`: canonical sender address used for the pin reverse index.
- `from_did`: sender `did:key`.
- `from_stable_id`: sender stable `did:aw`, or empty.
- `rotation_announcement`: `null` or a runtime-generated announcement:
  - `mode`: `runtime_generated`.
  - `old_did`, `new_did`: rotation claim fields.
  - `timestamp_delta_seconds`: offset from current test time.
  - `old_seed_byte`: deterministic Ed25519 private-key seed byte for `old_did`.
  - `corrupt_signature`: optional boolean; when true, the harness flips the
    generated signature while preserving a fresh timestamp.
- `replacement_announcement`: `null` or a runtime-generated announcement:
  - `mode`: `runtime_generated`.
  - `address`, `old_did`, `new_did`, `controller_did`: replacement claim fields.
  - `timestamp_delta_seconds`: offset from current test time.
  - `controller_seed_byte`: deterministic Ed25519 private-key seed byte for `controller_did`.
- `agent_meta`: resolved sender metadata:
  - `lifetime`: `persistent` or `ephemeral`.
  - `custody`: `self` or `custodial`.
  - `controller_did`: optional controller used for replacement verification.
- `registry_confirmed_current_key`: Pass C output used to disambiguate stale pins.
- `registry_names_key`: whether the registry named `from_did` as the key of
  the sender's address. A sender with no pin is pinned only when this or
  `registry_confirmed_current_key` is true; version 1 pinned the first observed
  key without it.
- `pin_store_before`: initial pin store with `pins` and `addresses` maps.
- `expected_status`: canonical status after TOFU normalization.
- `expected_pin_store_after`: expected post-state, or `null` for unchanged.

Pin timestamp expectations may use `$ANY_TIMESTAMP` for newly written pins and
`$CHANGED_TIMESTAMP` for existing pins whose `last_seen` should be refreshed.
A newly written pin carries `confirmed_by: registry`.

## `first-contact-v1.json`

First-contact vectors run the whole sender-trust decision for a sender outside
the reader's team that names a qualified address, starting from a verified
signature: what the reader reports and what it pins. Each client runs them
through the functions it calls for a received message (Go
`NormalizeSenderTrust`; TypeScript `resolveTrustMetadata` then
`normalizeResolvedTrust`), with a stub registry that answers as the vector says.

Top-level fields:

- `schema`: must be `aweb.trust.first-contact.v1`.
- `description`: human-readable summary of the rule.
- `vectors`: ordered list of cases.

Vector fields:

- `name`, `description`: stable identifier and what the case shows.
- `from_address`, `from_did`, `from_stable_id`: the sender as the message
  presents it; `from_stable_id` may be empty.
- `resolver`: `registry`, or `none` for a client built without one. A runtime
  that cannot be built without a registry skips the `none` case.
- `address_resolution`: what the registry answers for `from_address`:
  - `outcome`: `resolved`, `not_found` (the registry answers that the address
    does not exist) or `unavailable` (it could not be asked).
  - `did_key`, `stable_id`: the key and stable identity it names, when resolved.
- `stable_identity`: `null`, or what the stable-identity check returns:
  `outcome` (`verified`, `hard_error`, `ok_degraded`) and `current_did_key`.
- `pin_store_before`: pins (`address`, `stable_id`, `did_key`, `confirmed_by`)
  and the address index.
- `expected_status`: the status reported.
- `expected_pin_store_after`: the store afterwards, or `null` for unchanged.
  Timestamps are not compared.

## `recipient-binding-v1.json`

Recipient-binding vectors start after crypto verification and assert that a
verified message is bound to the local receiver by stable `did:aw` first, with
current `did:key` fallback. Non-verified statuses must pass through unchanged.

Top-level fields:

- `schema`: must be `aweb.trust.recipient-binding.v1`.
- `description`: human-readable summary.
- `vectors`: ordered list of recipient-binding cases.

Vector fields:

- `name`: stable test case identifier.
- `initial_status`: input status from the crypto pass.
- `self_did`: verifier's current `did:key`.
- `self_stable_id`: verifier's stable `did:aw`.
- `to_did`: message recipient binding from the signed envelope or server metadata.
- `to_stable_id`: message stable recipient binding from the signed envelope or server metadata.
- `expected_status`: canonical status after recipient-binding normalization.

Stable `did:aw` recipient comparisons are case-insensitive to match Go's
`strings.EqualFold`; current `did:key` fallback comparisons remain
case-sensitive.

## `registry-refetch-v1.json`

Bounded registry refetch vectors (docs/trust-model.md, "A cached registry
answer is not the registry's answer"). A cached address binding or current key
that disagrees with the signed message is read again from the registry once,
and the fresh answer decides; at most one forced read per sender per
`refetch_interval_seconds`.

Top-level fields:

- `schema`: must be `aweb.trust.registry-refetch.v1`.
- `description`: human-readable summary.
- `start_time`: the client clock at the first step (RFC 3339).
- `refetch_interval_seconds`: the bound, 30.
- `vectors`: ordered list of cases.

Vector fields:

- `name`: stable test case identifier.
- `address`: the sender address verified, `domain/name`.
- `from_stable_id`: the sender's `did:aw`.
- `responses`: registry answers per request path, served in order; the last
  one repeats. Each has `status` and, for a 200, `body`.
- `steps`: run in order on one client: `advance_seconds` moves its clock
  first, `from_did` is the signed message key, and `expected_status` is the
  status after the registry pass (`verified`, `identity_mismatch`,
  `verification_stale`).
- `expected_requests`: reads per address and key path after all steps. Log
  reads are not counted.

The file is built by `buildRegistryRefetchVector` in
`cli/go/awid/registry_refetch_vector_test.go` from fixed seeds and times;
re-freezing it (`AWEB_FREEZE_REGISTRY_REFETCH_VECTOR=1`) is a reviewed decision.

## `local-sender-v1.json`

Local-sender vectors cover the step where the current team roster names the
sender as a local identity. The roster's key must be the signing key. The
previous holder of a team-scoped member name (bare, or `team:domain/name`)
keeps its pin under a retired key that keeps its record and anti-rollback
anchor; the name itself is then free. A real `domain/name` address is never
released by this step. The frozen client reads these; Go and channel-core read
`sender-label-v1.json`.

Top-level fields:

- `schema`: must be `aweb.trust.local-sender.v1`.
- `description`: human-readable summary.
- `vectors`: ordered list of local-sender cases.

Vector fields:

- `name`: stable test case identifier.
- `raw_address`: sender wire-form reference.
- `trust_address`: canonical sender reference.
- `from_did`: signing `did:key`.
- `roster_did`: the key the current roster names for the sender, or empty.
- `pin_store_before`: pin store before the step, as in `tofu-v2.json`.
- `expected_status`: canonical status after the step.
- `expected_pin_store_after`: `null` when the store is unchanged. An address
  written `$RETIRED:<address>` matches `retired:<address>@<RFC3339 UTC>`, in
  the reverse index and in a pin's `address`.

## `sender-label-v1.json`

What a reader says of a sender who claims no permanent ID: the status, and
who the sender is shown to be. The message's signature and recipient are
already verified, and the row names the key that signed. Go and channel-core
answer every case alike. The server's MCP readers answer them too, for the
status, without the roster: a case with `roster` is `verification_stale` there.

Top-level fields:

- `schema`: must be `aweb.trust.sender-label.v1`.
- `description`: the rule, in words.
- `selected_team`: the reader's own team.
- `vectors`: ordered list of cases.

Vector fields:

- `name`: stable test case identifier.
- `from_did`: the `did:key` that signed.
- `from_stable_id`: the permanent ID the message claims, or `null`.
- `row_alias`, `row_address`: the service's own name and address for the
  sender in the message's row.
- `signed_from`, `signed_team`: the name or address, and the team, that the
  message signs, each `null` when it signs none.
- `sender_membership`: the service's member row for the sender, as a read
  gives it.
- `roster`: present only where the reader asks for one member of its own team
  by `row_alias`. `answer` is `member` (with its `did_key`), `absent`,
  `unreadable`, or `unsupported` for a service with no such lookup. A case
  without it makes no such read.
- `stored`: present only where the trust store holds an entry before the
  message: its `address`, and the `did_key` of the identity it is for, with its
  `stable_id`, or `null` for an entry of a key alone. In every case the store is the same after the message, except that
  the last case, whose sender has a permanent ID, says nothing of it.
- `expected`: `status`, and the `name`, `team` and `from_address` shown; `team`
  and `from_address` are `null` when there is none to show.

## `team-key-act-timestamp-v1.json`

Team-key-act timestamp vectors define how a verifier reads the `timestamp`
of a namespace controller's signed team key act (`GET
/v1/namespaces/{domain}/teams/{name}/key-act`, docs/awid-sot.md). This is
the SDK's released `SIGNED_TEAM_KEY_ACT` profile
(`awid.utc_timestamps.parse_zoned_timestamp`): every `Z` is read as
`+00:00`, CPython 3.12's `datetime.fromisoformat` reads the result, and the
value must name a timezone. Nothing around the value is trimmed. Verifiers
read the original signed bytes as the registry serves them, never a rewritten
copy. The expected values were produced by the SDK's reader. Both the SDK
(`awid/tests/test_team_key_act_timestamp_vectors.py`) and the Go client
(`cli/go/aweb/awid/team_key_act_timestamp_test.go`) are tested against them.

Top-level fields:

- `schema`: must be `aweb.trust.team-key-act-timestamp.v1`.
- `description`: human-readable summary.
- `vectors`: ordered list of timestamp cases.

Vector fields:

- `name`: stable test case identifier.
- `timestamp`: the act's `timestamp` value, exactly as signed.
- `valid`: whether a verifier reads it. An act whose timestamp is not valid
  is `malformed`.
- `instant_us`: for a valid timestamp, the instant it names, as decimal
  microseconds since 1970-01-01T00:00:00Z.
- `offset_us`: for a valid timestamp, its UTC offset in decimal
  microseconds. A zone whose whole seconds are zero is UTC, whatever its
  fraction.

## `row-sender-v1.json`

Row sender vectors start after an encrypted message's envelope was verified and
opened. They say which sender fields of the envelope the service's row
confirms. What it does not confirm stays the sender's claim, for the registry
and pin checks to decide.

Vector fields:

- `name`: stable test case identifier.
- `signer`: the `did`, `stable_id` and `address` that the envelope signs, each
  empty when it signs none.
- `row`: the same fields as the row gives them.
- `expected`: the confirmed sender, or `null` when the row names another one.

## `registry-asked-v1.json`

Which registry a reader asks about the sender of a received message, or that
it asks none. `description` in the file defines every field. Go and
channel-core answer every case alike. A server is a reader without an address or
a team of its own, and answers the cases of an address that are such a reader's
(`awid/tests/test_registry_audience_dns.py`).

- `name`: stable test case identifier.
- `reader`: its `address` (or `null`), `team`, the `registry` its home selects
  (or `null`), and the `team_registry` its home pins for the team (or `null`).
- `dns`: for each domain that may be looked up, what the look-up does.
- `sender`: the `address`, or, for a sender with none, `id_chain` and
  `verified_at`, or `permanent_id: false`.
- `asked`: the one registry that is asked, or `null` for none.

## `identity-home-v1.json`

One ID has one home registry for a reader (docs/trust-model.md). `description` in
the file defines every field.

- `stable_id`, `keys`, `key_seeds` and `logs`: one ID, its keys by name, and the
  signed logs that registries serve for it.
- `senders`: the cases for a message received. Go and channel-core answer them alike.
- `old_mail` and `sends`: the cases of a client that judges mail signed under an
  earlier key, and of one that sends.
- `replaces`: the cases of `registry-v1.json` and `tofu-v2.json` whose answer this
  rule changes. Those files are also the frozen client's, and stay as they are;
  their answer to these cases is known to be wrong. A client of this rule reads its
  exceptions from here, and has no others.

## `claimed-id-entry-v1.json`

What a stored entry vouches for when a message claims a permanent ID. The
message is signed by `from_did` and names `address`; its signature and
recipient are already verified, and the service's row gives no ID.

Vector fields:

- `name`: stable test case identifier.
- `entry`: the entry stored at `address`, or `null`: the ID or key that it is
  kept `under`, its `stable_id` (`null` when it names none) and its `did_key`.
- `claimed_id`: the permanent ID that the message claims.
- `registry`: `confirms` that the address is of `from_did` and the claimed ID;
  `absent`, it answers that the address does not exist; or `unavailable`, it
  could not be asked.
- `expected_status`: the status after the check.
- `expected_entry`: the entry at `address` afterwards, or `null` for none. A
  case without this field says nothing of it.
