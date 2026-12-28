# Protocol conformance vectors

Status: **canonical index for public JSON fixtures in `docs/vectors/`**. Each
fixture's lifecycle below is part of its authority: current protocol vectors,
experimental A2A vectors, and compatibility vectors do not make the same
stability promise.

These files prevent cross-language drift in canonical JSON, signing and base64,
DID/key derivation, trust continuity, team-auth request binding, E2E wire bytes,
address claims, and optional A2A interoperability. Identity and continuity
semantics are governed by the [aweb implementation SOT](../aweb-sot.md) and
[identity-key verification](../identity-key-verification.md).

## Authority and repository inventory

`docs/vectors/*.json` is the only public protocol-vector authority for the
fixtures indexed here. Python, Go, TypeScript, package references, and generated
references consume these root bytes directly or through the classified
package copy below. An unclassified hand-maintained copy is forbidden even when
its bytes happen to match; `make test-vector-provenance` rejects a returning
mirror or unclassified consumer-local link.

The other tracked vector directories have disjoint, explicit purposes:

| Directory | Classification |
|---|---|
| `cli/go/internal/conformance/vectors/` | Consumer-local Go fixtures plus the byte-enforced `team-auth-envelope-v2.json` package copy. |
| `test-vectors/` | Repository-level policy, blueprint, app-manifest, and packaging fixtures governed by their own indexes. |

There is deliberately no server-local public-vector package copy. Server wheels
do not need public test vectors at runtime, while server source tests load the
repository-root authority. `test-vectors/app-manifests/` contains
digest-pinned experimental app-manifest snapshots documented by
[`app-manifest.md`](../app-manifest.md); they are not silently promoted into the
identity/trust vector family.

## Accepting protocols awaiting client rollout

### `id-certificates-v1.json` — contract candidate

The [identity certificates contract](../id-certificates.md) freezes
parent-signed human/agent certificates, their domain binding and bounded chain
carrier, registered/historical versus local/current issuer-key selection,
revocation cutoffs, cached status and prospective adoption. Synthetic Ed25519
known answers pin exact bytes/signatures/digests, a three-agent OATS subtree,
negative R1–R3/rotation/presentation cases, and pending-invitation/lifecycle
scenarios. Registry fixtures are independently supplied test authority facts;
transaction scenarios alone are not runtime proof. Python/Go codec and pure
ancestry/status tests consume this root fixture. Server
`test_id_tree_contact_replacement.py` consumes
`address-replacement-does-not-transfer-contact-trust` through real AWID/aweb
HTTP and databases. Server `test_id_chain_request_auth.py` uses the public
synthetic keys/certificate to exercise the fresh enrollment carrier and real
identity-only enroll/revoke/omit request decisions; remaining lanes follow in
reviewed transport checkpoints.
Existing certificate/message fixtures are byte-identical.
`expected_request` is the request decision; case names describe proof outcomes.
`ed25519_verification.cases` pins the new ID-certificate family's canonical,
nonidentity prime-subgroup key/R checks and cofactorless equation; every
Python/Go/TypeScript CI consumes these probes and the raw-wire negatives.
Namespace status epochs carry `continuity`: signed rotations retain registered
children, DNS-only replacement cuts off prior registrations (`root_replaced`).
The cases also pin namespace epoch admission windows and sequence-only DID-key
selection; operation cases replace live-ID deletion refusal with retained
history and delete/re-register discontinuity.
`namespace_rotation_requests` freezes both DIDKey signatures over the same
covering-v2 payload, plus wrong-sequence, new-key-only, swapped-role, stale-key
and replay operation refusals. Epoch observations never create replacement: pre-upgrade
first enrollment uses the existing authenticated namespace POST once, and
same-key reverify/temporary DNS failure preserves its epoch. History negatives
isolate first-epoch continuity, an unretired predecessor and a contiguous-seq
rotation time gap.
`child_requests` freezes the child-key-signed canonical CSR bytes, recipient key
fingerprints and matching response bundles for the explicit file exchange.
Its operation cases pin parent-local invitation/issuance-log ownership,
interactive human key approval over a separate trusted channel, competing-key
invalidation, host-mode isolation, re-sign provenance and exact retry/import.
They are S3 acceptance inputs, not evidence of an implemented transport.
`child_requests.file_refusals` constructs raw file bytes by repeating the UTF-8
`unit_utf8` `repeat` times; request/response caps are measured in bytes before
JSON parsing, with exact-limit and oversized cases.

`key_response_id_tree` cases freeze parsing the additive field of an otherwise
valid key-resolution response. `key_response` and `cached_key_response` are
projections onto that field; `{}` means the field is absent. `expected_parse`
distinguishes enrolled, not_enrolled, unknown and malformed. For omission,
`expected_tree_lookup` and `expected_request` apply after ordinary auth passes;
enrolled cases supply the independent status fixture and authenticated subject
in `omission_context`. Enrollment alone never grants authority. An old cached
projection requires the fresh response before deciding, as `expected_key_refetch`
pins. Malformed response handling may raise the client's typed response error;
it must not return not_enrolled.

`key_resolution_outcomes` adds the HTTP/error and refresh lifecycle around
that same carrier. A key-route 404 keeps `detail` and has top-level `id_tree`;
its stated enrollment is computed independently of the missing mapping, and
the SDK preserves it as typed data on the refusal. A missing 404 field is
unknown, never not_enrolled. `expected_parse` applies when there is a response
object; `expected_enrollment` is the usable enrollment after the lifecycle.
`key_response:null` with `http_status:null` means a failed refresh with NO
response, not a successful JSON null body. A failed refresh does not extend
freshness: enrollment evidence is usable through 60s; expired or missing
evidence is unavailable. A successful refetch that still omits the field is
unknown. As in the status vectors, request expectations assume original
authentication passed and do not extend its
independent 60s binding bound. A presented chain's differing domain refuses
before a tree lookup.

`child_requests.requests.root-human-issue` and its matching response freeze
the namespace-parent first-human CSR. The root operator follows the same
out-of-band, one-shot human approval rules: show the fingerprint, then require
an affirmative confirmation at a real terminal. The new operation cases
distinguish this exchange from same-machine `human init --as-root` (direct issuance,
no invitation or CSR), and pin automatic registration on human import versus
explicit `--no-register`. The earlier `csr-human-import-remains-pending` now
sets `no_register:true`; the ordinary human-approval case records the explicit
show-and-confirm approval. No typed fingerprint entry is required. All earlier
signed bytes remain unchanged. These lifecycle cases are acceptance inputs
for the owning S2/S3/S4
checkpoints, rather than evidence those paths have already been implemented.

### `awid-controller-request-v2.json`

Controller HTTP envelopes bind the configured registry audience, protocol type,
method, external path/query and exact body, retaining the operation discriminator.
The real AWID route consumes this vector, including wrong-audience and team-auth
purpose refusals. It is the only form that the registry takes for a controller
request; the older ones are refused.
See [AWID controller requests](../awid-controller-requests.md).

### `awid-controller-writes-v1.json`

The controller writes aw and the Python `awid` client both make (namespace
register, update and delete; team create, visibility, delete and key rotation;
certificate register and revoke; address register and delete, one with an
escaped name), as the Python client sends them: the call's arguments, and the
exact method, raw path, body bytes and signing headers of the covering-v2
request. Keys come from fixed seeds and the timestamp is fixed.
`scripts/generate_controller_write_vectors.py` writes the file from the Python
client and checks it with `--check`; the Python client is the reference because
the deployed registry is shown to accept its bytes. aw is frozen with the
released registry: its Go client sends the released client's bytes, which
`cli/go/awid/testdata/awid-controller-writes-v1.json` keeps as main has them.

## Current protocol fixtures

These fixtures govern shipped non-A2A protocol behavior.

### `standing-integration-contract-v1.json` and `standing-integration-codes-v1.json`

The machine list and code list of the standing edition of the framework
contract, version 1: the requirements the clean client (working name `aweb`;
`aw` after the cut) is built to. They are derived from the approved `aw`
contract v1 at `ab3e3052c6`. Argument arrays name the executable `CLIENT`, the
exact path the version probe checked. The identity selector is the standing
one, two frozen-authority scenarios are typed unsupported refusals, hosted
retirement has its own refusal entry, the v1 code additions are merged with
two proposed codes, and the released-`aw` appendix is dropped. The list pins
the code list by digest. See [the clean client](../design/aweb-cli.md#1-framework-contract-requirements).
They have no consumer yet: the test that checks every listed answer from a
real run lands with the client.

### `standing-addressed-create-delta-v1.json`

The standing CLI contract delta for addressed creation through a separate
controller home or an existing founder home, and explicit founder updates
to a namespace’s delivery origin. It pins the source contract by digest
and lists the argument, authority, refusal and retry cases. See
[addressed create with a separate controller home](../design/aweb-cli.md#addressed-create-with-a-separate-controller-home).

### `standing-wake-delta-v1.json`

A proposed delta to the standing edition for the wake surface (aweb-adyx.25
step 0). It carries:
- the new wake entries;
- the status keys promoted from `diagnostic`, typed from the released wake
  structs;
- the standing store and identity rules;
- one proposed erratum to v1's `wake_register` (`controls` is a bool);
- the proposed codes.

It pins the edition, the code list and the message-presentation vector by
digest. Once both sides approve it, the derive tool folds it into the edition.
See [the wake surface](../design/aweb-cli.md#27-the-wake-surface-aweb-adyx25-step-0).
It has no consumer yet: the executable fixtures land with the client's step 1.

### `framework-bundle-digest-v1.json`

The canonical digest of the framework bundle (`framework.bundle_sha256`)
(aweb-adyx.25, aweb-adzb.11).
It carries:
- the four private release stamps and their forms;
- the link-free profile: entries, paths, byte order, mode, framing and
  reading;
- staging and extraction, with exclusive create;
- a seven-file tree with its expected digest, and the digest that a
  UTF-16 sort produces instead;
- the controls, including the case and normalization pairs.

The release staging tooling (JavaScript) and the native wake proof (Go) both
compute it. See
[the framework the wake service runs](../design/aweb-cli.md#281-the-framework-the-wake-service-runs).
It has no consumer yet.

### `cli-integration-codes-v1.json`

CLI error codes and classifications, invite cancellation and inspection states, and wake
readiness codes consumed by OATS. The native invite issuance test reads this
root file to check the pending-issuance refusal and operator recovery contract.
See [the CLI integration contract](../cli-integration-contract.md).

### `team-certificate-status-v1.json`

Anonymous status response for one published certificate, public or private team:
exactly the team ID, current team key, active/revoked status and revocation time.
Unknown team and unknown/mismatched certificate share one 404 response. The AWID
real-route tests consume these bytes; active status does not authenticate an
old-key certificate after rotation. See [the team contract](../awid-sot.md#teams).

### `team-certificate-verification-v1.json`

Verification of one team certificate, apart from the request that carries it:
the header's shape, the certificate's fields, its binding to the request's
signer, its signature under the team key the registry holds, and its standing
at the registry (revoked, registered). Each case carries the header, the
request's `did:key`, the registry's team key, and the revoked and registered
certificate ids. `expected` is the verdict every verifier is to give: `null`
for acceptance, or a `reason` from the file's `reasons`, with the `field` a
`invalid_field` names. `today` records what each
verifier named in `today_verifiers` answers now; where it differs from
`expected`, that verifier has not yet been brought to the shared rule. A
certificate has no expiry: revocation is its only end, and one case says so.
Four cases refuse what two encoders could write differently, so that every
verifier agrees on the bytes that were signed: a signature that is not
unpadded standard base64, a control character below U+0020 in a string, a
number that is not an integer, -0, and NaN or Infinity.
The keys are derived from fixed seeds by
`scripts/generate_team_certificate_vectors.py`, which writes the file and
checks it with `--check`. See [the trust model](../trust-model.md).

### `team-server-record-v1.json`

`aweb.team-server/1` records: a team-key-signed binding of a team to its
coordination server URL. Signing bytes are the `aweb.team-server/1` domain
prefix and a newline, followed by canonical JSON of the record. Valid cases
carry their exact signing bytes; refused cases carry the stable refusal code
and AWID status (missing prefix, non-current key, team mismatch, far-future
`issued_at`, `issued_at` with non-ASCII digits or an impossible date, not newer
than the stored record, plain http outside loopback).
Seeds are public test material. The AWID real-route tests consume these
bytes; `awid/tests/test_registry_team_server.py` also checks the Python record
builder and signer against the frozen Go bytes and signatures.
See [the team contract](../awid-sot.md#teams).

### `secrets-runner-protocol-v1.json`

The secrets runner protocol of
[secrets-runner-protocol.md](https://github.com/awebai/naapp/blob/main/docs/secrets-runner-protocol.md): signed
`aweb.secrets.runner-request/1` headers and `aweb.secrets.runner-assignment/1`
bodies with their exact signing bytes, credentials sealed with HPKE
(X25519, HKDF-SHA256, ChaCha20-Poly1305, `dispatch_id` as `info`), and a
refusal case for every verification step on either side. Signing keys are
fixed seeds; sealed values were generated once and are checked by opening them.
Credential plaintexts are fixtures. secrets' `test_runner_protocol_vectors.py`
consumes every case.

### `canonical-json-v1.json`

JSON values and the exact canonical bytes (`canonical_hex`) that signed and
hashed payloads are built from: keys sorted by code point, no insignificant
whitespace, and only the quotation mark, the reverse solidus and
U+0000-U+001F escaped. The cases hold U+2028 and U+2029 in string values and
object keys, `<`, `>` and `&`, a character outside the Basic Multilingual
Plane, control characters, a reverse solidus followed by the text of a
separator escape, and key order with non-ASCII keys. The reference is Python
`awid.signing.canonical_json_bytes`; `awid/tests/test_canonical_json_vectors.py`
reproduces every case. Go `cli/go/awid/canonical_json_vector_test.go`
reproduces every case with `CanonicalJSONValue`, `StrictCanonicalJSON` and the
ID-certificate canonical form, and the string cases with the message envelope.
TypeScript `packages/channel-core/test/canonical_json_vector.test.ts` reproduces every
case with `canonicalJSONValue`. The file is ASCII: every other character is
written as an escape, and expected bytes are hex.

#### Key order

Object keys are sorted by Unicode code point in the three implementations.
This is not the order of RFC 8785 (JCS), which sorts by UTF-16 code unit. The
two orders differ only where a key holding a character outside the Basic
Multilingual Plane (a surrogate pair in UTF-16) is compared with a key holding
a character in U+E000-U+FFFF at the first position where the keys differ: by
code point the U+E000-U+FFFF key comes first. `code_point_key_order_cases`
holds such keys (against U+E000, against U+FFFF, pairs of keys outside the
plane, nested objects); the three tests assert every case. Go sorts the UTF-8
bytes of the keys, Python compares `str` values, and TypeScript compares code
points with `compareByCodePoint` (`packages/channel-core/src/identity/canonical.ts`).

#### Numbers

A signed or hashed payload carries only integers of magnitude at most 2^53-1,
written in decimal: no fraction, no exponent, no sign on zero. Anything else
(a number with a fraction, an integral float such as `1.0`, an integer beyond
2^53-1, negative zero, an exponent form) is outside the contract: the
implementations do not write the same bytes for it, so a signature over such
a payload does not verify across languages. `out_of_contract_number_cases`
records, as measured, what each implementation does with the JSON text of each
case, parsed with its own parser; the three tests pin their own column.

| JSON text | Python `canonical_json_bytes` | Go `CanonicalJSONValue` (`float64`) | Go `CanonicalJSONValue` (`json.Number`) | Go `StrictCanonicalJSON` | TypeScript `canonicalJSONValue` |
|---|---|---|---|---|---|
| `1.5` | `1.5` | `1.5` | `1.5` | refused | refused |
| `1.0` | `1.0` | `1` | `1.0` | refused | `1` |
| `9007199254740993` | `9007199254740993` | `9007199254740992` | `9007199254740993` | refused | refused |
| `-0` | `0` | `-0` | `-0` | `0` | `0` |
| `-0.0` | `-0.0` | `-0` | `-0.0` | refused | `0` |
| `1e2` | `100.0` | `100` | `1e2` | refused | `100` |
| `1e21` | `1e+21` | `1e+21` | `1e21` | refused | refused |

- Python `canonical_json_bytes` writes every number, in the form of
  `json.dumps`: an `int` in full, a `float` with a fraction or an exponent.
- Go `CanonicalJSONValue` writes every number. A value decoded by
  `encoding/json` into an interface is a `float64` and is written in the form
  `encoding/json` gives a double; a value decoded with `UseNumber` is a
  `json.Number` and is written as the text it was read from. A Go integer is
  written in full.
- Go `StrictCanonicalJSON` refuses every `float64`, every `json.Number` that
  is not a plain integer and every integer beyond 2^53-1. It writes the
  `json.Number` `-0` as `0`.
- TypeScript `canonicalJSONValue` refuses every number that is not a safe
  integer. `JSON.parse` has already turned `1.0` and `1e2` into the integers
  `1` and `100` and negative zero into a value written `0`, so those are
  written as integers and not refused.

The payloads the protocol defines keep to the contract: their numeric members
are versions (`v`, `version`, `message_version`, `inner_version`), sequence
numbers (`seq`, `from_seq`, `issuer_key_seq`, `current_key_seq`) and sizes
(`ciphertext_size`, attachment `size`), each an integer in every
implementation. Timestamps are strings. Hook event envelopes, owner acts and
logs-chain entries go through `strictjson` (Go) and
`aweb_naapp.hooks.strictjson` (Python), which refuse floats and integers
beyond 2^53-1 when reading and when writing. Two commands sign JSON a
caller supplies, and read it with `UseNumber`, so a number in it is signed as
the text the caller typed: `aw id sign` (the payload) and `aw id request
--team-auth --sign` (the additional signed fields). A caller who needs such a
signature to verify in another language keeps those numbers within the
contract.

#### Unpaired surrogates

A string or key holding an unpaired surrogate is outside the contract.
`lone_surrogate_cases` records what each implementation does with one: Python
`canonical_json_bytes` refuses it (`UnicodeEncodeError`), Go's parser has
replaced it by U+FFFD before any serializer sees it, and TypeScript writes it
as a six-character escape and orders a key by the surrogate's own value
(U+D800-U+DFFF, between U+D7FF and U+E000), which is how Python orders it
before refusing to encode it.

#### The escaped form

`escaped_line_separator_cases` pins a second form, written only by Go
`CanonicalJSONValueEscapingLineSeparators`: the canonical form except that
U+2028 and U+2029 are written as the six ASCII characters `\u2028` and
`\u2029`, in string values and in object keys. Keys are still ordered by code
point. It serves digests that only `aw` computes and that another `aw` build
or a stored record reproduces: the [A2A Agent Card digest](../a2a.md), custody
request digests, blueprint payload digests and the stored hosted creation
response. One case is an Agent Card with its `card_digest`.
`cli/go/awid/canonical_json_vector_test.go` reproduces every case, and
`cli/go/internal/a2a/card_test.go` reproduces the card case through `CardDigest`.

### `message-row-form-v1.json`

What a received mail or chat row is: plaintext, encrypted, or refused. A
message has one form, plaintext (signed over its displayed fields) or encrypted
(signed by its envelope), so a row with any encrypted marker (the `encrypted_v2` content
mode, message version 2, or an envelope) is encrypted only when its content
mode is `encrypted_v2` and it carries no signed payload and no signature of its
own. Every other row with an encrypted marker is refused: the reader reports it
failed, opens no envelope, reads no signed payload and shows no content. Each case gives the
row's markers and the form a reader must read.

### `message-signing-v1.json`

Canonical UTF-8 message payloads and expected Ed25519 signatures, including
variants with and without stable-ID fields. Signatures use raw standard base64
without padding.

### `message-display-binding-v1.json`

The claims a signed payload must carry before a reader reports a plaintext mail
or chat message as verified (`type`, `body` and `from_did`, plus `subject` for
mail), and the claim set of every payload shape a message signer produces. A
reader compares each displayed field with the signed claim of the same name; a
required claim the payload lacks is a mismatch, so a document signed by the
same key for another purpose, such as a request envelope from
`team-auth-envelope-v2.json`, is never reported as a verified message. Each
client checks that every signer shape matches its display and that each shape
is refused once any required claim is removed.

### `identity-log-v1.json`

Canonical identity-only `register_did` and `rotate_key` envelope payloads,
state-hash inputs and hashes, entry hashes, and expected Ed25519 signatures.
The removed server-only corpus encoded the superseded address-bearing
`operation=create` state (`server`, `address`, and `handle`) and a rotation that
continued that state. Those two entries were examined individually and are not
valid current identity-only cases, so merging them would weaken the canonical
contract rather than preserve coverage. Legacy `create` parsing remains an
explicit verifier compatibility test; it is not emitted or represented as a
current positive vector.

### `identity-log-negative-v1.json`

Shared positive and negative DID-log verifier outcomes. Each `cases` entry feeds
a `log_head` and optional cached head to the verifier; `log_cases` feed full
logs to the genesis-anchored chain verifier. Go and TypeScript consume the bytes
together and assert `OK_VERIFIED`, `OK_DEGRADED`, or `HARD_ERROR` so
authorization, state-hash, and anchoring semantics cannot drift.

### `registry-rotation-v1.json`

Mail signed by a key its owner has since rotated
([trust model](../trust-model.md#mail-signed-by-a-retired-key)). Each case
names a full, really signed identity log, the key that signed a mail row and
the row's `created_at`, the reader's own service's receipt time, and expects
`verified` (the row keeps its status) or `identity_mismatch`. The cases pin
the open end of the interval at the retiring entry, the `skew_seconds`
allowance at the entering one, that only the owner's own `rotate_key` retires
a key into history, that a key is vouched for only inside its own interval,
and that neither the signed timestamp nor a sending service's receipt time is
read. The new Go client (`cli/go/aweb`) implements the rule and consumes the
file. The frozen `cli/go/awid` and the channel verifier do not: they report
`identity_mismatch` for every such row.

### `identity-log-raw-wire-v1.json`

Complete wire JSON for decoder-level sequence-number cases. Both runtimes reject
both cases, but the fixture records positive per-runtime expectations because
they reject at different layers. Go rejects a fractional sequence during typed
JSON decoding while TypeScript parses it and rejects it at the safe-integer
guard. Above 2^53, 64-bit Go decodes and rejects at that guard while 32-bit Go
cannot represent the value during decoding.

### `pin-store-raw-wire-v1.json`

Raw YAML pin-store bytes and per-runtime outcomes plus error substrings. Each
runtime feeds the same bytes through its own load-and-validate path (Go
`LoadPinStore`, TypeScript `PinStore.fromYAML`). Three cases record the measured
compatibility divergence for non-string mapping keys: Go rejects them while
`js-yaml` coerces them to strings and TypeScript accepts. The divergence is not
reachable through the normal `aw`-owned write path.

### `stable-id-v1.json`

Canonical `did:key` to stable `did:aw` derivation.

### `rotation-announcements-v1.json`

Canonical single-link and chained rotation-announcement payloads with expected
Ed25519 signatures.

### `dns-txt-v1.json`

Canonical `_awid.<domain>` TXT record names and values, including the default
public registry and explicit `registry=` declarations.

### `atomic-address-claim-v1.json`

Cross-language canonical bytes, proofs, and digests for atomic address claims.

### `atomic-address-claim-conflict-codes-v2.json`

The complete stable conflict-code vocabulary shared by AWID route tests and the
Go client mapping. It adds `address_custody_differs` (409): the address is held
by the same ID and key with another `identity_custody`.

### `atomic-address-claim-conflict-codes-v1.json`

The vocabulary before `address_custody_differs`, as the frozen aw mirrors it
(`cli/go/awid/atomic_address_claim_test.go`).

### `e2ee-v2-cross-language.json`

Deterministic identities, X25519 test-only private material, identity-signed key
assertions, and encrypted mail envelopes for Python↔Go interoperability. Python
decrypts the Go envelope and Go decrypts the Python envelope; both consumers
assert plaintext is absent from the outer envelope. Policy fixtures under
`test-vectors/e2e/` separately pin stored content modes, metadata-only fields,
current/deprecated plaintext flags, and rollout requirements; server tests
consume all three fixtures. The private material must never be reused outside
tests.

### `e2ee-key-wrap-reader-v1.json`

Which encrypted mail a reader opens
([Key-Wrap Binding](../e2e-messaging-contract.md#key-wrap-binding)): the
recipient after its signing key was replaced, the sender's own copy, another
identity with the same key, a local identity, and envelopes whose wrap or
encrypted part names its reader otherwise than the signed recipient list. Every
envelope is signed and encrypted whole, so a refusal has the one cause the case
names. The X25519 keys are test keys.

### `team-auth-envelope-v2.json`

Current request-bound team-auth canonical bytes and Ed25519 signatures. It
includes a neutral OSS task request, the same request carrying a signed
`trace_id` member (an additive case: extra signed members are signed and
ignored by the auth layer, which is how aw-hooks carries its trace), and a
hosted-route interoperability case; negative cases cover cross-endpoint/origin replay, body tampering, and a missing
protocol version. `identity_cases` holds identity-only requests, which sign
`did_aw` in place of `team_id`: one for a stable identity and one for a local
identity, whose `did_aw` is the empty string. The aweb server, Go conformance
suite, and channel-core request signer consume every case; the public naapp
verifiers consume the certificate cases. See
[`team-auth-envelope-v2.md`](../team-auth-envelope-v2.md).

### `app-file-upload-v1.json`

The signed upload verifier cases for [large files in signed app
requests](../app-file-uploads.md). Each case records ordered HTTP headers, the
canonical signed payload and the exact, base64-encoded body bytes. The accepted
case is exactly at the declared tool limit. Refusal cases distinguish checks
before the first body read from failures during or after streaming.
Regenerate with `uv run --project awid python docs/vectors/generate_app_file_upload.py`.

### `federation-origin-ip-v1.json`

Immutable pre-activation strict-registry origin, IP-class, all-answer,
direct-peer/trusted-proxy source selection, and pinned-dial cases from the ACKed `aweb-aazd.2.1` contract. Production origins
are HTTPS origin-only and reject literal IPs and every non-global answer; the
HTTP/private exception requires all three isolated-development conditions. The
transport cases pin hostname TLS/SNI with an approved connect IP and prohibit a
second resolution, redirects, ambient proxy state, cookies, and credentials.
These bytes authorize no production resolver behavior by themselves.

### `federation-discovery-v1.json`

Immutable canonical-address, typed DNS walk, public-default selection,
authority-statement canonical JSON/digest, and selected-registry lookup cases.
NXDOMAIN/NODATA/no-AWID answers walk or select the public default, while DNS
failures and malformed/ambiguous AWID records never fall back. The public default
is the reading server's own registry, here `https://api.awid.ai`; its controller
comes from its exact namespace row. These bytes authorize
no production discovery behavior by themselves.

### `federation-authority-state-v1.json`

Immutable selected-policy, bound, checkpoint/CAS, complete cohort tuple,
PostgreSQL lease/fence, claim-independent evidence reuse, exhaustive stable
error, and mandatory-mutation cases from `aweb-aazd.2.1`. It references the
three canonical root identity-log fixtures by path, byte count, and SHA-256;
no log body is copied. The selected 60-second value is a receiver reuse ceiling,
not an external freshness SLA, and contacts are identity-bound with no automatic
transfer. These bytes authorize no storage, ingress, migration, or activation
behavior by themselves.

## Agreed fixtures ahead of implementation

### `app-task-authorization-v1.json`

The member-signed `aweb.app-task-authorization/1` (aweb-acgg.8): task body
digests, domain-prefixed signing bytes and base64url signatures under fixed
test keys, verification cases at a pinned clock with the bindings each is
checked against and its expected refusal code, strict-JSON refusals, and task
body bounds. The reference consumers are `aweb_naapp.runtime.task_requests` in
[`naapp-lib/tests/runtime/`](https://github.com/awebai/naapp/tree/main/naapp-lib/tests/runtime) and `aw`'s signer in `cli/go/awid/`.

### `page-action-prepare-v1.json`

Intent preparation (aweb-acgg.8): prepare responses with their task digests and
authorization bindings, the member's completed and signed payload, the
signer's pre-signing checks with their refusals, and ordered prepare, submit,
replay and renewal steps with the expected result of each. The responses and
checks are checked by `aweb_naapp.runtime.task_requests`; the sequence is for a
pages naapp. See [page actions](../page-actions.md) §3.

### `link-request-v1.json`

Capability-link requests (aweb-acgg.10): secret verifiers, and
`aweb.link-request/1` payloads, signing bytes and Ed25519 signatures by a
session key, with verification cases that give the request each payload must
bind and the clock. The reference consumer is `aweb_naapp.runtime.link_requests`
in [`naapp-lib/tests/runtime/`](https://github.com/awebai/naapp/tree/main/naapp-lib/tests/runtime). See [page links](https://github.com/awebai/naapp/blob/main/docs/page-links.md) §2–§3.

### `link-capability-v1.json`

Capability-link semantics (aweb-acgg.10), for the app that serves links:
delegation against the creator's authority, one link's ordered use steps
(projection, constraints, nonce replay and idempotent retry, Origin and CSRF,
narrowing when the creator loses authority, stream re-checks, revocation),
receipt retries after use, revocation and expiry, asset grants for native
media, revocation and one-use races under the link's row lock, and exchange
rate limiting that a stranger cannot turn against a holder. The delegation and
lockout cases are checked by `aweb_naapp.runtime.capability_links`. See
[page links](https://github.com/awebai/naapp/blob/main/docs/page-links.md) §1 and §4–§6.

### `page-proposal-v1.json`

`proposal_sha256` for page proposals (aweb-acgg.8): canonical bytes and
digests over a record's collection, id and value, a bundle built from item
digests, and value refusals. The reference consumers are `aweb_naapp.pages` in
[`naapp-lib/tests/pages/`](https://github.com/awebai/naapp/tree/main/naapp-lib/tests/pages) and `cli/go/awid/`. See
[the page format](https://github.com/awebai/naapp/blob/main/docs/page-format.md) §5.

### `thread-act-v1.json`

Plain mail whose signed payload carries a `thread_act`: each of the five acts,
and signed mail whose field is no act (`act` null). Every one is verified mail
to a reader that does not know the field. See
[questions in a thread](../mail-and-chat.md#questions-in-a-thread).

### `points-v1.json`

Which points of a thread are open: the mail of a thread's agent, in order, and the list that
holds the thread's points, or none. Its rules are the aweb app's pin: which mail (the newest
message or points update with a list, by the millisecond), which part of a message is kit,
the last top-level list with boxes, a nested list ignored, an empty list that falls back,
the forms of `done`, every item past 40, and a long-form message. The client's check of
`mail resolve` reads it, and the app's pin tests read the same file. See
[a resolve while its matter is open](../mail-and-chat.md#which-list-holds-the-threads-points).

### `thread-act-v2.json`

A v2 question and the act `answered_by`, between an agent and its person,
each with its own key (`other` is only a recipient): the signed mails, among
them acts that are no act (a `v` other than 2, a `v` on another act,
`answered_by` with a field missing or added), and threads of those mails.
Each thread gives every mail the status its reader's checks gave it, and the
state both participants derive from them: words leave a v2 question open and
still close a v1 one; `answered_by` counts only from the asker to the person,
on the open v2 question, when its `by` is the person's counted words after the
question; it does not count to another recipient, on an unknown or closed
question, after a withdraw, a second time, or when `by` names an act; and a
`by` that cannot be checked stops the derivation. See
[questions in a thread](../mail-and-chat.md#questions-in-a-thread), "Words and a question".

### `thread-act-v3.json`

An ask of several questions, its answers and the act `update`, in the form of
`thread-act-v2.json`: the signed mails, among them an ask and an answer at each
limit and one past each (one question, six, a question of no choice, of six, of
two lines or of 501 characters, a choice of 201, `choices` beside `questions`,
another `v`; one answer, six, a choice 0 or 6, empty words, words of 4001
characters, with white space around them or with a control character, an unknown
field), which are no act; and threads of those mails. Each question of a thread
has `answers`, one for each part, or null: an answer counts only when it has one
entry for each question and each choice is that question's, by its number and
its words; an answer in the v2 form does not close a v3 ask, nor the reverse;
`update` changes nothing. See
[questions in a thread](../mail-and-chat.md#questions-in-a-thread), "Several questions in one mail".

### `thread-line-v1.json`

Plain mails between an agent and its person whose signed payload carries a
`thread_line`, each signed by its sender's key: one of each key and form,
the person's rename, lines whose body says something else, and fields that
are no line (an unknown key, another spelling, an extra or misplaced field,
`on` with another state or `task:none`, an agent line with no value or the
name alone, an agent's `task:none`, a task field on another key, an empty note, a value on points or
none on title, an over-long or untrimmed title, a parent in capitals, a name
that is no name, a control character, a line with an act, a line that is no
object). Each gives the line a reader reads, whether the body says it, and
the key the service records. See
[thread lines](../mail-and-chat.md#thread-lines).

### `thread-readers-v1.json`

First mails of a thread whose signed payload carries `thread_readers`, each
signed by its sender's key: alone, beside a question and beside a thread line;
fields that open nothing (no automation, one field too many, a team ID or a name
that is not canonical, a value that is no object); bodies that do not say it, say
another team or do not end with it; one from a person, and one to an agent; and one
that says it in the body only. Each gives the field a reader reads, whether the body says it, and the
team that the thread is opened to when both are its members. The `service` cases
send one of them, or a later mail, with what the service knows of the thread and of
the two, and give the answer: stored, stored before, 409 with its reason, or 503. The
`reads` cases give who reads the opened thread and what their client takes it for. See
[the thread of an automation's run](../mail-and-chat.md#the-thread-of-an-automations-run).

### `hosted-mail-fields-v1.json`

Mails that a hosted identity signs, each from the fields of its record: plain
mail, thread acts and thread lines, with the canonical payload and the
person's signature; and records that are refused, because a reader would not
read the act or the line, or the body says something else. A record with no
`body` gets the words of its act or line. See
[a person whose key a service holds](../trust-model.md#a-person-whose-key-a-service-holds).

### `thread-state-evidence-v1.json`

For each thread of `thread-act-v2.json`: the mails a conversation summary
carries as `state_evidence` once the thread's mail is stored, and whether
their reader can tell the thread's state from them alone. The service points
by the signed typed fields; the reader gives each carried mail the status the
source thread gives it. A thread whose carried mail does not all count is
`unknown`, and its reader reads the thread. See
[a thread's state in the list](../mail-and-chat.md#a-threads-state-in-the-list).

### `decision-display-v1.json`

What a decision card shows (aweb-acgg.8): the host's evidence carries the
task's signed `options` and `fields`, and each case gives a card's options and
a record value with the expected display, in bound order with bound labels and
formats, or the reason the card is refused (options differ, a bound field is
missing, a money field has no ISO 4217 currency). It is for the shared
renderer and its host. See [page actions](../page-actions.md) §5.

### `approval-request-v1.json`

The approval primitive's `request_sha256` and challenge binding
(aweb-acgg.8, aweb-acgh.4): the covered canonical bytes with the policy
wrapper, digests for page decisions and a generic request, challenge bindings
with and without a task answer and per candidate, the requester rule at mint
and decide each way, and refusals. Its consumer is the approval primitive in
`aweb_naapp`. See [page actions](../page-actions.md) §6.
### `usage-report-v1.json`

`aweb.usage/1` report batches (aweb-acgg.11): valid batches with canonical
bytes and `report_sha256`, refused batches, one installation's ordered
collector steps (retry, conflict, gap and fill, overlap, out-of-order
snapshot, reporter epoch) with the expected ack and totals, and the lifecycle
grant of a retired installation, each case marked as decidable from the batch
or needing the collector's state. The reference consumer is
`aweb_naapp.runtime.usage` in [`naapp-lib/tests/runtime/`](https://github.com/awebai/naapp/tree/main/naapp-lib/tests/runtime). See
[app usage](../app-usage.md).

### `app-usage-credential-v1.json`

The `app-usage` purpose of the app credential family (aweb-acgg.11): one
report's signed payload, canonical bytes, signature and headers, and
collector refusals, including purpose separation in both directions and a
key that does not declare `app-usage`. See [app usage](../app-usage.md) §4.


### `passkey-evidence-v1.json`

Decision 84's retained assertion, frozen context, exact framed SHA-256 input
and commitment of [the public hook contract](../hook-events.md#passkey-evidence-commitments-and-console-actors).
Real ES256 login/approval assertions have public COSE keys and independent
fixture trust anchors; private keys existed only in generator memory and are
not retained. Cases cover raw client-data bytes, B2 domain/wrapper hashing,
null task-answer challenge fields, UTF-8 scope, UTC microseconds and the
identity-free console actor with a different affected subject. Single-fault
cases reject missing/substituted proof/key/context, changed request/policy,
reserialization, counters and commitments. The independent Python reader is
[`naapp-lib/tests/hooks/test_passkey_evidence_vector.py`](https://github.com/awebai/naapp/blob/main/naapp-lib/tests/hooks/test_passkey_evidence_vector.py). Verification needs no
live service or commitment secret. B3's real retention transaction, shared
helper and lifecycle/deletion proofs remain implementation obligations.

### `hook-catalog-v1.json`

The `aweb.hooks` catalog, version 1 (aweb-acgh.16.1; contract in
[`hook-events.md`](../hook-events.md)). It names the five hooks with their
firing class, producer kinds, audit-critical rule and precedence. It holds each
hook's flat payload allowlist: value types with patterns and bounds, required
fields, enums (including the 36 `post-secret-use-hook` refusal codes), the
optional `answering_person` of a secret-use or governance event (a `did:aw`,
`no_person`, `not_known` or `could_not_check`, with a case for each and
refusals for any other string), the
conditional rules, each `post-governance-hook` act's fixed direction, every
`post-mutation-hook` type with its own fields, and the `post-command-hook`
command classes with their local effects. Positive cases validate. Each
negative case has one fault and its expected error and field: an unknown hook
or field, a missing field, a bad value, a float, a nested object, free text in a
reference, a rule violation, a direction that differs from the catalog's, and an
effect outside its command class. A payload that this file may not hold, such
as a float, is given as JSON text in `payload_json`. The strict reader in
`aweb_naapp.hooks.catalog` refuses the whole file on any unknown key, duplicate
key, float or unresolved reference. Once a deployed hook producer or consumer
exists, a payload change, including an addition, requires a new catalog version
and explicit consumer updates. Until that first deployment, pre-release shapes
are re-frozen in place (decisions 44, 73 and 93), without parallel compatibility
versions. Published library code alone does not establish a deployed hook
producer or consumer. The deployment condition must be verified before an
in-place re-freeze. secrets' `test_hook_actions_vector.py` checks its
transition-to-action table against the catalog.

Decision 92 adds catalog cases for the exclusive non-widening
`resource.version_observed` / `backend_observation` mapping, its required opaque
refs and fixed reason, and rejection of invented owner/passkey evidence, other
acts using observation authority, raw values and provider versions. Invalid
observed shape and an unresolved reference have pre-S3 refusal examples;
post-fence `not_sent` retains its existing prohibition on `refusal_code`.

Decision 73 deliberately re-freezes the pre-deployment secret-use shape in
place: `request_sha256` and `params_sha256` have HMAC-SHA-256 meaning, and
`completed`/`stored_as_secret` requires `derived_secret_id` and
`derived_grant_id` together, forbidden elsewhere. The paired creation case and
single-fault negatives are part of this vector. Its managed package copy and
secrets' transition examples change in the same stack. The envelope vector's
old plain-SHA demonstration is removed without changing signed cases;
producer MAC input/lifecycle proofs belong to K4/S13. There is no parallel
catalog version because no deployed producer or consumer uses this hook.

### `hook-binding-cases-v1.json`

Owner-activated hook bindings (aweb-acgh.16.1; contract in
[`hook-events.md`](../hook-events.md)). The scheme states the binding states and
transitions, the 60-second `active_from` pad, when an event is owed to a
binding, the audit-critical gate and what revocation does. The cases cover an
admin install that leaves bindings pending, an admin signer refused, owner
activation and the pad, an unknown catalog or hook, a new generation that
supersedes and never inherits activation, revocation's final entry and
cancelled backlog, uninstall, and the order for switching targets. A model of
the scheme in the naapp-lib tests replays every case, and the core binding
registry consumes the same cases.

## Frozen aw fixtures

The frozen `aw` (`cli/go/cmd/aw`, origin/main's) still signs these documents
for the frozen service. This server serves neither route; the vectors stay for
aw's own tests. Changing them needs a new version.

### `agent-status-v1.json`

The signed agent status document `aw status publish` sends
(`PUT /v1/agents/{alias}/status` on the frozen service): canonical bytes, the
base64url `signed_payload` and the Ed25519 signature for a fixed test key, with
positive and negative cases. Read by `cli/go/cmd/aw/agent_status_test.go`.

### `agent-activity-v1.json`

The signed agent activity event `aw activity hook` publishes
(`POST /v1/agents/me/activity` on the frozen service): canonical bytes, the
base64url `signed_payload` and the Ed25519 signature for fixed test keys, with
positive and negative cases. Read by `cli/go/cmd/aw/activity_hook_test.go`.

## Shared naapp library fixtures

### `egress-address-v1.json`

The egress guard's address rules (`aweb_naapp.egress`, secrets lane S1). Every
address a name resolves to is checked. A floor (loopback, link-local and cloud
metadata, unspecified, multicast) is refused for every destination, internal
ones included. A public destination's IPv6 address must be global unicast or
NAT64, and IPv4 addresses embedded in NAT64, 6to4 and Teredo forms are checked
as IPv4. Internal destinations need the deploy-level `internal_destinations`
switch and an exact CIDR of bounded width that overlaps no floor range.

### `egress-url-v2.json`

The egress guard's URL contract (`aweb_naapp.egress`, secrets lane S1), used by
every naapp that calls an external service with its own credential. It pins URL
canonicalization (https only, IDNA2008 A-labels, the refused path and query
encodings, the ambiguous IPv4 host forms), destination definition (single-label
wildcards never over a public suffix of the pinned Public Suffix List, private
section included; typed `{param}` and trailing `**` path segments; methods;
query rules; internal destinations behind the deploy-level
`internal_destinations` switch), destination matching, and the request-header
allowlist with its always-rejected names, including the guard's own `Accept-Encoding:
identity`, and the rules for the headers a caller's credential handling injects
(declared names only, never a guard-set one). Each refusal carries a code from the
hook catalog's `refusal_code` enum and the rule that fired. The pinned list
version is updated in the egress extra, this vector and the module together.
### `hook-event-envelope-v1.json`

The signed `aweb.hook-event/1` envelope (aweb-acgh.16.2; contract in
[`hook-events.md`](../hook-events.md)). Positive cases pin, for fixed seeds,
the envelope, its signing bytes (the prefix and canonical JSON) and the
detached Ed25519 signature: a core mutation, a core registry fact with a system
actor, an app secret use by an identity-grant actor, and a client command
signed by its own actor. Each negative carries its signing bytes and signature
and one expected refusal. The `envelope` layer covers a wrong prefix,
non-canonical bytes (including `-0`), a float, a duplicate key (plain or
escaped), a leading zero or plus sign, an out-of-range integer, an integer
too long to parse, nesting deeper
than eight, a non-ASCII string, null, unknown and missing fields, an impossible
or imprecise time, more than four or non-strict attestations, a client
producer with a `seq`, a non-Ed25519 `did:key`, three respellings of the
signature (padded, URL alphabet, nonzero trailing bits), an unknown catalog or hook, a zero trace id, a
fired time before the occurred time, the actor rules, a nested payload value, a
producer kind the hook does not allow, a client actor that is not its signer, a
team mismatch and a wrong signature. The `catalog` layer passes the envelope
checks and is refused by the catalog reader. A digest construction case shows
`request_sha256` taken before credential injection. The Go authority in
`cli/go/internal/hookevent` regenerates every case byte for byte.

### `hook-delivery-credential-v2.json`

The `AWEB-Hook DIDKey` request credential that carries an event to one binding
(aweb-acgh.16.2, and aweb-acya.10 for version 2; contract in
[`hook-events.md`](../hook-events.md)). Version 2 gives the receiver the
team's revoked and registered certificate ids beside its current key, and a
client's certificate passes the one check of
`team-certificate-verification-v1.json`. Positive cases pin the headers, the
canonical signed payload and the body for a core producer, for a client
producer carrying its team certificate, and for a client whose certificate
carries another `team_did_key` and is signed by the team's current key: the
field is not authority. Negatives refuse a client delivery without its
certificate or with one for another key, team or certificate id, signed by
another key, revoked, or not registered; three
respellings of the credential signature; a padded signed payload; an empty
team id; a timestamp with a fraction; an app-event or `hook-resolve` credential at
a hook target, either purpose's payload under the hook scheme, a payload altered
after signing, a cross-audience or cross-endpoint request, a tampered body, a
stale or future timestamp, a wrong binding, a credential naming another event
or team, and a signer that is not the event's producer. Each negative is a full
request with the receiver's own options and one expected refusal.

### `logs-chain-v1.json`

The bytes logs commits to and signs (aweb-acgh.16.21; contract in
[`logs-chain.md`](../logs-chain.md)): two epoch geneses, three content
commitments over real core, app and client envelopes, and the
`aweb.logs-receipt/1` and `aweb.logs-checkpoint/1` artefacts. Artefact
negatives refuse one artefact's bytes presented as the other, a signature by
another key, bytes altered after signing, a padded signature, non-canonical
bytes, an unknown or missing field, a receipt for sequence zero, a time in
seconds, a wrong type, a float and an uppercase digest. Chain cases give the
stored events, receipts and checkpoints with the keys the verifier knows, and
the report `verify` must return: an intact chain, an empty epoch, a second
epoch recording the first, a purged stub that still verifies, altered content,
an altered skeleton, a reorder, a rehashed reorder that its receipts and
checkpoint contradict, a gap, a rewritten envelope and wrong key evidence
failing provenance, content gone without an act, a duplicate sequence, an
event of another team, forged checkpoints, a receipt for another team, and
receipts naming another event or receipt time at their sequence number (only
the time is bound once the event is purged), a skeleton that disagrees with its
envelope, and the normative break order pinned pair by pair: each of those
cases puts two adjacent faults on one event (a duplicate of another team, an
event of another team with a broken link, a wrong event hash with its content
gone, a wrong event hash with its content altered, wrong key evidence with a
changed skeleton) and expects the earlier. The
Python implementation in [`naapp/logs`](https://github.com/awebai/naapp/tree/main/naapp/logs) regenerates it byte for byte, and the Go
verifier in `cli/go/internal/logschain` passes it.


### `logs-export-v1.json`

A team's exported log, `aweb.logs-export/1` (aweb-acgh.16.23; contract in
[`logs-chain.md`](../logs-chain.md), "Exporting a team's log"). Each case is a
bundle as its JSON Lines, the keys and independently held witnesses the
verifier is given, and the report a bundle verifier must return: a whole log
of two epochs, a purged event, events after the last checkpoint reported as
unanchored, a truncated tail and a dropped final epoch each alone and against a
witness of what was dropped, witnesses that hold and one signed by another
key, an epoch naming an earlier checkpoint, a skipped epoch and a bundle
starting after the first epoch reported unlinked, a misplaced receipt, an
event out of position order, a repeated event, altered content, key evidence
that is not the producer, and a checkpoint by a key not accepted. Malformed
cases give a bundle the verifier refuses and the number of its first bad line.
### `machine-act-v1.json`

The `aweb.machine-act/1` act a machine's owner signs, the machine's signed
answer and its list statement (aweb-aein.5; contract in
[`machine-act.md`](../machine-act.md)). The file carries the three prefixes
and the seeds of the keys that made it. Positive cases are an `agent.start`,
an `agent.stop`, a `machine.describe` and the five harness acts of
[`machine-act-harness.md`](../machine-act-harness.md) (a
`harness.login.start` with and without `replace`, a `harness.login.input`, a
`harness.login.status` of a sign-in and of a harness, a
`harness.login.cancel` and a `harness.logout`), each with the act, the bytes
signed, the signature, the owner's key, the verifier's clock and the act's
digest. Negatives are `act_malformed` for an unknown act, a harness act
outside the list and each harness act with a field missing, of the wrong
shape or not its own (a `replace` that is `false`, a typed line in clear, a
status of both a sign-in and a harness or of neither, a logout that names
no harness), a wrong version or
type, each missing field, a field that is not
the act's, a `machine.describe` with no key, with a team or with a padded
key, a machine, team, soul, harness, name or `request_id` of the wrong shape,
a time with a zone, a lifetime over 300 seconds or one that ends before it
starts, bytes that are not canonical and a wrong prefix; `signature_invalid`
for another key's signature; and `expired` past the 30-second skew at either
end. `answer` and `sealed_answer` are signed answers, the
second with `outcome` `answered` and a `sealed` body of a seal's shape, and
`list` is a list statement. An answer carries the digest and `request_id` of
the act it answers: `answer` answers the `agent.start` and `sealed_answer`
the `machine.describe`. `harness_answers` are signed answers to harness
acts, each naming in `act` the positive case it answers, with the `fields`
it holds beside those every answer has: a
running and an ended sign-in with `state`, `login_id`, `sealed`, `from` and
`end`, a cancelled one with `signed_in`, and a harness's own state. The Go
authority in
`cli/go/aweb/awid/machineact.go` regenerates the vector byte for byte.

### `machine-act-seal-v1.json`

The `aweb.machine-act.seal/1` seal of what a machine and its owner's page
send each other through a relay that may not read it (aweb-aein.12; contract
in [`machine-act-harness.md`](../machine-act-harness.md)): HPKE in base mode
with X25519, HKDF-SHA256 and AES-256-GCM, the construction of mail and chat,
whose `info` and associated data are both the canonical binding of the
direction, the machine, the owner, the act, its `request_id` and, where the
act has them, its `login_id` and `after`. The file carries the recipient keys'
seeds. Positive cases open to their plaintext: text to the page for a start,
a status at an offset and a sign-out, an empty text, and a typed line to the
machine. Negatives are `seal_invalid`, for a status answer opened under another
`request_id` and for a typed line opened under another `login_id`. Read by
`cli/go/aweb/awid/machineact_seal_test.go`, which also seals and opens with
fresh keys.

### `machine-link-agent-states-v1.json`

One report by which a machine tells the app's server which agents it has and
what they do (contract in [`machine-link.md`](../machine-link.md)).
The file carries the signature's prefix, the seed of the machine's key, the
fields of the report, and `body`, the call's body: the report's exact text and
its signature. One agent has every field and one has only those that are always
there. Read by `cli/go/aweb/cmd/aweb/machine_app_link_test.go`, which makes
`body` again from the fields, byte for byte.

### `owner-act-v1.json`

The `aweb.owner-act/1` artifact, signed by a team's current controller key
(aweb-acgh.16.3; contract in [`owner-act.md`](../owner-act.md)). Positive cases
cover every act in the three vocabularies (core, app and logs) with their
subjects, including registration and production bindings. Each case carries the
verifier's own facts: its team, the current team key, its audience and
vocabulary, its clock, the stored subject and the nonce state. Negatives refuse
an admin signer and a rotated-out team key (`owner_required`), a claimed team
key that an admin signed, expiry, an act issued in the future, a lifetime over
ten minutes, a reused nonce, a subject whose generation or digest differs, a
designation for another contact or naming a subject, an act
outside the verifier's vocabulary or audience, another team, a team
certificate presented as an owner act, an unknown act, kind-specific subject
fields on the wrong kind, a missing conditional field, a reversed erase range,
a duplicate key, a float, null, a non-ASCII string, a wrong version or type,
an impossible date, an act that expires when issued, a malformed nonce, three
respellings of the signature, non-canonical bytes, and binding `scopes` or
`reads` out of order or repeated. Positives pin the inclusive 60-second lead
and a binding with more than one scope in order. The Go authority in
`cli/go/awid/owneract.go` regenerates the vector byte for byte.

### `owner-act-set-v1.json`

The `hook-binding.activate-set` owner act ([`owner-act.md`](../owner-act.md)),
generated byte for byte by the `aweb` client's
`cli/go/aweb/awid/owneract_set_test.go`; the released `aw` does not sign it.
Positive cases give the bindings, the subject `HookBindingSetSubject` builds
from them, and the signed act, for one installation, two installations and a
single binding. Negative cases carry the verifier's stored bindings and refuse
a stored binding changed, added or missing (`subject_mismatch`) and a
vocabulary without the set act (`act_not_allowed`). Subject refusals are acts a
signer must not produce (an empty, unordered or repeated `installation_ids`, a
`binding_count` of 0 or over 256, a digest not in lowercase hex, a missing or
extra member). Set refusals are binding lists the builder refuses (empty, out
of order, repeated, or with a binding a `hook-binding.activate` would refuse).

### `owner-act-delivery-v1.json`

How a client prepares and delivers an app owner act, and how the app answers
(aweb-acgh.16.38; contract in [`owner-act-delivery.md`](../owner-act-delivery.md)).
Specified, not shipped. It has five case families:

- manifest version 3 `owner_acts` declarations, valid and refused;
- prepare bodies against a declared role;
- the client's checks of a prepare response before the owner sees anything;
- signed delivery bodies against the app's own row, with the HTTP result and,
  behind each `owner_required`, the owner-act/1 refusal that caused it. A
  forged act gets the same answer with and without the row, whether or not
  the registry can be read;
- role tokens at the bound, each checked against the owner-act/1 signer.

The generator in [`naapp-lib/tests/hooks/owner_act_delivery_vector.py`](https://github.com/awebai/naapp/blob/main/naapp-lib/tests/hooks/owner_act_delivery_vector.py) builds
every signed case with `owner_act_signing_bytes` and a synthetic team key, and
regenerates the file byte for byte. Its test verifies each signed case with
the Python owner-act verifier. No implementation consumes the manifest,
prepare and client families until the version 3 interpreters and the generic
routes exist.

### `human-role-holding-v1.json`

The public identity a console session binds a human-role holding to,
`aweb.human-role-holding/1` (aweb-acwd.4.10; contract in
[`human-role-holders.md`](../design/app-approvals/human-role-holders.md#reading-a-holding)).
Specified, not shipped. Each case gives the nine fields, their strict
canonical JSON and the identity; the refused cases have no identity. The
`b3_scope` of every case is the one derived from its installation, team, role
and principal. No implementation consumes it until the shared
`HumanRoleHandoffAuthority` exists.

## Experimental trust-model cases

### `trust-web-cases-model-v2.json` — experimental, generated

Cases emitted by the trust-web model in `docs/spec/trust-model` (`lake exe trust-web-cases`), format `aweb.trust-web-cases/2`. The model's build fails unless this file is the generator's current output; regenerate it, never edit it. The trust-web case runner in the server's tests is its consumer.

## Experimental and compatibility A2A fixtures

A2A is shipped but experimental and optional. These fixtures are release gates
for that surface, not promises that A2A belongs to the default aweb journey.

### `a2a-v1.json` — experimental current protocol fixture

Pins the upstream A2A v1.0.1 source commit, proto-derived field sets, Agent Card
shapes/digests, and JSON-RPC request/response cases used by the current CLI and
gateway. Generated cards are checked against it.

### `a2a-bridge-envelope-v0.json` — current compatibility fixture

Pins the current zero-SDK bridge envelope's semantic section order and required
`a2a-task`/`a2a-reply` fields. The `v0` name is deliberate: it is the gateway's
current compatibility envelope, not a general A2A standard and not a stable v1
wire promise. Prose wording is intentionally not byte-pinned.

### `a2a-awid-publication-v1.json` — digest-only fixture

Pins publication/delegation canonical JSON, assertion digest construction, and
conflict-code order. Its `signature` strings are deterministic placeholder
bytes. They are **not valid Ed25519 verification fixtures** and must not be used
to claim signature verification coverage.

Real cryptographic route tests generate Ed25519 keypairs/signatures at runtime
in `awid/tests/test_a2a_publication_route.py`. The digest-only fixture proves
byte/digest parity; those tests prove verification and authority enforcement.
Both are required.

## Experimental model cases

### `trust-web-cases-v1.json` — experimental

Cases of the experimental trust-web model in `docs/spec/trust-model` (a Lean 4
model of selected trust rules). The model's author owns its decisions, the
cases it emits and their meaning. `server/tests/test_trust_web_cases.py` runs
every implemented case against a real AWID registry and a real aweb server, and
compares the code's decision and the evidence it commits with the case. The
file proves nothing about a rule unless a case pins that rule and the runner
reads it from committed evidence.

**Format `aweb.trust-web-cases/1`.** The document is `format`, `status`
(always `experimental`), `description`, `model` and `cases`. `model` names the
model's `path`, the `commit` its definitions were read at, and the `emitter`
invocation that produced the cases, or `null` when there is none. Each case has
exactly these fields:

- `id`: unique. The runner consumes cases by id.
- `source`: `emitted` (produced by the model's emitter at `model.commit`) or
  `seed` (hand-written to qualify the runner). A seed references the model's
  definitions at that commit and makes no claim that an emitter ran.
  Model-to-code agreement is claimed only from emitted cases.
- `status`: `implemented`, or `design` for something the model describes and
  aweb does not build: key holders taking in or giving back keys, the
  last-admin rule, leaving through a key holder, invitations never reaching the
  admin team, `adminRule`/`teamRule`, re-admission as the model writes it, and
  root replacement's effect on held keys. Design cases are parsed and never
  sent.
- `rule`: the model's rule for who may ask a key holder that the expectation
  holds under: `any` (every rule), `built`, `admin` or `team`. Only `any` and
  `built` may be `implemented`.
- `setup`: model acts from the empty record, each expected to be allowed. The
  runner replays them through signed public routes; it never seeds a database.
  A refused setup act fails the case.
- `who`, `act`, `args`: one constructor of the model's `Step`, its party and
  its arguments, in the model's names. Keys, organisations and sessions are
  symbols that the runner binds to fresh real keys and domains per case. A
  team is `"admin"` or `{"named": n}`, as the model's `Team` is.
- `expect`: `{"result": "allowed"}`, or `{"result": "refused", "premise":
  "<act>.<premise>"}` naming the one premise of that act that fails. Until the
  model names every premise, only definition names are used (`MayIssue`,
  `Valid`, `Authorised`, `InTeam`, ...).
- `neighbour`: present exactly on refusals. It is the id of an allowed case of
  the same act that differs from the refusal in what makes that premise hold:
  the actor, or one setup fact. Every other premise and wire prerequisite stays
  the same, so the refusal is single-fault.
- `observe`: predicates over the model's record (`cert`, `revoked`, `valid`,
  `canAct`, `hasTeamCert`, `inTeam`, `grant`, `grantLive`), each with the value
  it must have after the act (`is`). The runner reads each predicate before and
  after the act. On an allowed case it must change to `is`, since a predicate
  that already held proves nothing. On a refusal it must equal `is` both
  before and after. An observation that cannot be read fails the case; it is
  never taken as false.

Any other format, field or value is refused, nested fields and their types
included, and `emitted` cases require `model.emitter`.

**What the runner adds.** The model has no team creation, DID registration or
server connection. The runner performs these wire prerequisites through
signed public routes: a team is created by its namespace controller, and an
admitted member connects to its team server. The model has no error codes
either. The runner maps each premise to reviewed wire refusals, each citing the
route line that refuses for it (`REFUSALS`). A refusal for another reason is a
mismatch. The model assumes one current record, so registry readings are
uncached: identity status from `POST /v1/id-certificates/status`, judged by the
real chain verifier at age zero, and team certificates from their exact status
route. `grant` is read by the grant's subject: the grant's exact status once
minted, the subject's own grant list before. `grantLive` is a read signed with
the grant's session key. It goes through the server's ordinary request path and
so sees team revocations only as its cached revocation list does; it counts as
not live only on the refusals that state the grant has ended. Where a
constructor builds its party from its arguments (`createOrg`, `revokeSelf`,
`registerByParent`, `mintGrant`, `revokeGrant`, ...), a case naming any other
party is refused.

**Disagreements.** A case the code decides differently is filed as a task and
listed with it in `DISAGREEMENTS`. The gate claims agreement only for the
cases it runs: it holds each listed case out by name, in a test per case id
that requires the task and the case's place in the disagreement run.
`make test-trust-web-disagreements` (on a Mac only through
`make test-server-local`, which it names) runs the listed cases with the same routes,
readings and comparator, reports expected and observed results per case, and
fails while any of them disagrees. A case returns to the gate when its task is
decided and that run agrees. No case is skipped.

## Consumer-local extension fixtures

Two extension fixtures currently live under
`cli/go/internal/conformance/vectors/` because that package owns their direct
consumer harness:

- `app-manifest-interpretation-v1.json` — experimental manifest interpretation
  before dynamic signing; see [`app-manifest.md`](../app-manifest.md).
- `app-emit-credential-v1.json` — experimental app-event auth canonical bytes;
  see [`app-events.md`](../app-events.md).

They are current for their experimental surfaces. Their location does not make
old restructuring documents authoritative, and they do not imply a hosted
dynamic gateway ships.

## Encoding classes

Decoder strictness follows the producer and field format; it is not a global
base64 consistency sweep.

| Class | Production sites or examples | Required behavior and reason |
|---|---|---|
| Remote signatures | TypeScript `identity/signing.ts` (message envelopes), `identity/trust.ts` (rotation/replacement announcements), and `identity/registry.ts` (DID-log heads); Go `awid/{signing,rotate,a2a_publication,certificate,e2ee_keys,e2ee_messages,atomic_address_claim,stable_identity}.go` signature decodes | Raw standard base64 without padding, with Go/TypeScript acceptance parity. Malformed remote signatures fail before cryptographic acceptance, so rejection does not depend on a verifier accepting an empty signature. |
| E2E binary protocol fields | Go `awid/e2ee_keys.go`, `awid/e2ee_messages.go`, and `cmd/aw/id_encryption_key.go` public-key, ciphertext, nonce, encapsulated-key, and wrapped-key decodes | Raw standard base64 because the encrypted-v2 wire contract defines those fields that way. These are protocol bytes, not signature-verdict sites. |
| Team-certificate transport envelope | TypeScript `identity/certificate.ts` encoder and Go `awid/certificate.go` header encoder/decoder | Padded standard base64. TypeScript emits padding and has no header decoder; switching Go to raw decoding would reject every TypeScript-produced certificate header. |
| Team-auth signed-payload header | `X-AWEB-Signed-Payload` | Base64url without padding of exact canonical JSON bytes. |
| Local private-key material | TypeScript `identity/keys.ts` PEM loader and Go `cmd/aw/init_apikey.go` partial-init state | Follow the file format: PEM is padded and line-wrapped; Go partial-init state uses padded standard base64. Both paths validate decoded size and identity binding. Remote-signature strictness does not apply. |
| Public content digests | A2A Agent Card digest | `sha256:<lowercase hex>` over the specified canonical card bytes. |
| Signed assertion digests | A2A delegation/publication assertion digest | `sha256:<raw-standard-base64-no-padding>` over the contract-defined bytes. |

Canonical JSON uses sorted object keys, compact separators, literal UTF-8, and
no insignificant whitespace. A fixture may further constrain default-field
materialization or array ordering; its governing contract wins.

## Validation

The vectors are consumed from their canonical `docs/vectors/` paths by the
following complete source inventory. Go reads public protocol fixtures from the
repository root except for the classified team-auth package copy, whose bytes are
compared to root before any case executes. The Python and Go federation readers
independently pin each reviewed federation file's exact byte count and SHA-256
before schema checks; deletion, semantic reversal, unknown row fields, and
reference duplication are mutation-tested failures.

| Public fixture | Actual source consumers |
|---|---|
| `app-task-authorization-v1.json` | awebai/naapp naapp-lib `test_task_request_vectors.py`; Go AWID `app_task_authorization_test.go` |
| `a2a-awid-publication-v1.json` | Python AWID `test_a2a_publication_route.py`; Go AWID `a2a_publication_test.go`; Go shared `conformance_test.go` |
| `a2a-bridge-envelope-v0.json` | Go gateway `envelope_vector_test.go` |
| `a2a-v1.json` | Go A2A `card_test.go`; Go gateway `gateway_rpc_test.go`; Go shared `conformance_test.go` |
| `canonical-json-v1.json` | Python AWID `test_canonical_json_vectors.py`; Go AWID `canonical_json_vector_test.go`; Go A2A `card_test.go`; TypeScript channel-core `canonical_json_vector.test.ts` |
| `cli-integration-codes-v1.json` | Go CLI `team_invite_issuance_test.go` |
| `standing-integration-contract-v1.json` | none yet (requirements; its shape test lands with the clean client) |
| `standing-integration-codes-v1.json` | none yet (requirements; its shape test lands with the clean client) |
| `standing-addressed-create-delta-v1.json` | No direct consumer. Go CLI covers the command cases in `id_create_controller_home_test.go`, `id_create_founder_home_test.go` and `id_namespace_delivery_origin_test.go`. |
| `standing-wake-delta-v1.json` | none yet (a proposed delta; its fixtures land with the client's wake step 1) |
| `atomic-address-claim-conflict-codes-v2.json` | Python AWID `test_atomic_claim_route.py`; Go aweb client AWID `atomic_address_claim_test.go` |
| `atomic-address-claim-conflict-codes-v1.json` | frozen Go AWID `atomic_address_claim_test.go` |
| `atomic-address-claim-v1.json` | Python AWID `test_atomic_claim.py`; Go AWID `atomic_address_claim_test.go` |
| `dns-txt-v1.json` | Python AWID `test_conformance_vectors.py`; Python aweb `test_identity_conformance_vectors.py`; TypeScript channel-core `registry.test.ts`; Go aweb client AWID `no_default_registry_test.go` |
| `e2ee-v2-cross-language.json` | Python aweb `test_e2ee_crypto_helpers.py` and pre-activation federation harness; Go AWID `e2ee_cross_language_test.go`; TypeScript channel-core `encrypted_dispatch.test.ts` |
| `e2ee-key-wrap-reader-v1.json` | Python aweb `test_e2ee_crypto_helpers.py`; Go new client AWID `e2ee_key_wrap_reader_test.go` |
| `egress-address-v1.json` | vm-gate `test_merak.py`; awebai/naapp naapp-lib `test_addresses.py` |
| `egress-url-v2.json` | awebai/naapp naapp-lib `test_url_vectors.py` |
| `id-certificates-v1.json` | Python AWID `test_id_certificate_vectors.py`, `test_id_chain_vectors.py`, `test_id_key_response_vectors.py`; Go shared `id_certificates_test.go`, `id_chain_test.go`, `id_key_response_test.go`; Python AWID `id_tree_support.py`, read by the registry's operation-case and route tests; Python server `test_id_tree_contact_replacement.py` (contact-trust operation), `test_id_chain_request_auth.py` (enrollment carrier and identity-only requests); TypeScript channel-core `received_sender_registry.test.ts` |
| `identity-log-negative-v1.json` | Python AWID `test_identity_log_verify.py`; Go shared `identity_log_negative_test.go`; TypeScript channel-core `registry.test.ts` |
| `identity-log-raw-wire-v1.json` | Python AWID `test_identity_log_verify.py` and `test_external_registry.py`; Go shared `identity_log_raw_wire_test.go`; TypeScript channel-core `registry.test.ts` |
| `identity-log-v1.json` | Python AWID `test_conformance_vectors.py`, `test_did.py`, `test_external_registry.py`, and `test_identity_log_verify.py`; Python aweb `test_identity_conformance_vectors.py` and pre-activation federation harness; Go AWID `registry_register_test.go`, `federation_authority_test.go`, and `federation_external_registry_test.go`; Go shared `conformance_test.go`; TypeScript channel-core `registry.test.ts`, `log_rollback.test.ts`, and `received_sender_trust.test.ts`; Go aweb client AWID `cross_registry_send_test.go` |
| `message-display-binding-v1.json` | Go AWID `request_envelope_as_message_test.go`; TypeScript channel-core `request_envelope_as_message.test.ts` |
| `message-row-form-v1.json` | Go new client AWID `received_form_test.go`; TypeScript channel-core `message_row_form.test.ts` |
| `message-signing-v1.json` | Python AWID and aweb conformance tests, including the pre-activation federation harness; Go shared `conformance_test.go` |
| `registry-rotation-v1.json` | Go new client AWID `retired_key_test.go` |
| `pin-store-raw-wire-v1.json` | Go shared `pin_store_raw_wire_test.go`; TypeScript channel-core `pin_store_raw_wire.test.ts` |
| `points-v1.json` | Go aweb client `mail_points_test.go`; the aweb app's pin tests |
| `rotation-announcements-v1.json` | Python AWID and aweb conformance tests; Go shared `conformance_test.go` |
| `stable-id-v1.json` | Python AWID and aweb conformance tests; Go shared `conformance_test.go` |
| `machine-act-v1.json` | Go AWID in the aweb client, `machineact_test.go` |
| `machine-act-seal-v1.json` | Go AWID in the aweb client, `machineact_seal_test.go` |
| `machine-link-agent-states-v1.json` | The aweb client's `machine_app_link_test.go`; the aweb app's server keeps a copy for its own test |
| `thread-act-v1.json` | Go AWID in the aweb client, `thread_act_test.go`; TypeScript channel-core `thread_act.test.ts` |
| `thread-act-v2.json` | Go AWID in the aweb client, `thread_act_test.go`; the aweb client's thread state, `mail_question_test.go`; TypeScript channel-core `thread_act.test.ts` |
| `thread-act-v3.json` | the same as `thread-act-v2.json`; Python aweb `test_thread_state_evidence.py` |
| `thread-line-v1.json` | Go AWID in the aweb client, `thread_line_test.go`; Python aweb `test_thread_lines.py` |
| `thread-readers-v1.json` | Its `messages`: Go AWID in the aweb client, `thread_readers_test.go`; Python aweb `test_thread_readers.py`. Its `service` and `reads` cases: none yet, until the service and the client open such threads |
| `hosted-mail-fields-v1.json` | Python aweb `test_hosted_mail_fields.py`, through the hosted signer; Go AWID in the aweb client, `hosted_mail_fields_test.go` |
| `thread-state-evidence-v1.json` | Python aweb `test_thread_state_evidence.py`, which stores each thread through the real mail storage; the aweb client's summary fold, `mail_state_evidence_test.go` |
| `trust-web-cases-v1.json` | Python aweb `trust_web_cases.py`, run by `test_trust_web_cases.py` against a real AWID and aweb server |
| `secrets-runner-protocol-v1.json` | awebai/naapp secrets `test_runner_protocol_vectors.py` and production-server `test_runner_server_protocol.py` |
| `team-auth-envelope-v2.json` | Python aweb `test_team_auth_envelope.py`; awebai/naapp naapp-lib `test_team_auth_vectors.py`; Go shared `conformance_test.go`, including its root-equality check for the managed embedded copy; TypeScript channel-core `request_auth_v2.test.ts`; Go AWID `request_envelope_as_message_test.go` and TypeScript channel-core `request_envelope_as_message.test.ts`, which present each signed request as a message |
| `federation-origin-ip-v1.json` | Python AWID `test_external_authority.py`; Python aweb pre-activation federation harness; Go AWID `federation_authority_test.go`; Go shared `federation_authority_vectors_test.go` |
| `federation-discovery-v1.json` | Python AWID `test_external_authority.py`; Python aweb pre-activation federation harness; Go AWID `federation_authority_test.go`; Go shared `federation_authority_vectors_test.go` |
| `federation-authority-state-v1.json` | Python AWID `test_federation_authority_vectors.py`; Python aweb `test_federation_authority_core.py`, `test_federation_authority_schema.py`, and pre-activation federation harness; Go AWID `federation_authority_test.go`; Go shared `federation_authority_vectors_test.go`; generated `federation-error-reference.md` response-shape cross-check through `generate_federation_error_reference.py` (reason/status/retryability source is `awid/src/awid/federation_errors.py`) |

Package and reference enforcement is also explicit: the root `Makefile` runs the
provenance baseline and mutations from `make test`, and the aweb package-data
test builds and inspects both wheel and sdist.

The provenance gate inventories every tracked vector directory; rejects
same-name or JSON-equal public mirrors regardless of their directory spelling;
verifies managed package and app snapshots; checks the exact vector-name set and
root path markers for every source consumer; rejects unclassified code
consumers; and proves those checks with ten mutations. Focused commands from the
repository root:

```bash
make test-vector-provenance
make test-a2a

cd awid
uv run --frozen pytest -q \
  tests/test_conformance_vectors.py \
  tests/test_federation_authority_vectors.py \
  tests/test_atomic_claim.py \
  tests/test_atomic_claim_route.py \
  tests/test_a2a_publication_route.py

cd ../server
uv run --frozen pytest -q \
  tests/test_identity_conformance_vectors.py \
  tests/test_team_auth_envelope.py \
  tests/test_e2ee_crypto_helpers.py

cd ../cli/go
go test ./internal/conformance ./a2a ./a2agw ./awid -count=1

cd ../../../channel-core
npm test -- \
  test/registry.test.ts test/pin_store_raw_wire.test.ts test/log_rollback.test.ts
```

TypeScript trust/pin-store consumers run through the normal channel-core test
suite after its declared npm dependencies are installed:

```bash
cd packages/channel-core
npm test
```

A vector change is incomplete until every listed consumer for that fixture
passes and the lifecycle label above still describes what the bytes prove.

## Human-channel P0 freeze candidate

- `human-channels-profile-v1.json` — exact new DTO grammar/capability registry;
  not an advertised service feature. Python/Go compiled grammar is checked against
  this authority.
- `human-channels-v1.json` — shared structural canonical bytes, digest/signature
  and refusal vectors with a public synthetic key. These do not establish actual
  owner, recipient, membership or custody authority.

The [P0 contract](../human-channels-contract-v1.md) fixes the public embedding
ports and signature boundary. X-E2/X-GF encrypted re-share/federation annexes
remain refused until exact-SHA Athena review; current native fixtures are unchanged.

## Human-channel presence verification

`human-channels-presence-v1.json` supplies P8's exact native/binding approval
signatures, verified DTOs and refusal neighbors. Python and Go read the root
bytes directly. The embedded contexts are **trusted test authority facts**, not
a public request/context wire format; consumers must build those facts from
independent authenticated current sources. No P0/native fixture is rewritten.

## Human-channel participant identity readiness

`human-channels-participants-v1.json` is shared by Python and Go participant
helpers. Its synthetic **private** adapter inputs test session-pairwise HMAC
derivation; they are never message/provenance fields. Author projections test
exact session/subject/signer binding and external/untrusted guest assurance.
They assume independently verified signer facts and do not authorize membership
or activate managed chat. See [P3 readiness](../human-channels-participants.md).

## Signature primitive profiles

`signature-primitives-v1.json` is the common exact-byte verification and strict
URL-codec vector for Go, Python and TypeScript; the standalone Secrets runner
consumes its codec cases and the existing Unicode canonical-JSON vector. It pins
released Python spelling differences without narrowing them. R13 rulings
`2c74f907-fee7-496f-bba7-1dadbaefee37` and
`beb23450-5400-473e-9651-0e25bfb649f9` authorize mixed-order-R refusal in TypeScript
and small-order-R refusal in Go, respectively. The file names the deliberate
profile changes. See [the primitive contract](../signature-primitives.md).

### `signature-point-encoding-v2.json`

Current shared component evidence for the canonical compressed Ed25519
representation of A and R. Canonical, noncanonical and negative-zero cases call
`signaturewire.CanonicalPointEncoding`, `awid.signature_wire.canonical_point_encoding`
TypeScript `canonicalPointEncoding`, and the standalone Secrets runner’s
`signature_wire.canonical_point_encoding` directly. Those same predicates run
inside the production verifiers. Canonical identity and torsion encodings are
positive representation controls; they do not establish admissible signature
points. Curve, subgroup and signature-equation rules remain separate checks.

These cases do not claim a full signature invalid solely because of a
noncanonical point encoding. Antares accepted this scope in `0a7453e1`, relayed
in `7be295e4-3463-473a-8dd5-f9eb522aa145`. The frozen v1 full-signature corpus,
including mixed-order and small-order single-fault controls, is unchanged.

## Team-control request signatures

`team-control-requests-v1.json` covers the released ordinary-import preimage
and the separate [unowned controller claim](../unowned-team-claim.md).
Go and Python check the same frozen bytes and signatures. The real CLI
producer and Python admission test reuse the claim signer and account from
the vector with a freshly registered test team and timestamp.
