# App manifest

Status: **current experimental public contract**. Owner: the aweb OSS CLI
extension surface. The shipped interpreter and validator live in
`cli/go/internal/appmanifest/`; `cli/go/cmd/aw/plugin.go` is the current CLI
consumer. Byte-level interpretation authority lives in
`cli/go/internal/conformance/vectors/app-manifest-interpretation-v1.json`, and
digest-pinned manifest snapshots live under `test-vectors/app-manifests/`.

The schema is usable by independent consumers, but manifest-driven hosted MCP
composition is not an aweb OSS feature or default product promise. A hosted
operator may implement another consumer only by matching the same vectors.

## Purpose

One declaration describes an app's CLI verbs and HTTP mapping. The shipped
consumer is the generic `aw <app>` dispatcher over `aw id request --team-auth`.
Other public or hosted consumers may interpret the same declaration, but they
must match the conformance vectors rather than inventing a second mapping.

Two hard rules: **parameter placement is explicit, never inferred**, and paths
are relative so the consumer builds the absolute target from the installed app
origin. An app manifest is **not** an A2A Agent Card; Agent Card discovery and
AWID publication are governed by [`a2a.md`](a2a.md) and
[`a2a-awid-publication-contract.md`](a2a-awid-publication-contract.md).

## Top-level structure

```jsonc
{
  "manifest_version": 1,
  "app": {
    "id": "folio",                       // verb namespace: `aw folio ...`; reserved built-in names/aliases are rejected
    "version": "1.x",
    "origin": "https://folio.aweb.ai",   // base URL; every request target = origin + tool.path
    "llms_txt": "/llms.txt",
    "skills": "/skills/"
  },
  "tools": [ /* tool objects */ ],
  "event_emitters": [
    { "kid": "emit-2026-06", "did_key": "did:key:z6Mk..." }
  ]
}
```

**Compatibility.** `manifest_version` is the **contract version the consumer
interprets** (distinct from `app.version`, the app's own release). A consumer
MUST reject a manifest whose `manifest_version` it does not support rather than
best-effort parse it. v1 consumers support `manifest_version: 1`. The aw CLI
and `aweb_naapp.manifest` support versions 1 and 2; see
[Manifest version 2](#manifest-version-2).

The v1 manifest also accepts optional `events` declaration metadata. When
present it must be an array of at most 64 objects. Each object accepts only
`type`, `default_delivery_intent`, and `description`; unknown fields remain
errors at every typed level of the manifest.

`type` is a required JSON string. After trimming surrounding whitespace, an
optional `<app.id>/` prefix is removed for validation; the remaining local type
must match `^[a-z0-9][a-z0-9._-]{0,127}$`. Other namespace prefixes and nested
slashes are rejected. `default_delivery_intent`, when present, is exactly one
of `ambient`, `wake`, or `steer`; absence means `ambient`. Null, empty strings,
and non-string values do not establish a default. Optional `description` must
be a string with at most 4096 Unicode characters after trimming.

The CLI parses and retains declarations with the installed manifest and its
provenance. Explicit resident installation registers event-declaring apps with
the selected team and subscribes the installer at the declaration defaults; see
[app-events.md](app-events.md). This grants no additional signing authority. CLI versions through 1.36.24 incorrectly
rejected the entire `events` field, including Folio's deployed manifest.

Shared cases live in `cli/go/internal/appmanifest/testdata/events-v1.json`.
Go enforces the strict contract.

## Manifest discovery

A consumer that supports more than one manifest version discovers the
variant to use from the app's catalog first; see
[Variant discovery](#variant-discovery). Consumers that support only v1, and
apps that publish no catalog, use the legacy path below.

An app serves its manifest at a **well-known path on its origin**:
`<app.origin>/.well-known/aweb-app.json` (RFC 8615; parallels A2A's
`/.well-known/agent-card.json` — kept **distinct** on purpose, reinforcing the
§3.2 guardrail that a manifest is *not* an Agent Card). Manifest consumers fetch it from there.

Discovery is an **unauthenticated public GET** — the manifest is public metadata
describing the app's verb surface (like `llms.txt`, an OpenAPI document, or an
A2A agent-card; folio already serves `llms.txt`/`skills` no-auth). **Team-auth
applies only to the verb *calls* the manifest describes, never to fetching it.**

Consumers fetch at **install/update time** and store the manifest **locally with
provenance** (origin, `manifest_version`, app version, byte digest); dispatch
reads the local copy — it is **not** a per-call fetch. `aw plugin update`
re-fetches.

For portable registry-backed manifests, `app.origin` is an `http` or `https`
origin with no userinfo, path, query, or fragment. The CLI interpreter currently
accepts a base path and discards an origin query/fragment, while the server
registry rejects those shapes. Do not rely on that CLI-only tolerance; the
origin-only subset is the interoperable contract.

The experimental aweb app registry records the origin plus a digest; see
[`app-registry.md`](app-registry.md). The registry does not serve canonical
manifest bytes and currently does not fetch or independently verify them.
Installers and consumers must hash the exact bytes they fetched before trusting
a recorded digest. Body caching never overrides digest verification.

## Tool object

```jsonc
{
  "name": "create",                      // the verb: `aw folio create`
  "description": "Create a document.",
  "method": "POST",                      // enum: GET|POST|PUT|PATCH|DELETE (v1)
  "path": "/v1/documents",               // RELATIVE; {placeholders} bind to in:path params
  "input_schema": { /* JSON Schema of the args */ },
  "params": [                            // EXPLICIT placement for every input field
    { "name": "slug",  "in": "body" },
    { "name": "title", "in": "body" },
    { "name": "body",  "in": "body" }
  ],
  "body": { "mode": "json" },            // json | raw  (multipart deferred — no current app needs it)
  "scopes": ["folio:write"],             // scopes required by this operation
  "mutation": true                       // classifies the operation as state-changing
}
```

### Field rules

- **`method`** — enum `GET|POST|PUT|PATCH|DELETE` for v1.
- **`path`** — **relative only**. Each `{name}` placeholder must have a matching
  param with `"in":"path"`. A path carrying a scheme/host is **rejected at
  validation** (a host-injecting manifest would redirect a signed, authenticated
  request — see Security).
- **`params[].in`** — one of `path | query | body`, **required for every field**
  in `input_schema`. Consumers **never infer** placement.
- **`body.mode`**:
  - `json` (default) — `in:body` params assembled into **canonical JSON**
    (mandatory; see the mapping section — it lands in the signed `body_sha256`).
  - `raw` — exactly one param carries the raw request body; declare it with
    `body.raw_param` and an explicit `body.content_type` (e.g. folio
    version-append: `raw_param: "body"`, `content_type: "text/markdown; charset=utf-8"`).
    Other params may still be `in:path`/`in:query`.
  - *(multipart deferred to a later version; no current app needs it.)*
- **`scopes`** — scopes the app requires. The registry records team grants. The
  shipped CLI carries team authentication but does not itself turn this field
  into a hosted entitlement system.
- **`mutation`** — `true` when a successful call changes app state; false for
  reads, failed validation, and idempotent no-op retries. Consumers may use this
  classification for policy or metering, but aweb OSS does not promise a bundled
  billing system.

## Event emitters

`event_emitters` declares app-owned Ed25519 `did:key` emit keys that may sign
experimental app-emitted events for an installed app. This is the currently
shipped app-event credential, not an AWID identity or team certificate. The app
holds the private key; the manifest and registry carry only the public key.
See [`app-events.md`](app-events.md).

```jsonc
{
  "event_emitters": [
    {
      "kid": "emit-2026-06",          // app-owned key id; unique within this manifest
      "did_key": "did:key:z6Mk..."    // public emit key; private key stays with the app
    }
  ]
}
```

Emit credentials use the shared app-emit conformance vectors in
`cli/go/internal/conformance/vectors/app-emit-credential-v1.json`. The signed
payload binds `team_id`, `app_id`, `kid`, `did_key`, `aud`, `method`, `path`,
`body_sha256`, and `timestamp`; request headers carry the same app/team/key
identity (`Authorization: AWEB-App DIDKey ...`, `X-AWEB-App-ID`,
`X-AWEB-App-Key-ID`, `X-AWEB-Team-ID`, `X-AWEB-Timestamp`,
`X-AWEB-Signed-Payload`). Verifiers must accept only active `(kid, did_key)`
pairs for the installed app and team.

## Verb → HTTP mapping (the precise contract the dispatcher + conformance suite key off)

Given `(tool, args)`:

1. **Target** = `app.origin` + `tool.path`, substituting `{placeholders}` from
   `in:path` params, each **percent-encoded** (RFC 3986). **Reject** any
   `tool.path` that is not relative — absolute URL, leading `//host`, a scheme,
   or path-traversal (`..`) → validation error.
   **Reject** a path param value that is blank, is `.` or `..` after trimming
   whitespace, or contains `/`, `\`, `%`, `?`, `#`, `;` or an ASCII control
   character: each value fills exactly one segment, even where an
   intermediary decodes the path before routing. App authors must not design
   path params that carry any of these; such values go in the query or the
   body.
2. **Query** = `in:query` params, **canonically encoded — this lands in the
   SIGNED path.** `aw id request` signs `path` *including* the raw query
   (`cli/go/cmd/aw/id_request.go`), so every consumer MUST encode identically
   or the signed path diverges and the verifier rejects. Hard contract: RFC 3986
   percent-encoding; arrays → repeated keys (`k=v1&k=v2`); order = `params[]`
   declaration order. Omitted optional fields are absent, not empty.
3. **Body** = per `body.mode`.
   - `json` → **first coerce** each `in:body` value to its `input_schema` type
     (CLI flags arrive as argv **strings**, while other consumers may receive
     typed JSON; all must converge to the SAME typed value before serializing,
     e.g. `ttl_seconds` → integer `3600`, not string `"3600"`; `editable` →
     boolean). The coerced value is what gets serialized and signed. Then
     assemble into **canonical JSON — mandatory**: sorted keys, no insignificant
     whitespace, HTML-escaping **off** (`SetEscapeHTML(false)`), matching the
     existing `awid/signing.go` `CanonicalJSON` / `CanonicalJSONValue`
     convention. The v2 envelope signs `body_sha256` over the *exact* body bytes,
     so independent consumers must serialize **byte-identically** or they
     produce different signatures. **v1 number rule:** integers are portable;
     floats are not pinned across runtimes — avoid float body
     fields in v1 (a later version pins float canonicalization if needed).
   - `raw` → the `raw_param` bytes with `content_type`, written via
     `--body-file` (not argv — avoids length/binary issues).
4. **Content-Type** is set **explicitly by the mapping in both modes**
   (`json` → `application/json`; `raw` → `body.content_type`). Do **not** rely on
   a consumer's implicit default; independent consumers can otherwise diverge.
   Content-Type is not in the signed payload, but pinning it keeps the two
   consumers byte-identical.
5. The dispatcher invokes `aw id request --team-auth <method> <target?query>`
   (`--body` for json / `--body-file` for raw, `--header Content-Type: …`), which
   produces the v2 envelope (`aud`+`method`+`path`+`team_id`+`body_sha256`).

The app-manifest interpretation vector asserts the **interpreted request spec
before signing**: `(manifest, verb, args) → exact (method, absolute URL, raw
path+query, headers/content-type, body bytes, body_sha256, mutation flag)`. It
does **not** assert dynamic authorization, timestamp, or signature bytes; those
stay in the team-auth vectors. Every consumer must produce a byte-identical
interpreted spec.

## CLI binding (manifest → argv)

HTTP placement (`params[].in`) and CLI surface are **orthogonal** and both must
be specified — the dispatcher must not infer either. v1 binding rule:

- Every `input_schema` field is a **named flag**: `--<field> <value>`. **No
  positional inference** (incl. from path placeholders) unless a future contract
  version adds an explicit positional list and conformance-tests it.
- The `raw`-mode body param is **not** a flag — it comes from `--body-file
  <path>` or stdin (e.g. `aw folio append --slug pitch --body-file pitch.md`).
- Flags map to fields regardless of HTTP placement; the dispatcher then routes
  each field to path/query/body per `params[].in`.

## Response handling (v1)

Deliberately boring: the dispatcher **passes the upstream response through
verbatim** (JSON or raw bytes) to stdout, with the upstream status reflected in
the exit code. **No output selection/transformation in v1.** The folio proof
A manifest-driven workflow should work end-to-end without requiring an output
transformation hidden outside the manifest contract.
(A tiny output selector is a possible later manifest version; not v1.)

## Worked example — folio (every current cert-authed verb)

Grounded in the public example app at [`naapp/folio/src/folio/api.py`](https://github.com/awebai/naapp/blob/main/naapp/folio/src/folio/api.py):

| verb | method | path | body | mutation |
|---|---|---|---|---|
| `create` | POST | `/v1/documents` | json `{slug,title, body\|template}` | ✓ |
| `list` | GET | `/v1/documents` | — | ✗ |
| `show` | GET | `/v1/documents/{slug}` | — | ✗ |
| `versions` | GET | `/v1/documents/{slug}/versions` | — | ✗ |
| `append` | POST | `/v1/documents/{slug}/versions` | **raw** (UTF-8 markdown) | ✓ |
| `append-template` | POST | `/v1/documents/{slug}/versions/template` | json | ✓ |
| `present` | POST | `/v1/present` | json `{slug,version?,ttl_seconds?,editable?}` | ✓ |
| `revoke` | POST | `/v1/present/{token}/revoke` | — (token in path) | ✓ |
| `theme-get` | GET | `/v1/theme` | — | ✗ |
| `theme-set` | PUT | `/v1/theme` | json `{tokens,...}` | ✓ |
| `asset-image` | POST | `/v1/assets` | json (base64 image) | ✓ |
| `asset-video` | POST | `/v1/assets/video/direct-upload` | json | ✓ |
| `asset-get` | GET | `/v1/assets/{asset_id}` | — | ✗ |
| `billing` | GET | `/v1/billing` | — | ✗ |

Note `append` is the one **raw**-body verb; everything else folio exposes is
`json` or bodiless. Folio's **public, no-auth** endpoints (`/present/{token}`
and its `/state`/`/edit`/`/preview`, `/llms.txt`, `/skills/`, `/health`) are
**not** verbs — the manifest declares only cert-authed app operations.

## Security invariants

- **Relative-path only.** Reject any `tool.path` with a scheme/host at validation.
- The dispatcher derives `aud`+`path` from the absolute target *it* constructs
  from the granted origin; a manifest cannot override host/scheme.
- Reserved root command **names and aliases** cannot be an `app.id`
  (install-time rejection). `agent`, `blueprint` and `run` are reserved too,
  because released `aw` binaries still carry them as commands. Tools live
  inside that app namespace: root names such as `run` or `introspect` are valid tool names. Only commands and aliases
  owned by the app dispatcher are reserved there: currently `help`, `--help`
  and `-h`. Version 2 also rejects duplicate tool names within an app.

### Parsing and size bounds (fail closed)

- **Single JSON document.** A manifest (and a json-mode `--body-file`) must be
  exactly one JSON document followed only by optional whitespace and EOF. A
  valid object followed by a second document or trailing bytes is rejected — no
  silent acceptance of the first of several documents.
- **Unknown fields rejected (manifest).** Manifest decoding rejects unknown
  object fields at every modeled level (`manifest_version`/`app`/`tools[]`/
  `body`/`event_emitters[]`), so a misspelled security-sensitive field (e.g.
  `auht` for `auth`) fails closed instead of silently defaulting. Arbitrary
  keys inside `input_schema` (a free-form JSON Schema) are unaffected.
- **Declared maxima are enforced by reading one extra byte.** Oversize input is
  rejected with a clear error; no truncated artifact is ever installed, renamed,
  hashed as provenance, or executed. Defaults: manifest document 10 MiB, plugin
  executable 100 MiB, manifest-tool HTTP response body 10 MiB, `--body-file` /
  stdin request body 10 MiB. `aweb` raises the two tool-call bounds to 64 MiB
  each, so that an agent can post and read what a person can through the app.
  A larger single body waits for the large-file contract. The provenance digest
  covers the complete accepted bytes.
- **Atomic install.** A failed install or oversize update leaves the previous
  executable intact and removes the temporary file; the executable is written to
  a `.tmp` opened `O_EXCL` and renamed into place only after full, in-bounds
  receipt.

## Explicitly NOT in this schema

- **A2A Agent Card / publication semantics** — separate contract; no card
  skills, JSON-RPC bindings, or publication routes here.
- **Auth method (default)** — fixed: v2 team-auth (`aw id request --team-auth`
  for the CLI). This is the default for every tool.
  The one per-tool override is `auth` (below); there is no other per-tool auth
  configuration.

## Per-tool `auth` field

Each `tools[]` entry MAY carry an optional `auth` field. The shipped v1 parser
accepts exactly these wire shapes:

- **absent** — the default: the request is signed with the caller's v2 team-auth
  identity;
- **`"none"`** — a public tool: the request is sent **unsigned**, with no
  signing identity resolved. This lets a zero-identity caller browse a public
  catalog (for example, `aw library list-blueprints`).
- **`"identity"`** — manifest version 4 only: the request is signed with the
  identity-only envelope and carries no team credential. See
  [Manifest version 4](#manifest-version-4).

Hard rules a consumer MUST enforce identically:

- `auth: "none"` is valid only on a **non-mutation** tool. A mutation marked
  `auth: "none"` is rejected.
- Every other explicit value is rejected, `"identity"` included before version 4. In particular, explicit
  `auth: "team-cert"` is **not** accepted by the current parser; team-cert is
  represented by omitting the field.
- A consumer must send `auth: "none"` tools unsigned and tools with an absent
  field signed. Reversing that decision is a conformance divergence.

aw implements this in `internal/appmanifest` (`normalizeToolAuth`) and the
plugin dispatch (signed vs unsigned branch). The live `library` manifest uses
it: `list-blueprints`, `get-blueprint`, `get-profile` are `auth: "none"`; every mutation
omits `auth` and is signed.

## Future manifest versions (backlog — not v1)

Deferred consistently; capture so they aren't lost. None block v1.

- **Cross-field param constraints** (e.g. `oneOf` / mutual-exclusion). folio's
  `create` accepts mutually-exclusive `body | template` (exactly-one, enforced
  server-side as 422); the v1 manifest declares both fields but **cannot express
  the exactly-one-of constraint**, so it's invisible to a consumer reading the
  manifest. v1 relies on server enforcement (correct today). A later version
  could carry a small constraint grammar over params. *(Flagged by folio at real
  usage, 2026-06-17.)*
- **`multipart` body mode** (no current app needs it).
- **Float body fields** (pin Go↔Python float canonicalization; v1 forbids them).
- **Output selectors / streaming responses** (v1 is verbatim passthrough).

## Compatibility and change control

`manifest_version: 1` is frozen for the fields and mapping rules above.
Version 2 is defined by its section below and its vectors; version 3, read by
released `aw` since aw-v1.36.57, by its section below and `docs/vectors/owner-act-delivery-v1.json`;
version 4 by its section below and `test-vectors/app-manifests/app-manifest-v4-v1.json`. Additive
application releases use `app.version`; a breaking interpretation change needs
a new `manifest_version` and new conformance fixtures. Streaming responses,
multipart bodies, float canonicalization, and output selectors remain outside
v1 until source, vectors, and this contract change together.

## Manifest version 2

Status: **interpreter, vectors and CLI discovery shipped; no app publishes v2
until a catalog-aware CLI is released.** Design: D1 §5
([agent-pages.md](https://github.com/awebai/naapp/blob/main/docs/design/agent-pages.md) in awebai/naapp). Authority: the shared vectors
`test-vectors/app-manifests/app-manifest-v2-v1.json`, which both the Go
interpreter (`cli/go/internal/appmanifest`) and the Python reader
(`aweb_naapp.manifest.load_manifest`) pass. Consumers compare error **codes**
from those vectors, never wording.

Version 2 keeps every v1 tool field and the whole verb → HTTP mapping
unchanged, removes `event_emitters`, and adds:

| Field | Meaning |
|---|---|
| `tools[].invocation_contexts` | Nonempty, unique subset of `agent`, `surface`, `hook`. Absent means `agent` and `surface`; `hook` is never implied. |
| `app_keys` | Purpose-split app keys: `[{kid, did_key, purposes}]`, at most 16 keys and 8 purposes each. |
| `surfaces` | Member page bindings (at most 16): `id`, `label`, `format`, `list_tool`, `read_tool`, optional `invoke_tool` and `answer_tool`, `inputs: {resource, invocation}` and event bindings. |
| `usage` | `{format, snapshot_tool}`. |
| `lifecycle` | `{export_tool, delete_tool, status_tool}`, at least one. |
| `hooks` | The versioned hooks slot: `registration_version: 1`, `registrations` and `productions` (at most 64 each). |
| `roles` | The roles a team admin may designate: `[{name, label, description?}]`, 1 to 64 entries. Absent declares none. |

A v2 manifest declares at most 256 tools, and a v2 tool path has at most 32
segments and no percent-encoding. Any manifest or catalog nested deeper than
512 levels is refused, in both versions; these bounds keep every check
linear. A v2 member is never `null`, and unknown fields are refused at every
level.
Keys match exactly: `Surfaces` is not `surfaces`. v2 tool names are unique,
so every lookup by name finds the same tool. v1 decoding is unchanged, and a
v2 field in a v1 manifest is refused.

### Designatable roles

`roles` declares the roles a team admin may designate for this app. Absent
declares none; an empty array is refused, so "none" has one spelling.

- `name` is the designatable role grammar of `aweb_naapp.roles`:
  dot-separated lowercase segments, at least two (`[a-z0-9][a-z0-9_-]*` each),
  no `:`, at most 128 bytes, unique within the array and compared exactly,
  never trimmed. A name is not tied to `app.id`: a role is scoped by the
  installation that declares it. So every surface that shows a role (the
  install diff, the designation UI, audit records and member views) shows
  it as the pair of app and name, never the bare name; otherwise an app
  declaring `secrets.owner` could pass for another app's owner role.
- `label` is 1 to 128 characters (runes), and the optional `description` is
  1 to 512. The host shows both in its own chrome, in the install diff and
  the designation UI, so neither may carry a C0 or C1 control character or a
  bidi control (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069).

Every fault in `roles` is `role_invalid`, except `roles: null`, which is
`manifest_invalid` like any null v2 member. The manifest only declares the
roles; where the host reads them and what designating one allows are the
host's contract.

### Tool invocation contexts

The context a tool may be called from is part of its declaration:

- **agent** — CLI verbs, hosted MCP tools and grant snapshots. The aw CLI is
  an agent caller: `aw <app> --help` lists only agent tools, and calling a
  surface-only or hook-only verb fails with `tool_context_denied` before
  anything is signed or sent. The aweb CLI is one too, from an agent's home or
  a grant seat; for a person it is a person's caller (below). Grant snapshots hold only agent tools, and
  custody refuses a snapshot tool outside the agent context.
- **surface** — tools a member page host calls. Every surface reference must
  name a `surface` tool.
- **hook** — hook targets. A registration's `tool` must declare exactly
  `["hook"]`.

At call time the app refuses in one direction only: a tool that declares
`surface` and not `agent` is refused to any caller that is not a verified
person (`tool_context_denied`). A person may call `surface` and `agent`
tools; an agent may call `agent` tools. An `agent` tool therefore needs no
registry read.

A caller is a verified person when the ID status read and chain verification
give a verified human kind for the certificate's `member_did_aw` and its
current `did:key` (`awid.identity_observation.observe_identity_kind`, through
the [cached status client](awid-sot.md#cached-status-client)). A person and
their agents have separate IDs and keys, so the ID's kind is what tells a
person at a page from an agent. Unknown, unregistered or invalid is not a
person. Evidence that cannot be obtained refuses the surface-only call with
`authority_unavailable`; it is never read as an agent or as a person. The
check only refuses: passing it grants nothing, and the call still faces the
app's grants, roles and policy. Who holds the person's key is not part of the
check; an app that needs it reads `identity_custody` from the address the
certificate names.

A person with their own key calls an app's tool as themselves with
`aweb <app> <verb>`, at a terminal, where no agent's home is selected. The app
is the one their team has installed, read at the team's server on each call
([the team's installation](app-installation-api.md)); the team is `--team`,
or the one they act in. The call is a plain team request with the person's own
certificate, signature and standing. `aweb <app> --help` lists the `agent` and
`surface` tools, and a hook-only verb fails with `tool_context_denied` before
anything is sent. The `aw` CLI has no such call. A holder's session actions
through `aweb app human` are a separate path and are not tool calls
([session actions](#manifest-version-3)). A person also reaches `surface`
tools through a member page host, which calls them within that person's own
signed-in session as a plain team request signed with the person's key. For a person whose key a service holds, that is the service's
dashboard
([trust model](trust-model.md#a-person-whose-key-a-service-holds)). The
server refuses an app call signed with a grant's session key, and a service
that holds only a grant from a person with their own key has no custody of
that person to sign one
([a grant held by a service](identity.md#a-grant-held-by-a-service)). So, in
this release, such a dashboard shows that person no surface tool.

### Surfaces and answers

`format` names the page format, e.g. `aweb.page/1`. A host that does not know
a format shows the surface as unavailable. List and read tools are
member-authenticated, non-mutating GETs; invoke and answer tools are
member-authenticated mutations. `inputs.resource` names a parameter of the
read, invoke and answer tools. `inputs.invocation` names the invoke and answer
tools' JSON object body parameter. A surface event binds a declared manifest
event, as `<app.id>/<type>` or the local type, with fixed top-level field
names, never a path expression.

Answers reach an app only through a surface's `answer_tool`, which must
declare `invocation_contexts` exactly `["surface"]`. A manifest whose answer
path is agent-visible is refused at install:

- the answer tool itself declares other contexts
  (`answer_tool_contexts_invalid`);
- another tool whose contexts include `agent` can reach the answer tool's
  route as a server routes it, on the decoded path
  (`answer_route_agent_visible`). The check is deliberately conservative: it
  uses the same method, ignores trailing and repeated slashes, and lets a
  caller segment holding a placeholder cover one or more segments. v2 tool
  paths carry no percent-encoding, so literal segments compare as the server
  sees them. Path parameter values are never blank, `.` or `..`, and never
  contain `/`, `\`, `%`, `?`, `#`, `;` or an ASCII control character, so a
  value is always one segment, even after an intermediary decodes it. This is
  defence in depth; the guarantee is below;
- another tool, the `invoke_tool` included, declares an `answer` input,
  top-level or inside an object body parameter (`answer_input_forbidden`).

**The guarantee is the action's kind, not a member name.** An answer is an
action whose page definition has `kind: "answer"` (D1 §4, C1). The naapp's
own invoke handler refuses any request whose action, resolved from the
page's action definitions, is `answer`-kind, whatever manifest validation
and host filtering did. Only the naapp can resolve that; a manifest cannot
express it. The shared naapp runtime (`aweb_naapp`) enforces it in
`authorize_request`, through the app's `action_kind`, which resolves the
kind of the page action a request performs. An `answer`-kind action is
refused on every tool except the surface's `answer_tool`
(`answer_action_refused`). On the `invoke_tool`, an action whose kind does
not resolve is refused (`action_unresolved`). An app that guards its
`invoke_tool` route without an `action_kind` does not start.

As an additional cheap guard, a request body for any v2 tool except a
surface `answer_tool` that carries a member named `answer`, top-level or in
a top-level object member, is refused (`answer_payload_refused`). This guard
does not recognise an answer-kind action, so it is not the guarantee. The
naapp runtime applies it to JSON bodies; a `raw` body is opaque bytes.

The naapp runtime also enforces invocation contexts at call time: a request
is refused a surface-only tool unless its caller is a verified person
("Tool invocation contexts"). A tool outside the
caller's context is refused (`tool_context_denied`). No team-auth request
calls in the `hook` context.

### Hooks slot

`registrations` declare where the app receives a hook:
`{catalog: {id, version}, hook, tool, scopes}`. `productions` declare which
hooks it may fire: `{catalog, hook, reads}`. `reads` lists local
non-mutating tools whose reads fire the hook, where the hook's catalog
says reads fire at all. The slot's structure is strict. The hook catalog,
its names and its firing and delivery semantics are not part of this
contract.

Every registration and production is **pending** when installed. Only the
team owner activates one, bound to the installation's generation and
manifest digest. A new generation returns them to pending, and uninstall
revokes them. An ordinary install grants the scopes of the agent and surface
tools it activates (`install_scopes` in the resolved view). A hook-only
tool's scopes are granted only at owner activation.

### App keys

A verifier accepts a key only for a purpose the key declares and the
verifier implements. D1 uses `app-event`, `app-request` and `app-usage`, and
the hooks lane defines its own. logs signs its receipts and checkpoints with a
key declaring `logs-receipt` and `logs-checkpoint` ([the logs
chain](logs-chain.md)); only logs and the verifiers of its artefacts consume
those two. An unrecognized purpose is shown to the admin and grants nothing. A v1 `event_emitters` entry reads as an
`app-event` key only.

## Manifest version 3

Status: **specified, not shipped**, with
[owner-act delivery](owner-act-delivery.md) (aweb-acgh.16.38) and the
[human-role holders](design/app-approvals/human-role-holders.md) contract. The Go
interpreter and the Python reader read it; no released client selects it, and
no app publishes it.

Version 3 is version 2 with one more optional member, `owner_acts`: the app's
human origin and the roles only a team owner act designates, each held by a
human member of the team. Every other field and rule is version 2's,
unchanged. Its semantics and the delivery call are in
[owner-act delivery](owner-act-delivery.md).

```json
"owner_acts": {
  "origin": "https://console.logs.example",
  "roles": [
    {"name": "logs.reader", "label": "Log reader",
     "acts": ["human-credential.replace", "human-role.designate", "human-role.revoke"],
     "notice_contact": false}
  ]
}
```

- `origin` is in owner-act/1's audience grammar (`https://`, a lowercase
  host, an optional port, nothing after it), and its hostname differs from
  `app.origin`'s; a port does not separate them, because cookies ignore ports,
  and neither does a trailing dot on either hostname.
- `roles` has 1 to 16 entries, unique by `name`. `name` follows the
  designatable role grammar, begins with a letter and is at most 64 bytes, so
  that it fits owner-act/1's `role`; `label` and the optional
  `description` follow the `roles` rules above. `acts` is a nonempty set of
  `human-credential.cap-set`, `human-credential.replace`,
  `human-role.designate` and `human-role.revoke`, ascending by code point
  with no repeat. `notice_contact` is a boolean,
  `true` when designate and replace name a notice contact.
- `session_actions`, optional, declares the human-origin actions `aw` drives
  in a role holder's session; their semantics are in
  [Session actions](design/human-confirmation-from-aw.md#session-actions-what-aw-drives).
  Absent declares none; an empty array is refused. It has at most 64
  entries, unique by `name` under the tool `name` rules. Each entry is a
  version 2 tool object without `scopes`, `mutation`,
  `invocation_contexts` or `auth`, whose `path` is relative to `owner_acts.origin`,
  plus:
  - `role`, a declared `owner_acts.roles` name;
  - `kind`: `read` with method `GET`, only `in: path` and `in: query`
    params and no `body` member; or `stage`, `draft` or `confirm` with
    method `POST` and `body.mode` `json`. These rules apply to the values
    after version 2's tool validation normalizes them: `method` trimmed and
    uppercased, `in` and `body.mode` trimmed, and an absent `body` read as
    `json`. Action names compare trimmed, as version 2 compares tool names,
    both for uniqueness and where `completion.read` names an action. The
    fields inherited from the tool object are decoded exactly as version 2
    decodes them, null included (a null `description` or `body.mode` is
    accepted where version 2 accepts it); the session-action members `role`,
    `kind`, `protected`, `terminal_output` and `completion` never take null;
  - `protected: true` on a param, allowed only on an `in: body` param of a
    `stage` action; `true` is its only value, and an unprotected param omits
    it;
  - `terminal_output`, allowed only on a `confirm` action: 1 to 16 JSON
    pointers of 1 to 8 segments, each `/` followed by a member name in the
    manifest field-name grammar (`[a-z][a-z0-9_]{0,63}`) or by `*`, which
    matches every index of an array. The last segment is a member name. No
    segment is empty, numeric or escaped (`~` is refused), and no pointer
    repeats;
  - `completion`, required on a `confirm` action and refused elsewhere:
    `read`, naming a `read` action of the same role each of whose params
    names an input the confirm declares, so the read is built from the
    confirm's invocation; `ready` and `done`, one predicate each;
    and `stop`, 1 to 8 predicates. A predicate is
    `{"member": <name>, "in": [<1 to 16 values>]}`, where `member` is a
    top-level member name in the field-name grammar and each value is a JSON
    string, a boolean or an integer in the safe range (±(2^53−1)), with no
    repeat. Values compare by JSON type and value, so `true` and `1` are
    distinct, and a float, `1.0` included, is refused.

Every fault in `owner_acts` is `owner_acts_invalid`, except `owner_acts: null`,
which is `manifest_invalid` like any null member. An absent `owner_acts`
declares no owner-designated role. `owner_acts` in a version 2 manifest is an
unknown field, refused as version 2 refuses any.

An app publishes version 3 as a catalog variant beside version 2. Released
clients, which support version 2 at most, select version 2 and never see
`owner_acts`. The rollout and its re-pin cost are in
[owner-act delivery](owner-act-delivery.md#rollout-of-manifest-version-3).

## Manifest version 4

Authority: `test-vectors/app-manifests/app-manifest-v4-v1.json`, shared with
the naapp library. The Go interpreter and the Python reader read it.

Version 4 is version 3, `owner_acts` included, with one more per-tool `auth`
value, `"identity"`. Every other field and rule is version 3's, unchanged. An
identity tool is signed with the identity-only team-auth v2 envelope
([team-auth envelope v2, Identity-only requests](team-auth-envelope-v2.md#identity-only-requests)):
the `did_aw` claim in place of `team_id`, whose value is the caller's did:aw
(`X-AWEB-DID-AW`), or `""` for a local did:key identity. The claim is required
in both cases. The audience and path come from the app origin the dispatcher
builds, as for any signed tool. The request carries no team certificate,
grant credential, ID chain or standing statement. The app gets an identity
principal with no team, installation, role or grant authority. With a
non-empty `did_aw` it resolves that identity against AWID's current key; an
empty `did_aw` is the did:key alone, which an app must not treat as a stable
identity.

The rules, each refused as `manifest_invalid`, are checked before version 2's
rules for the same tool:

- `"identity"` is valid on a mutation or a read, and is trimmed as `"none"`
  is. In a version 1, 2 or 3 manifest it is an unsupported auth.
- An identity tool is an agent tool only. Its `invocation_contexts` are
  omitted, which means `["agent"]` for an identity tool, or exactly
  `["agent"]`; an empty, repeated or other context is refused.
- An identity tool declares no scopes (an empty list is allowed), so it adds
  none to the installation's.
- No surface tool, usage `snapshot_tool`, lifecycle tool, hook registration
  `tool` or hook production read may name an identity tool.

There is no fallback in either direction. A consumer never attaches a team
certificate or grant to an identity tool's request, never signs a tool with
an absent `auth` identity-only, and does not retry in another mode after a
refusal. An app refuses an identity tool's request that carries a team
certificate or grant. A grant never authorizes an identity tool.

An app publishes version 4 as a catalog variant beside its version 2 or 3
variants, which leave the identity tools out. A consumer that does not
support version 4 selects one of those, and never sees an identity tool.

### Installing for an identity with no team

A home that belongs to no team can install an app's identity tools for its
identity alone. A manifest fetched on first use is enough to trust here. The
request an identity tool sends is bound to the app's own origin and request
target, and it carries no team credential. So the worst a hostile manifest at
an origin the person named can obtain is a signature valid only at that
origin, for a request the person ran.

1. `aweb plugin install <origin> --identity` installs this way, and only with
   the explicit flag. It opens no team client, writes nothing to any
   membership and registers nothing on a team. A home in a team whose team
   has not installed the app may use it too: identity tools carry no team
   authority, and point 7 covers a later team installation. A plain
   `plugin install` from a home with no team is refused as `team_required`,
   naming `--identity`.
2. Discovery is unchanged: the catalog first and its highest supported variant,
   checked against the catalog's digest, version and app id, and the legacy
   manifest only when there is no catalog. The origin is the app's canonical
   origin with no path, https (http only on a loopback host). Discovery
   follows no redirect. The size limits, single-document parse, unknown-field
   refusal, reserved names and the full manifest validation, version 4's rules
   included, all apply as at any install.
3. The selected manifest must declare at least one identity tool. A manifest
   with none, whether any version 1 to 3 variant or a version 4 without one,
   is refused as `identity_tools_required`.
4. The home records the install, and nothing outside the home records it. It
   keeps `plugins/<app_id>/identity-install.json`, holding `app_id`, the
   canonical `origin`, `manifest_version`, `manifest_sha256` (the exact
   variant bytes), `catalog_sha256` (the catalog document's digest, when there
   was a catalog) and `installed_at`. Beside it, `manifest.json` holds the
   bytes. There is no approval, grant or team field. The record is written
   before the bytes, so an interrupted write never matches.
5. From an identity install, dispatch runs only the manifest's `"identity"`
   tools, signed identity-only, and its `"none"` tools, unsigned. A team tool
   is refused before any request as `team_installation_required`, and is never
   signed identity-only. `--team` is refused.
6. The record pins the digest. Dispatch uses the stored bytes only when they
   hash to `manifest_sha256`, and never fetches them again. Only
   `aweb plugin update <app> --identity` fetches again, through the same
   discovery. A different digest is shown as `app_manifest_changed` and
   replaces the record only when the person passes its exact digest with
   `--confirm-digest`.
7. A home has one installation per app id. `--identity` is refused as
   `app_installed_for_team` where the home already has a team installation of
   the app: the team's manifest already carries the identity tools, signed
   identity-only. A later team installation of the same app id from the same
   origin replaces the identity record; one from another origin is refused as
   `app_installed_for_identity`. A team installation's provenance is written
   last, so where it exists the team installation governs: an identity record
   an interrupted replacement left beside it is ignored by dispatch, and
   `plugin update --identity` is refused, and `plugin remove` removes only that
   record. `aweb plugin remove <app>` removes an identity install, its record
   and its bytes.

A grant seat can install nothing, and dispatches nothing.

## Variant discovery

Authority: `test-vectors/app-manifests/app-manifest-discovery-v1.json`.

An app that publishes more than one manifest version serves a catalog at
`<origin>/.well-known/aweb-app-versions.json`:

```json
{
  "catalog_version": 1,
  "app_id": "fixture",
  "variants": [
    {"manifest_version": 1, "url": "/manifests/v1.json", "digest": "sha256:<exact bytes>"},
    {"manifest_version": 2, "url": "/manifests/v2.json", "digest": "sha256:<exact bytes>"}
  ]
}
```

A consumer GETs the catalog and selects the highest `manifest_version` it
supports. A variant `url` is an absolute path, with no percent-encoding,
resolved against the install base, path prefix included: an app installed from
`https://apps.example/notes` serves its catalog at
`https://apps.example/notes/.well-known/aweb-app-versions.json` and a variant
`/manifests/v2.json` at `https://apps.example/notes/manifests/v2.json`. A
path that could escape the base is refused: dot segments, and any
percent-encoding. The consumer GETs that variant and checks
three things: the bytes hash to the catalog digest, they declare that version, and
they name the catalog's app id. Each variant is immutable: new bytes mean a
new digest. Only a missing catalog (404) permits the legacy
`/.well-known/aweb-app.json`. Any other catalog failure, and any failure of
the selected variant, fails discovery; nothing falls back to another variant
or to the legacy path. Catalog and variant fetches follow no redirects.

`aw plugin install` and `aw plugin update` discover this way. A failed
update keeps the installed manifest. An app that publishes v2 may also
serve a v1 variant's exact bytes at the legacy path, for released v1-only
clients. That v1 variant must be an agent-safe subset of v2. Its app and
events must equal v2's. Every v1 tool must be a v2 agent tool with an
identical mapping, since a v1 tool has no contexts and is always
agent-visible. Every v1 event emitter must be a v2 `app-event` key.
Publishers check this with `aweb_naapp.manifest.check_v1_variant`
(`v1_variant_incompatible`).

The shared naapp runtime (`aweb_naapp`) serves a v1 manifest at the legacy
path and publishes no catalog for it. For a v2 manifest it serves the
catalog, listing the exact bytes it serves at `/manifests/v2.json`, and no
v1 variant, so the legacy path is not found. It computes both once at
startup.

The manifest a deployment serves is its own. The committed manifest is a
template: it declares the kids and the purposes each signs, local event types
and the hosted `app.id` default, and commits no `did_key`. The runtime fills in
the deployment's `app.id`, its origin and each declared kid's `did_key`, derived
from the deployment's configured key, and serves the canonical bytes
(`aweb_naapp.manifest.fill_manifest`). One configuration therefore serves
byte-identical bytes on every replica. Event types, and the surface event
bindings that reference them, are named locally in the template, without an
`app.id/` prefix, because they resolve against the deployment's `app.id`; a
prefixed one stops every deployment from starting. A deployment must keep its `app.id` for
its lifetime, and rotates a key by adding a kid, which changes the digest every
team pins.

## CLI resident and grant access

See [CLI naapp access](naapp-access.md) for selected-home installation, resident
approvals, shared-store discovery and finite grant snapshots.
