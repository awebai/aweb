# App task authorization and transport

Status: **draft contract** (C2, aweb-acgg.8). The page side is
[page-actions.md](page-actions.md). The design is
[agent-pages.md](https://github.com/awebai/naapp/blob/main/docs/design/agent-pages.md) §4 and its
[wire sketches](https://github.com/awebai/naapp/blob/main/docs/design/agent-pages/contracts.md).

This contract defines what a team member signs to let an installed app
request a task on the member's behalf, the task body that signature binds, and
the credential the app sends the request with. The aweb server does not run a
task service.

## Model

- **The member authorizes.** A member signs one `aweb.app-task-authorization`
  for one task. It names the app, the installation, the request, the target,
  the exact task body and an expiry. The app never holds the member's key and
  cannot change any of those values.
- **The app transports.** The installed app sends the request with its own
  registered key, under the `app-request` purpose. The transport proves which
  app and installation delivered it, not who asked.

## Canonical JSON and digests

Every signed or hashed object in this contract uses AWID's canonical JSON
(`awid/src/awid/signing.py`, `canonical_json_bytes`): keys sorted, no
insignificant whitespace, UTF-8 without escaping non-ASCII, and safe integers
only (magnitude at most 2^53−1). Floats, `NaN` and `Infinity` are refused.
Duplicate keys are refused on input. A verifier re-canonicalizes what it
parsed and requires the exact bytes it received.

Two digest spellings are used, each in fixed places:

| Spelling | Where |
| --- | --- |
| Bare lowercase hex, 64 characters | Values bound inside signatures and transport: `task_body_sha256`, `body_sha256`, the approval `request_sha256`. |
| `sha256:` followed by 64 lowercase hex | Digests that appear in page data and task metadata: `proposal_sha256` and bundle digests ([page-format.md](https://github.com/awebai/naapp/blob/main/docs/page-format.md)). |

A field never accepts the other spelling.

## 1. Task authorization, `aweb.app-task-authorization/1`

### Payload

```json
{
  "v": 1,
  "type": "aweb.app-task-authorization",
  "aud": "https://app.aweb.ai",
  "app_origin": "https://pages.example.com",
  "team_id": "backend:acme.com",
  "app_id": "pages",
  "installation_id": "inst_01JB…",
  "installation_generation": 3,
  "external_request_id": "act_9f2c…",
  "actor_did_key": "did:key:z6Mk…",
  "certificate_id": "…",
  "target_dids": ["did:aw:…"],
  "task_body_sha256": "<64 hex>",
  "action_id": "request-cleaner",
  "proposal_rev": null,
  "proposal_sha256": null,
  "issued_at": "2026-10-20T12:00:00Z",
  "expires_at": "2026-10-21T12:00:00Z",
  "nonce": "<32 hex>"
}
```

| Field | Rule |
| --- | --- |
| `v`, `type` | Exactly `1` and `"aweb.app-task-authorization"`. |
| `aud` | The task service's public origin, in canonical origin form: `require_canonical_server_origin` (`awid/src/awid/log.py`) returns it unchanged. |
| `app_origin` | The installed app's origin, in the same canonical form. |
| `team_id`, `app_id` | The team and the installed app. |
| `installation_id`, `installation_generation` | The installation and its generation at signing (F6). The generation is a safe positive integer. |
| `external_request_id` | `^[A-Za-z0-9._-]{1,128}$`, chosen by the app, unique per originating member within the installation. A pages naapp allocates it when it prepares the intent ([page-actions.md](page-actions.md) §3.1). |
| `actor_did_key` | The signing member's `did:key`. It equals the certificate's `member_did_key`. |
| `certificate_id` | The signing member's team certificate. |
| `target_dids` | The principals who may answer (the task body below): for a decision request, the task's `eligible_dids`; otherwise `[assignee_did]`. 1–16 distinct principal DIDs, sorted. The member's signature binds the whole set. |
| `task_body_sha256` | Bare hex SHA-256 of the canonical bytes of the `task` object (the task body below). |
| `action_id` | The page action that produced the request, `^[A-Za-z0-9._-]{1,128}$`. |
| `proposal_rev`, `proposal_sha256` | Both `null`, or both set: a safe non-negative integer and a `sha256:` digest. Set when the request asks a person to decide a proposal. |
| `issued_at`, `expires_at` | RFC 3339 UTC, `Z`, second precision. `expires_at` is after `issued_at` and at most 24 hours later. |
| `nonce` | 32 lowercase hex characters (128 random bits). |

No other field is accepted.

### Signing

```text
signing bytes = "aweb.app-task-authorization/1\n" || canonical_json(payload)
signature     = Ed25519(member signing key, signing bytes)
```

The prefix ends in one literal newline byte. The signature is base64url
without padding, with exactly one accepted encoding, as in
[principal-attestation.md](principal-attestation.md) "Signed bytes". The
prefix differs from every other signed artifact, so a task authorization never
verifies as a team-auth payload, an attestation or another record.

On the wire the authorization is:

```json
{"payload": { … }, "signature": "<base64url>", "certificate": "<base64 certificate JSON>"}
```

`certificate` uses the same encoding as the `X-AWID-Team-Certificate` header
of [team-auth-envelope-v2.md](team-auth-envelope-v2.md).

Self-custodial members sign with `aw`. Hosted custody signs for the member it
holds, only for an act that member performed. In both cases the app receives
the signed object with the member's own request, and must check that its
`actor_did_key` and `certificate_id` equal the verified signer of that
request before persisting it.

### The task body

```json
{
  "task": {
    "title": "Review a page request",
    "description": null,
    "assignee_did": "did:aw:…",
    "app_request": {
      "external_request_id": "act_9f2c…",
      "resource_ref": "pg_4hd…",
      "action_ref": "request-cleaner",
      "proposal_rev": null,
      "proposal_sha256": null,
      "choices": null,
      "fields": null,
      "eligible_dids": null,
      "role": null
    }
  }
}
```

| Field | Rule |
| --- | --- |
| `title` | 1–200 runes, with no control character (Unicode `Cc`) and no bidi control: U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069 (the set manifest role labels refuse). |
| `description` | `null`, or 1–2,000 runes with the same character rule. |
| `assignee_did` | The target's principal DID: the `member_did_aw` of the target member's current certificate when it carries one, otherwise its `member_did_key`. |
| `app_request.external_request_id` | Equals the authorization's. |
| `resource_ref`, `action_ref` | Opaque references, `^[A-Za-z0-9._-]{1,128}$`. |
| `proposal_rev`, `proposal_sha256` | Equal the authorization's. |
| `eligible_dids` | Required on a **decision request** (one whose `proposal_rev` and `proposal_sha256` are set) and `null` otherwise: 1–16 distinct principal DIDs, sorted, of individually designated people, including `assignee_did`. Frozen at create: they are who may answer. |
| `role` | On a decision request, the role name (`aweb_naapp.roles` grammar: dot-separated lowercase segments, at most 128 bytes) the eligible set was resolved from, or `null` when the target named the principals directly. `null` on any other request. The app is the installation's own; hosts show the pair (app, role). |
| `choices` | `null`, or 1–10 objects `{value, label}` that an answer may choose from, in display order: `value` matches `^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`, `label` is 1–4,096 runes with no control or bidi character, and both are distinct across the list. They are a decision card's options ([page-format.md](https://github.com/awebai/naapp/blob/main/docs/page-format.md) §5), copied unchanged. Signed through `task_body_sha256`, they are what the person is shown, so a page cannot relabel an option. |
| `fields` | On a decision request, 1–32 objects `{field, label, format}` in display order, and `null` otherwise: `field` is the record property shown (1–128 characters, the same literal name as a page binding), `label` what the person reads (1–200 runes, the `title` character rule), `format` one of `text`, `date`, `number`, `money_minor`. `field` and `label` are each distinct. Signed through `task_body_sha256`, they bind what the person reads next to each value ([page-actions.md](page-actions.md) §5). |

Unknown fields are refused at every level, and so is a task with no canonical
form, such as one with a lone surrogate in any string. `task_body_sha256` is the hex
SHA-256 of `canonical_json(task)`.

**Content rule.** A task is team-visible, like everything else the team works
on. No task field carries a capability, token or link: not the title, the
description or the references. A task service cannot detect a violation;
the app is responsible for it. Assignment grants no access to the
app's resources: the assignee reads them with its own credentials.

## 2. App transport, purpose `app-request`

The installed app sends task requests with a key its manifest declares for
the `app-request` purpose (`app_keys`, manifest v2). It is one more purpose of
the app credential family whose other purposes
`server/src/aweb/app_credentials.py` verifies, and uses the same headers:

```text
Authorization: AWEB-App-Request DIDKey <did:key> <signature>
X-AWEB-App-ID, X-AWEB-App-Key-ID, X-AWEB-Team-ID, X-AWEB-Timestamp, X-AWEB-Signed-Payload
```

The signed payload is the family's payload with the installation bound:

```json
{
  "v": 1, "auth": "app-request", "aud": "<task service origin>",
  "method": "POST", "path": "<task service path>",
  "team_id": "…", "app_id": "…", "kid": "…", "did_key": "did:key:…",
  "installation_id": "…", "installation_generation": 3,
  "body_sha256": "<64 hex>", "timestamp": "2026-10-20T12:00:00Z"
}
```

The signature covers the canonical payload bytes, as for every purpose of the
family. The `auth` field separates the purposes: an `app-event`,
`app-grant-read` or `hook-resolve` credential never passes the `app-request`
verifier, and an `app-request` credential passes no other. The key must be
registered for `app-request` under the installation's current digest, the
installation must be active, and `installation_generation` must equal its
current generation.

## Conformance vectors

- `docs/vectors/app-task-authorization-v1.json`: payloads, signing bytes,
  signatures under a fixed test key, the task body digest, and refusal cases.

`aweb_naapp` builds and verifies the signed artifacts, and `aw` signs task
authorizations for self-custodial members. Both run the vectors.
