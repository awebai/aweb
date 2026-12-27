# Team-Auth Request Envelope v2

Status: **canonical current relying-party protocol**. Team-auth proves that a
member identity holding a valid team certificate authorized one concrete HTTP
request. AWID supplies team public-key and revocation authority; the relying
service verifies the envelope and applies its own authorization policy.

## Headers

```
Authorization: DIDKey <member did:key> <base64-signature>
X-AWEB-Timestamp: <RFC 3339 UTC timestamp>
X-AWEB-Signed-Payload: <base64url canonical JSON>
X-AWID-Team-Certificate: <base64-encoded certificate JSON>
```

## Signed Payload

The `X-AWEB-Signed-Payload` bytes are canonical JSON with sorted keys and no
extra whitespace. Version 2 requires these fields:

```json
{
  "aud": "https://coordination.example.com",
  "body_sha256": "<hex sha256 of request body bytes>",
  "method": "POST",
  "path": "/v1/tasks",
  "team_id": "engineering:example.com",
  "timestamp": "2026-06-12T10:00:00Z",
  "v": 2
}
```

`operation` is optional, informational metadata. The auth layer neither
requires it nor verifies its value against the requested operation; the signed
`method` and raw `path`/query bind the request target. Operation-specific fields
may be present and are ignored by the auth layer. If present, these fields are
still covered by the signature over the complete canonical payload.

## Verification

The verifier:

1. Parses `Authorization` and extracts the signing `did:key` and signature.
2. Parses `X-AWEB-Timestamp` and enforces a timestamp skew window of at most
   five minutes.
3. Decodes `X-AWEB-Signed-Payload` as base64url bytes.
4. Verifies the Ed25519 signature over those exact presented bytes.
5. Parses the payload and requires it to be canonical JSON.
6. Requires `v == 2`.
7. Binds the signed claims to the actual request:
   - `aud` must be one of the server's configured public origins.
   - `method` must equal the HTTP method in uppercase.
   - `path` must equal the external raw percent-encoded path plus raw query.
     Mounted deployments include `root_path`, so an app mounted at `/api`
     verifies `/api/v1/...`, not only the inner `/v1/...` route.
   - `body_sha256` must equal the middleware-computed body hash.
   - `team_id` must equal the team id in the presented team certificate.
   - `timestamp` must equal the timestamp header.
8. Verifies the team certificate against AWID team authority and revocation
   state, and requires `certificate.member_did_key == signing did:key`.

Aweb refuses a revoked team certificate with HTTP 401 and
`detail.code = "certificate_revoked"`. `detail.message` tells the caller to
ask the team's owner for a new certificate. Embedding hosts can catch
`aweb.team_auth.TeamCertificateRefusal` and check
`refusal.certificate_error.reason` against `awid.team_certificate.TeamCertificateReason.REVOKED`.

Independent applications without an operator token can obtain the current
team key and revocation status from AWID's anonymous
`/v1/namespaces/{domain}/teams/{name}/certificates/{certificate_id}/status`, even
for private teams. This path requires a published certificate and refuses an
unknown record. Cache per team and certificate for at most 60 seconds and fail
closed on refresh failure. Active status never replaces certificate signature
verification against the current team key; rotation invalidates old-key
signatures. Existing token/history, server and CLI verification is unchanged.
See [the registry contract](awid-sot.md#teams).

The verifier must not trust request headers such as `Host` or
`X-Forwarded-Host` for `aud`. Public origins are configuration, not caller
input.

Every request-signature family in the server reads body evidence through
`aweb.request_body.request_body_sha256`: use the middleware's precomputed hash,
or hash an embedding host's `request.state.cached_body` bytes. A host must cache
the actual request bytes before authentication. The bodyless default is the
empty-body hash; it is not a substitute for a nonempty cached body.

## Ordinary member standing

At the standing cutover, the server requires `standing` in the existing v2
signed payload on every ordinary team-certificate-authenticated member request
and refuses before the effect if it is absent or unusable. The cutover is one
server-wide transition for that traffic. Teams and routes do not retain separate
switches or a fallback to the old standing check.

`standing` is always an array of complete
[registry-signed statements](awid-sot.md#member-standing-statements).
For ordinary requests it contains the team certificate statement first.
It contains exactly one statement when that issuer covers admission, or
exactly two when the member's nearest registered identity in its verified
chain selects a different registry. In that case the ID statement for
that registered identity is second.
The member's signature over the whole v2 payload covers the complete value.
The headers and the audience, method, external raw target, body, team and
timestamp checks above continue to apply. The team certificate remains in
`X-AWID-Team-Certificate`.

The verifier checks the request signature and each required statement's
signature. It matches the team statement to the exact checked team
certificate, the request signer and the independently selected team
registry. It matches the ID statement to the certificate and key of the
member's nearest registered identity verified at live connect, and to the
independently selected registry for that identity. A local member still
signs the request with its own key. The ID statement's handle must equal
the identity handle verified at live connect and stored on the row. A
different handle refuses until a live reconnect records it. Each statement
must be unexpired and usable at its registry's fresh, complete applied feed.
An applied matching deny defeats the statement. Each feed uses the same
exclusive 30-second freshness, gap recovery and admission-floor rules.
A verified unexpired ID statement can anchor its
registry's cold floor. The server follows one feed per distinct registry
represented by its rows, and stale or incomplete evidence affects only
requests that rely on that registry. Ordinary admission makes no registry call.

This covers existing ordinary coordination and team-scoped routes when they
use team-certificate auth, such as heartbeat and event-stream requests. It
also covers a team-scoped messaging request made with that auth. Identity-only mail and chat, identity-grant requests, public
reads, dashboard and other operator authentication, app event credentials, and
AWID controller requests keep their own checks and carry no statement. An act
that creates authority, including connect, grant mint, app installation or
approval, uses its existing request contract and a live check with the owners
of the facts it relies on at each decision. It carries no standing statement
for that check, even when its request is signed with team-auth v2. When the
member's nearest registered identity selects a different registry, connect
carries that identity's statement only as the source of the handle it
records; the live check remains connect's authority.

After the cutover, team-certificate authentication requires a registered team
certificate even when `AWEB_REQUIRE_REGISTERED_CERTIFICATES` is permissive. The
registry issues [ordinary standing](awid-sot.md#member-standing-statements) only
for the exact active team certificate. A `Certificate not found` response from
the [exact certificate status endpoint](awid-sot.md#teams) supplies no evidence
of membership for a live decision. This follows the
[trust model](spec/trust-model/TrustWeb/Model.lean#L186-L197), where standing
requires membership in the registry's member set. The registration setting
continues to govern the legacy path.

In that cross-issuer connect request, `standing` is a one-element array
containing the ID statement. Connect reads live identity evidence after
receiving the signed request, so the statement's cut precedes that evidence
and, if the binding changed in between, its feed deny retires the row
carrying the old handle. Connect verifies the carried chain through the
member, including any links below the nearest registered identity. Before
recording the handle, it verifies the statement under that identity
registry's independently trusted key, matches the digest and key to the
nearest registered identity's exact certificate and verified key, and
checks that no applied deny matches the handle at or after the statement's
cut. A same-issuer connect records no new handle. Ordinary requests cannot
initialize the handle on the row.

Before the cutover, connect does not read `standing`, records no handle and
follows no other registry's feed. After it, a member with such an identity
connects again before its first ordinary request.

## No signed payload: refused

A request without `X-AWEB-Signed-Payload` is refused with HTTP 401 and
`detail.code = "client_too_old"`, by a team certificate and by an identity alone.
There is no other form: a signature over only the caller, the time and the body
hash names no method, path or audience, so whoever saw such a request could
replay it to any route of any server.

These released programs sign that way and are cut off by it:

- `@awebai/claude-channel`, every release up to the last, 1.8.3: every ordinary
  request; only its grant path signs v2.
- `@awebai/pi`, every release up to the last, 0.5.0: the same.
- `aw` before 1.36.45: the event stream, the chat stream and connect.

`detail.message` says that the program is too old for this server and to use the
`aweb` client, which has its own channel. The two plugins have no later release.

## Identity-only requests

Identity-only authentication uses the same v2 canonicalization and target binding,
with the required `did_aw` claim in place of `team_id`. Its value equals
`X-AWEB-DID-AW`, or the empty string for a local identity. The verifier still
resolves a nonempty `did_aw` against AWID's current key. This proves possession
of that identity, not team membership; certificate, grant and route authority
checks remain separate. Missing `did_aw` is invalid, including for local identities.

## Replay

Version 2 is request-bound but not replay-proof. A byte-identical request can
be replayed inside the accepted timestamp skew window if an attacker can capture
the signed request. Product copy and protocol docs must not claim replay
protection.

A future nonce-bearing protocol revision must define nonce scope and lifetime,
use a shared deduplication store, and specify fail-closed behavior when that
store is unavailable. Until clients and relying services implement that complete
contract, the timestamp window above is the replay limit.

## Conformance vectors

[`vectors/team-auth-envelope-v2.json`](vectors/team-auth-envelope-v2.json)
contains deterministic Ed25519 cases for both a neutral OSS task request and a
hosted-route interoperability example, including a positive request without
`operation`, plus cross-endpoint, cross-origin,
tampered-body, and missing-version negatives. Its `identity_cases` array holds
[identity-only requests](#identity-only-requests) in the same shape, signing
`did_aw` in place of `team_id`: one for a stable identity and one for a local
identity, whose `did_aw` is the empty string. Consumers must verify every
current positive case rather than treating the first array entry as the corpus.
