# AWID controller request binding

Namespace and team controllers retain their existing authority. Controller
possession does not establish identity custody or permit a member to register or
revoke certificates. This HTTP envelope covers every written field in
header-authenticated namespace, team and address mutations, and is the only form
in which a registry takes them.

## Covering wire

`Authorization: DIDKey <controller did:key> <signature>` signs canonical UTF-8
JSON bytes carried in base64url `X-AWEB-Signed-Payload`. Required fields are the
existing operation-specific claims (`domain`, `operation`, and the route's name,
team name, certificate ID or preconditions) and:

```json
{
  "v": 2,
  "type": "aweb.awid-controller-request",
  "aud": "https://registry.example.com",
  "method": "POST",
  "path": "/v1/namespaces/example.com/teams",
  "body_sha256": "<SHA-256 of exact HTTP request body bytes>",
  "timestamp": "<X-AWEB-Timestamp>"
}
```

Every field is required, canonical bytes must match exactly, and extra claims
are refused. `method` is uppercase; `path` is the external raw path plus raw
query, including a mount prefix and percent-encoding. The `aw` and Python
clients address a registry by its origin and refuse a registry URL with a path,
so they do not write to a registry served under a path prefix. Timestamp skew
remains 300 seconds. Controller requests cannot use the team-auth
v2 purpose, and team-auth refuses the AWID purpose.

A request without `X-AWEB-Signed-Payload` is refused with 401 and the code
`covering_request_required`. That is what a client of the older form meets: it
signed only the operation's claims and the timestamp, so whoever saw a request
could send it again with another body. The first versions that write every
controller request in this form are aw 1.36.59, aweb 0.1.0 and the Python
package awid-service 0.5.40; an earlier aw or package has to be updated. Two
requests changed again in 0.5.44: creating a team signs its key
(`team_did_key`), and replacing a team's key signs the key it replaces
(`expected_team_did_key`). So no aw creates a team or replaces a team's key
here. aweb creates teams, and the package from 0.5.44 on does both.
The refusal changes no read: a team's reads and an identity's full record still take
the path signature, without a signed payload.

`aud` must be a canonical origin from `AWID_PUBLIC_ORIGINS` (comma-separated), or
an embedding's explicit `app.state.awid_public_origins`. It is never derived
from Host or forwarded headers. A registry run as its own service, or through
`create_app`, does not start without one, since it could take no controller
request; the error names the setting. An embedding that mounts the routes with
`mount_registry` and gives no origin answers these requests with 503.

Parent authorization has its own `X-AWEB-Parent-Authorization`,
`X-AWEB-Parent-Timestamp`, and `X-AWEB-Parent-Signed-Payload`. It binds the same
HTTP request body, method and path, with its parent authorization operation.
Existing atomic-claim and DID-log proofs are separately versioned signed body
artifacts; they retain their existing canonical bytes and authority checks.

## Certificate records

Every new certificate registration requires the
complete team-signed certificate blob. ID, team, team key, member key, optional
stable DID and address, alias and scope must match the verified blob. Missing or
mismatched blobs are refused; historical blob-free records remain readable and
retain the existing explicit reissue-required response when fetching the blob.
The certificate's optional stable DID remains controller-asserted; this change
does not add an independent stable-identity verification claim.

## Measurement

On the standing registry, `create_team` names `team_did_key` in its signed
claims. `rotate_team_key` names both `expected_team_did_key` and
`new_team_did_key`. The [team operations](awid-sot.md#teams) describe the
initial key act and the locked rotation precondition.

The older form was accepted beside this one until its cutoff, which Juan chose
on 24 December 2026: from 10 to 24 December the public registry had accepted no
controller write in it. A team-key act stored earlier in the older form stays
readable and verifiable.

Each successful request increments `app.state.controller_auth_counts` once per
signed form and operation, including a distinct parent operation where used,
keyed by the sending client's family. Each key's cumulative count is reported
at one and powers of two, following AWID's existing service-exemption metric
convention, as one structured line:

```
event=<event> metric=<event> value=<count> operation=<operation> client=<client> form=<form>
```

| event | form | counts |
|---|---|---|
| `awid_controller_auth_accepted` | `covering` | controller writes and team reads signed in the covering form |
| `awid_path_signed_read_accepted` | `path` | team reads signed with the path signature |

`client` is one of three
families: `aw/<version>` when the User-Agent is exactly aw's
`aw/<version> (<os>/<arch>)`, `python-httpx` for the Python client, and `other`.
Each worker process tracks at most 16 distinct aw versions and counts any later
one as `aw/other`: any key can sign an accepted read, so a claimed version must
not grow the counter or the log without bound. The raw User-Agent is never
emitted. Invalid proofs and refused requests are
not counted. Only these closed values are emitted: no domains, caller
identifiers, bodies or credentials. The counts are per worker process. There is
no public metrics endpoint or new telemetry SDK.

Private-team reads use the same covering envelope with operation `read_team`;
[awid-sot.md](awid-sot.md#signed-team-reads) states the claims and which key
each read admits.

The published aw 1.36.43 always sends the blob. Cloud's production registration
wrapper also supplies a minted or validated persisted blob on every call;
its paired change refuses an empty blob before calling the registry. Historical
test evidence is seeded as old data, rather than creating a new unsigned record.
