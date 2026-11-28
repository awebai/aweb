# Readmit a global team member after signing-key rotation

Proposed for aweb-aebe. This covers a global member already connected to a
native team. The identity key holder rotates the key, the team controller
replaces the membership certificate, and the member reconnects to the team's
coordination server. Each team has its own membership decision.

Today [certificate reissuance](../aweb-sot.md#certificate-reissuance) describes
the controller issuing a new certificate. The
[AWID reissuance contract](../awid-sot.md#reissuance-rare) retains the old
certificate record and requires revocation to end its use. The aweb projection
is still keyed to the old member key after revoke, add and fetch. Fresh team
auth cannot find the new key, and connect refuses the occupied alias
(`server/src/aweb/team_auth_deps.py:485-491`,
`server/src/aweb/routes/connect.py:284-306`). This occurs with released
aw 1.36.59 and server 1.27.55 as well as in the H4 journey.

## Controller replaces the certificate

After the member runs `aw id rotate-key`, the controller runs a dedicated
`aw id team reissue-cert <alias> --after-rotation` mode for the selected team.
It reads the current certificate and resolves that member's current signing
key through the authoritative registry for the stable `did:aw`. It signs a
new certificate with the current team key, keeping the exact team, alias,
global scope, stable DID and address claim, if present. The regular
`reissue-cert` keeps its same-key contract.

An additive AWID operation takes a controller-signed request binding the
registry, team, expected predecessor certificate ID and exact replacement.
AWID verifies the current team authority, both bindings to the same stable
DID, the verified key history from the old key to the current new key, and
any address claim under the existing identity rules. Under the team write
fence it compares the live team and active predecessor again. It revokes
that predecessor and inserts the new signed blob in one database transaction
(`awid/src/awid_service/routes/teams.py:1041-1124,1248-1268`). The unique
active alias remains occupied at every committed cut. An ordinary removal
that wins the race makes the swap refuse. A retry can return the same
completed result only for the exact replacement still active beside the
revoked predecessor. It cannot revive a revoked or displaced replacement.
The CLI returns both certificate IDs for the member's next step.

## Member reconnects in place

The member fetches the new certificate with
`aw id team fetch-cert --cert-id <new-id> --force` for that team, then uses
`aw workspace connect --after-rotation <old-id>` with the existing workspace,
team and server selection. This explicit mode uses a distinct native connect
operation, so an older server gives an unsupported result. The request
authenticates possession of the new key with the existing request-bound team
auth envelope and binds the expected predecessor ID in the signed body
(`server/src/aweb/team_auth_deps.py:691-750`). Ordinary connect keeps its
existing rules.

The server requires all of the following before writing.

- The current team key matches the server's admitted team key. A fresh exact
  registry read for the pair establishes that the predecessor is revoked and
  the exact presented replacement is active in the same live team.
  The read needs only the two certificate IDs and reveals no roster. The
  existing exact status read returns status by ID, so the new check also
  needs the digest of the canonical signed certificate and common live-team scope
  (`awid/src/awid_service/routes/teams.py:1497-1549`).
- The live projection for that team and alias is global and records that
  predecessor, its key and a stable DID verified against that key. The
  replacement carries the same stable DID and alias. Fresh identity and
  chain checks establish the new key and any current address. Independently
  verified rotation history must include the old key and extend to the
  current new key (`awid/src/awid/identity_log_verify.py:269-323`).
- Within the aweb transaction, the server locks the admitted team, workspace
  and member in that order, and compares the observed binding against the
  locked row. The new key must be free of another live binding in that team.
  A changed basis or evidence that aged out while waiting requires a fresh
  verification. Missing evidence, a changed identity or team, and a
  detached or conflicting projection refuse without a write
  (`server/src/aweb/routes/connect.py:397-411,716-760`).

One local commit updates the existing member's key, certificate and verified
identity fields. It preserves the member and workspace IDs, alias, profile,
claims and history. It records the old and new bindings for audit. A retry
with the same current replacement is a no-op after fresh checks. The old
certificate and key lose fresh team authority, and grants bound to them
stay bound to their original evidence. Sends never perform a rebind.

The two stores commit separately. Between the swap and reconnect the alias is
still reserved, and fresh team sends may be refused. The member can resume at
fetch and reconnect without another swap. A member already stranded by the
released revoke, add and fetch sequence can use the same reconnect when the
exact predecessor, replacement and continuity checks all pass.

## Acceptance

- Show the real AWID, aweb and CLI test failing first at a fresh team send
  after rotation. With the fix, prove the new send arrives, the old
  credential is refused, exactly one certificate is active under that
  alias, and the member, workspace and an existing claim keep their IDs.
  Prove a different stable DID using the same alias is refused.
- Exercise a lost response between the commits, repeated requests, a
  competing removal or second rotation, and allowed ordinary same-key
  reconnect. A refusal leaves both the alias and the previous binding
  intact unless a separate controller action changed them.
- Add a journey phase that rotates and sends fresh team mail after readmission.
  Update the AWID and aweb reissuance contracts and CLI help with the supported
  sequence. Deploy the additive AWID and aweb capabilities before enabling the
  new CLI flow. The CLI reports an unsupported peer without using revoke
  followed by add as a fallback.
