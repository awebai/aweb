# Team room v1


The team room stays as it is until the product spec defines threads.

## Model and authority

There is one append-only room per team at the selected messaging service. It is
server-readable. Every current member may read retained history and post.
**Posts are visible to current and future team members and to the service
operator.** Joining exposes existing room history. Removal or certificate
revocation ends subsequent service access within the team-auth cache bound.
A copy already fetched remains with its reader.

Custody and controller authority remain separate. Fully Hosted teams use their
existing hosted controller; BYOT teams use their existing customer controller.
The team controller authorizes membership, not a new room identity or a
member's signing key. A local member signs as its `did:key`; a global member
signs as its current `did:key` with its verified `did:aw`. A custodial actor
uses that actor's existing hosted signing operation. There is no room address,
room key, shared team signer, or new authority to enroll members.

The governing separation of membership, signing and routing authority is in
[identity and messaging](../identity-messaging-contract.md#authority-boundaries).
Existing conversation IDs are not authority and existing signed messages are
never moved into a room.

## Admission on every request

HTTP read and post use the existing
`team_identity_with_grant_scope("chat.read")` and
`team_identity_with_grant_scope("chat.send")` dependencies respectively. These
reuse current certificate verification, member resolution and grant validation;
there is no room ACL cache or room membership projection. Metadata and exact
message reads require `chat.read`. A grant's actor is its subject, never its
session key. A mail-only grant is refused. The room adds no grant scope or
change to the existing path-to-scope mapper.

The CLI discovers the room through metadata before signing a post, so
`aw room post` requires both `chat.read` and `chat.send`. A `chat.send`-only
grant can submit an already signed post directly to the HTTP post endpoint
when it already knows the room ID; it cannot discover that ID through metadata.

The production entry points being reused are
`server/src/aweb/team_auth_deps.py:305-335,351-361` and
`server/src/aweb/identity_grant_auth.py:203-258`. Their current registry/cache
rules remain authoritative; room-specific TTLs or outage fallbacks are absent.

For hosted MCP, ordinary trusted-proxy authentication remains responsible for
binding the actor and team. The new room adapter additionally checks current
membership through the existing certificate-revocation enforcement before
each operation. It refuses missing/ambiguous team context, inactive/deleted
actors and a stripped membership. It does not accept a caller-supplied actor
or team as authority. Use the production check in
`server/src/aweb/identity_auth_deps.py:179-236`, not a copied revocation check.
If existing trusted-proxy evidence cannot establish current membership, refuse
room access rather than changing existing MCP authentication.

“Team-local” means access through a verified membership in this team at this
service. An identity with an external address and a valid local membership is
still a member. A foreign principal without that membership, a remote
conversation participant, public team visibility and a federation delivery
envelope confer no room access. No federation room endpoint exists.

## Additive HTTP surface

All endpoints resolve the team from authenticated context. The room's UUID is
a service-created identifier, stable across process restarts and never reused
for another team. An authorized metadata read may lazily provision the empty
room metadata row; this creates no message, event or recipient delivery.

| Operation | Request | Result |
| --- | --- | --- |
| Metadata | `GET /v1/room` | `team_id`, `room_id`, `confidentiality: "server_readable"`, `history_visibility: "current_and_future_members"` |
| History | `GET /v1/room/messages?after=<cursor>&limit=<n>` | `messages`, `next_cursor`, `has_more` |
| Exact read | `GET /v1/room/messages/{message_id}` | One original post in the caller's room |
| Post | `POST /v1/room/messages` | Original stored post, including IDs and server receipt time |
| Pending notices | `GET /v1/room/notices?limit=<n>` | Caller's `pending_count`, `notices`, `has_more` |
| Notice acknowledgement | `POST /v1/room/notices/{message_id}/ack` | Idempotently clear only the caller's notice |

History is oldest-first, using a server-assigned monotonic sequence and keyset
pagination. Default limit is 50, maximum 200. A cursor binds its team and room
and is validated on every read; it is never an access token. A cross-room or
malformed cursor is refused. A page of exactly `limit` entries is not evidence
of completeness; clients follow `has_more` and `next_cursor`.

Missing authentication is 401; ordinary revoked-certificate refusals retain
the production team-auth 401 (`server/src/aweb/team_auth_deps.py:239-247`).
Missing membership or grant scope is 403;
unavailable authoritative membership evidence is 503; a message outside the
selected room is 404. Invalid envelope shape, timestamp or binding is 422;
an invalid post signature is 403; conflicting message ID reuse is 409. These
are room statuses, not changes to existing mail/chat statuses. Record
the underlying authorization/verification error through the existing logging
path, without logging post bodies or private key material.

A native current-membership refusal keeps the HTTP string `detail` as
`Room requires current team membership` and carries the parallel `reason`
`team_membership_not_current`. The string is the released `aw room read`
compatibility value.

## Existing signed-message envelope

Reuse the existing plaintext message envelope and canonical signing bytes
(`cli/go/awid/signing.go:88-122,448-490`) with `type: "chat"`. No new signing
family, message type, existing mail/chat validator or envelope is introduced.
An illustrative signed payload is:

```json
{
  "body": "The announcement",
  "conversation_id": "<room UUID>",
  "from": "<authenticated address or member alias>",
  "from_did": "<authenticated member did:key>",
  "from_stable_id": "<verified did:aw, omitted for local members>",
  "message_id": "<sender UUID>",
  "subject": "Release update",
  "timestamp": "<RFC3339 timestamp>",
  "to": "team-room:<exact authenticated team_id>",
  "to_did": "",
  "type": "chat"
}
```

The post request carries `room_id`, `signature`, `signing_key_id` and the
original `signed_payload` string. The server derives content and sender from
those signed bytes. It verifies the Ed25519 signature, authenticated sender
key/stable ID, exact signed team target, `conversation_id == room_id` and
the selected room's ownership before storage. A room target is a typed team
selector, not a DID or routable address; `to_did` is empty. The signed
`team-room:` target and exact room/team bindings distinguish this from
recipient-addressed chat and prevent cross-room replay. That target is outside
the ordinary alias, address and DID namespaces, and the existing chat validator
requires its signed target to match its actual recipients
(`server/src/aweb/routes/chat.py:194-218`). No existing resolver gains a
room-target interpretation. Extra delivery/wait/attachment
semantics are not accepted by this new surface.

Preserve the original signed payload and signature without normalization.
Readers verify those bytes and require displayed content, sender, message ID,
room ID and team target to match. Signature validity alone does not prove
current membership, global key continuity, or a human attribution.

All room posts have a unique `message_id`. After authenticating and checking
the signed bindings, an exact replay returns the original stored post without
changing its sequence, receipt time or carrier. Reusing an ID for different
signed bytes is 409, including a cross-room collision; no foreign post is
returned. Fresh ingestion applies the shared timestamp-skew rule. Reading or
retrying an already accepted exact post does not expire it; request
authentication still has its ordinary fresh timestamp requirement. Signature,
binding and timestamp failures have no post effects.

## Accountability carrier

Reuse `X-AWID-ID-Chain`, authenticated after ordinary sender authentication by
`server/src/aweb/id_chain_auth.py:30-70`. Store the admitted chain in a JSONB
column beside the message, outside the signed bytes, as `messages.id_chain` and
`chat_messages.id_chain` do.
Return it unchanged on history and exact reads. Grant admission binds it to
the subject as in `server/src/aweb/identity_grant_auth.py:212-217`.

Readers re-verify the stored chain against the post's `from_did` and verified
stable ID using the existing verifier/current evidence. A carrier is neither
a new sender identity nor independent proof of responsibility. Extend
`aw who --message-id` to find an exact room post through the room read API
and pass it through that same verifier; do not add room-specific attribution
fields or alter existing mail/chat results. Existing mail lookup errors must
not be disguised as a room lookup or a missing message.
`aw who --room --message-id` selects the room directly, so a chat-only grant
needs no mail scope and IDs that also occur in mail remain unambiguous.

## CLI, channel/Pi and hosted MCP

`aw room read` and `aw room post --subject ... --body-file ...` use normal
identity-home and team selection. The room and post help and the MCP
`room_post` description and result metadata disclose that posts are readable
by the service operator and all current and future team members.
`room_read` returns the signed records under the same history policy.
CLI reads and posts omit the disclosure and keep no first-use marker.
JSON stdout contains one document.
Direct self-custodial MCP callers supply `signed_post` in
the same HTTP post shape; the service never signs on their behalf.

Terminal, channel and Pi agents read full posts through these CLI commands.
Hosted MCP signs as its authenticated
custodial actor through the existing hosted signer, then calls the shared
room service. No direct unsigned MCP insert is accepted. Existing MCP tool
names, descriptions, original result blocks and authentication behavior remain
unchanged. The bounded hosted-nudge addition is described below.
Hosted adoption consumes the canonical migrations packaged in the public
`aweb` distribution; it does not require a copied migration chain.
Operator-specific overlays, if any, remain the operator’s responsibility.

The CLI exposes no room `--e2ee` flag. The server and MCP reject explicit
E2E tool/request intent with `room_e2ee_unsupported`; there is no plaintext
retry. Do not claim confidentiality from the operator. The existing E2E
contract uses per-recipient wraps, rejects unsupported federated groups, and
gives a mixed-custody group its least-private participant's confidentiality
floor ([E2E contract](../e2e-messaging-contract.md), lines 35-39, 268-289).
V1 adds no encrypted room key distribution or historical rewrapping.

## One light notice per post

The initial post transaction creates a notice for every current active team
member except the posting subject, with unique `(message_id, recipient_agent_id)`.
Exact signed retries add no notices. A future member gets the retained history
but no historical notices. `room_post_notices` stores these independently of mail
and chat and cascades team/agent deletion; soft removal also clears notices.
Cleanup is storage housekeeping, never membership authority.

The existing per-agent SSE stream adds `actionable_room_post`: room/post IDs,
team and recipient IDs, signed sender identity/label and subject, with no body.
Opening the stream retains its existing `events.read` grant requirement; each
room snapshot additionally requires `chat.read` and current membership, proved
with the existing production certificate/grant validators and registry cache
bounds for the admitted subject. A stream re-proves membership only when it has
room content to emit and its last successful proof is 60 seconds old; it never
emits room content on an older proof, and a failed proof emits none. The
opening request signature and timestamp are not replayed as a new request at
each snapshot.
Room admission failures or unavailable authority expose no notices. Other event
shapes and the transport remain unchanged. The broker uses the existing chat
receive capability, which has the same `chat.read` authority.

Channel-core fetches the exact original post without acknowledging, verifies its
signature, room/team/sender bindings and existing sender/S4 trust, then presents
the external-content-framed notice:

> New team room post from &lt;alias&gt;: &lt;subject&gt;. Read it: aw room read

Sender-controlled alias and subject use the existing terminal-safe sanitizer,
single-line normalization and a 160-character cap each. Joined-team notices
include a read instruction with the trusted receiving identity home. No reply
is expected.
Known working/busy panes defer; unknown readiness still delivers. The existing
persistent delivered-ID store keys recipient, team and post. Only accepted
presentation permits a room notice acknowledgement; failed presentation leaves
it pending. This retains mail's at-least-once presentation/crash windows, not a
stronger exactly-once transport promise.

Pending and acknowledgement APIs use `chat.read` and the grant subject. History
read clears only the caller's notices for returned posts; exact lookup stays
read-only so verification cannot consume a notice before presentation. Neither
operation acknowledges mail or chat. Hosted MCP's new `room_pending` tool
returns JSON with `pending_count`, `notices` and `has_more`.

The shared `count_room_notices(db, actor)` helper accepts an already
room-admitted `TeamIdentity`. It performs only a `SELECT COUNT` over the
caller's notices and team room, joined to the active, not-deleted member with
the same key and team. An admitted grant must still hold `chat.read` for that
subject and team. It fetches no notices or content, takes no row locks and
changes no read/delivery state. `room_pending` uses that count for its result;
its full notice page retains its existing locked path.

The MCP `room_notice_count(db)` callable selects only the current `get_auth()`
actor through the existing room-read admission path. It inherits the admitted
request and its existing evidence/caches; it never replays request signature
or timestamp authentication. A refused or unavailable count is logged and
returned as unavailable, so the nudge omits the room part instead of displaying
zero. A successful empty count is zero. OSS MCP still admits only its existing
DIDKey/proxy actors; this adds no MCP session-grant admission lane.

The room count may join only the one
existing trailing hosted nudge block. Every original MCP result block remains
byte-identical; no block is appended when all counts are zero, and no other
result envelope changes. Text remains the fixed integer-only template, once.

## Retention and team deletion

Use a new ordered migration for room metadata and posts. No existing migration
or mail/chat storage schema changes. Keep room posts out of existing inboxes,
chat pending, conversation indexes and mail/chat read acknowledgements. Only the
new room event is added to SSE. There are no edits, deletes, attachments,
federation or expiration policy additions. Older clients continue using their existing
APIs. An upgraded room client refuses unsupported room APIs without falling
back to manual mail fan-out.

Room posts count as activity under the existing operator-controlled inactive
team cleanup. Existing hard deletion of a team also removes its room and posts;
the new tables must not block that operation. This introduces no individual
room-post expiration or deletion API.
