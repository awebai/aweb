# Standing public user paths

`make e2e-user-paths` runs the `user-paths` candidate stage immediately after
`checks`, before `unit`. Its services use an internal Docker network with no
published ports: real PostgreSQL, Redis, AWID, owned TXT DNS, the aweb server
and a second server, `peer`. Database initialization only creates the
databases and the pgcrypto extension; the products run their own migrations.

## What the stage covers on one-organisation

The stage runs no aw binary. aw stays with the frozen service, and main's gate
keeps aw's user paths. On this track a user path is covered only when a case
runs it through the head's own aweb build. The stage prints, and records in
`qualification.json` and `coverage-summary.txt`:

- the user paths its passing cases cover;
- the groups of user paths still pending through aweb, from
  `PENDING_THROUGH_AWEB` in `scripts/e2e/user_paths_result.py`;
- a summary line that says plainly when it covers none.

A passing stage is therefore not a claim of user-path coverage beyond what it
names. Only a case listed in `REQUIRED_CASES` counts, and only when the case
runner's own invocation succeeded: a case nobody declared fails the stage, and
results left from an earlier invocation are removed before the stage starts.

The server's public origin is `http://server.localhost:8000`, a network alias
of the `server` service. A team server record names plain http only on a
loopback host, and AWID counts every name under `.localhost` as one. The stack
serves the real app under `/api` at that origin, as a hosted service mounts
it: `aweb id team register`, a team server record and
`aweb workspace connect` name the mounted base,
`http://server.localhost:8000/api`, and the registration signs the origin.

The disposable mounted OSS server and standalone OSS peer explicitly set
`AWEB_REQUIRE_REGISTERED_CERTIFICATES=true`. Every positive member is registered
at this run's own AWID before connection. This fixture has no existing customer
membership to backfill. The setting selects the existing server verifier; it
adds no Cloud startup guard and supplies no production backfill or activation
permission. Registered/unregistered and revocation evidence for each hosted,
self-hosted or federated profile remains specific to the operations actually run.

## Cases

`scripts/e2e/user_paths_aweb.py` holds the cases. The stage runs it in the
stack's `cli` container, with `AWEB_BIN` naming the head's aweb build and
`USER_PATHS_SOURCE_SHA` its source. The container runs as the host's uid with
`HOME` on a tmpfs that uid can write: aweb keeps its trust store there, shared
by the lane's actors, and reports a sender `verification_stale` when it cannot
save a pin. Each case is a function in `CASES`: it runs
real aweb commands, checks their exit and documented JSON, and checks the
effect against the store or the registry, never only the command's own output.
It returns its evidence, or raises.

- `aweb/version/head-build` checks the lane itself: the binary under test was
  built from this source. It is required, and it is not user-path coverage.
- `aweb/init/unsupported-zero-effects` checks both specified unsupported init
  forms in default and explicit fresh homes, their exact JSON and readable
  human refusals with exit 2,
  unchanged local files, and independent server/registry row fingerprints.
  This case checks state effects; the built-binary Go control separately
  checks that the forms open no connections.
- `aweb/workspace/connect-and-status` prepares a member, connects its standing
  home with `aweb workspace connect`, checks `aweb workspace status`, and reads
  the workspace back from the server's database.
- `aweb/id-grant/mint` connects a member and mints a grant with
  `aweb id grant mint`. It reads the seat back independently (its four files,
  grant.yaml's verified service and team key, the resident's registry pins,
  the session key's did:key) and
  the grant's row from the server's database, held for that session key.
- `aweb/id-grant/list-show-revoke` connects a member, mints a grant, and checks
  `aweb id grant list`, `show` and `revoke --expect-subject` against the
  server's stored grant: the confirmed release, the recorded revocation, and a
  repeated revoke answering the original revocation.
- `aweb/id-create/in-a-prepared-namespace` prepares a namespace controller in a
  fresh home with `aweb id namespace prepare-controller --registry`, publishes
  the `_awid` record it prints, creates `<domain>/alice` with `aweb id create`,
  and reads the namespace and address back from the registry. Until CoreDNS
  serves the record, each attempt must be the documented refusal naming it,
  with the home and the registry unchanged; any other failure fails the case.
- `aweb/id-create/refused-before-the-record` runs `aweb id create` before the
  record is published: the refusal gives the record to publish, the home's
  files are unchanged and the registry has no namespace.
- `aweb/id-team/register-and-set-server` creates a team in a prepared
  namespace, registers it with `aweb id team register --service` at the
  mounted base, signing the server's origin, and reads the team back from the server's database under
  the key the registry pins; it publishes the team's server record naming the
  mounted base with `aweb id team set-server`, and `aweb id team show-server`
  reads the same record back, verified.
- `aweb/id-team/add-member` has the team key's owner admit a joining key with
  `aweb id team add-member --did --local`, then reads the registry's own row:
  exactly that certificate, active, signed by the team's current key and
  naming the key, its alias and the local scope. No home changes. Two
  neighbours store nothing and change no home: the member's own home, which
  holds no team key, is refused before any request, and a home holding
  another key where the team key belongs is refused by the registry with 403.
- `aweb/id-team/fetch-cert` has the member fetch its own certificate. Its
  home then holds exactly the certificate the registry stores and records the
  membership at the registry, and a rerun answers `already_installed` with
  the home unchanged. Another member's key fetching it is refused by the
  registry with 403, and a reissued certificate is `certificate_conflict`
  without `--force`, each with the home unchanged; `--force` installs it.
- `aweb/id-team/install-cert` installs the certificate the registry issued,
  as a file, with `aweb id team install-cert`, with the same read-backs and
  rerun. The same file in another member's home is `member_mismatch`, and a
  reissued certificate is `certificate_conflict`, each with the home
  unchanged.
- `aweb/id-exchange/agent-cross-issuer-admission` exercises an agent's native
  root invitation/request/approval/import, exact retained-result retries, and
  refusal of root A's signed response for another key on an outstanding
  request, followed by valid import. A separate retained-response control
  refuses differing bytes after import. Issuer A's local
  agent is admitted to team B with its original key and chain. Independent
  registry rows and certificate status, the installed artifacts, SDK signature
  verification and the connected service row establish the separate effects.
  Fetching B's certificate from A's team refuses at the scoped row lookup
  (404, Certificate not found) and changes no home or store.
  The fixture controls both namespace keys and DNS. This is a self-hosted
  agent-only case; attended person enrollment, customer delegation, team
  invitation acceptance and two-service federation remain separate coverage.
- `aweb/id-team/list` has a member list its recorded memberships: one
  membership, active, at its registry, naming the certificate its home holds,
  with no service before `aweb workspace connect` and, after it, the service
  and the workspace the server stores. A key that was never admitted is
  refused, with its home unchanged.
- `aweb/id-team/members` reads the roster by `--team-id` and by the active
  team: exactly the active certificates the registry stores. The team is
  private, so a key that was never admitted is refused by the registry even
  when it names the registry, with its home unchanged.
- `aweb/who` has a seat verify its own identity: its installed chain, one
  agent leaf the namespace root signed, verifies against the namespace
  evidence at its pinned registry as `no_human`, `identity_valid` true, before
  and after the seat is admitted to a team. A `--registry` other than the
  home's pin is refused, and a seat with no installed chain is answered
  offline as `unknown`, `legacy_no_chain`; neither changes a home.
- `aweb/workspace/status-roster` reads the display roster with
  `aweb workspace status`. At a page that holds the team it lists every other
  connected member, exactly the workspaces the server stores, and no admitted
  member that never connected; at a one-entry page it shows at most one and
  sets `team_has_more`. A member that never connected is refused, home
  unchanged.
- `aweb/id-team/remove-member` has the team controller revoke one admitted
  member's exact certificate with `aweb id team remove-member`, the
  controller and the members in their own homes. The registry's status
  read is active before and revoked after, with the neighbour active, and a
  repeat answers `already_revoked`. A home holding another team's key is
  refused with nothing changed. The revoked member's install-cert of its
  exact certificate file, `already_installed` before, is
  `certificate_revoked` after, and its fetch-cert is the registry's 409,
  each leaving the home and the stores unchanged.
- `aweb/id-create/local` creates a seat's key-only identity with
  `aweb id create --local`, checks aw's `identity.yaml` and `signing.key` under
  the standing marker, and checks that a rerun returns the same identity.
- `aweb/mail/send-reply-show` has a teammate send a member plain mail by
  alias, the member reply and the teammate reply to that, on one server. Each
  message is read back from the service's store (conversation, sender and
  recipient did:key, subject, body, signed, unread) and through each
  participant's `aweb mail show --message-id` (signed for its id and thread,
  verified), which marks nothing read. A teammate who is no participant is
  refused exactly as for an id that does not exist, and a `--team` the home is
  no member of is refused; neither changes the store, the messages or the home.
- `aweb/mail/encrypted-send-reply-show` has a teammate send a member mail
  with `--e2ee` once the member has published its key. The service stores the
  message as encrypted v2 with no plaintext of it anywhere in its row, and the
  member's exact read opens it, its envelope bound to the message, both
  parties and the member's published key. A reply, and a send naming the
  conversation, stay encrypted with no flag; plaintext follows only an
  explicit `--plaintext`. `--e2ee` to a teammate with no published key refuses
  and changes no stored message.
- `aweb/mail/global-send-by-address` gives two global identities each its
  own namespace, addressed identity (`aweb id create --name --domain`) and
  team, admitting its own address (`aweb id team add-member --member`) and
  fetching the certificate, both on one server. They mail each other by
  address (`aweb mail send --to-address`), then reply and reply again, plain
  one way and `--e2ee` the other. Each exact read is verified and from the
  sender's address, its signed payload or envelope binds the message, the
  service stores it between the parties' did:aw, and the encrypted
  conversation stores no plaintext.
- `aweb/mail/ack` has a teammate send a member two messages. `aweb mail ack`
  marks the first read in the store and leaves the second unread; a repeat
  keeps the first read time. The sender acknowledging its own message is
  refused exactly as for an id that does not exist, and changes nothing.
- `aweb/chat/history-plain-and-encrypted` has a teammate start a plain chat
  session with a member, who continues it. `aweb chat history` reads the
  session and each exact message (`--message-id`), verified and bound to its
  session by the signed payload, and changes no chat read state. A teammate
  who is no participant is refused exactly as for a session that does not
  exist. An `--e2ee` session stores no plaintext; the recipient's history
  opens it, its envelope bound to the session and the recipient's published
  key, and a continuation with no flag stays encrypted. `--e2ee` to a
  teammate with no published key refuses and changes no stored chat.
- `aweb/chat/read-and-extend-wait` has a teammate send a member two chat
  messages. `aweb chat read` marks the first read for the member in the store
  and only it; a repeat marks nothing, leaves every recorded read as it was
  and changes nothing in the chat tables but two things: the reader's receipt
  for the session, which the server stamps on every exact read, and that
  session's `last_seq`, from which the receipt's update takes its stream
  number. A teammate outside
  the session is refused exactly as for a session that does not exist. `aweb
  chat extend-wait` answers in the existing session, stored as asking the
  sender to wait, and with no session refuses and starts none.
- The delivery-policy cases give each global member's namespace this server's
  origin as its delivery origin (`aweb id namespace set-delivery-origin`), as
  aw's actors have, and check each policy set with `aweb inbound-mode` three
  ways: the command's answer, the policy shown again and the stored agent.
  A refused send is the service's refusal, exit 2, with the message and chat
  tables unchanged.
  - `aweb/inbound-mode/team-and-contacts-admits-a-teammate`: under
    `team-and-contacts` a local teammate's mail by address is delivered and
    read verified.
  - `aweb/inbound-mode/contacts-only-refuses-a-non-contact`: under
    `contacts-only` another namespace's member is refused, mail and chat, with
    403 `recipient_policy_rejected`.
  - `aweb/contacts/admit-under-contacts-only-until-removed`: under
    `contacts-only` the sender is refused, `aweb contacts add` stores the
    sender's address bound to its did:aw and the sender's mail is then read
    verified; `aweb contacts remove` deletes the binding and the sender is
    refused again. It proves removal, not refusal of an address rebound to
    another identity.
  - `aweb/mail/nonresident-refused`: mail and chat to an address that routes to
    this server but whose identity never joined or connected are refused with
    404 `recipient_identity_not_found`.
- `aweb/chat/pending-and-held-recovery` has three teammates start chats with
  a member: one plain, one encrypted to the member's first key, and, after
  the member rotates and loses that key's file, one encrypted to the new key.
  `aweb chat pending --json` lists all three and changes nothing in the chat
  tables; the lost-key session keeps its row, blank with
  `encryption_key_missing`. The command a held or session-less chat notice
  teaches, `<binary> --identity-home <home> chat pending`, is run through a
  shell as typed and prints each session with its history hint; the hinted
  read, with the same binary and home, opens each readable session's message
  verified.
- `aweb/events/stream-wakes-and-the-reply-continues` has a member listen with
  `aweb events stream --json`. Once the stream prints its `connected` event, a
  teammate sends one mail and one chat. The mail's `actionable_mail` event is
  matched by its message ID and conversation; the chat's `actionable_chat`
  event, which names a session and no message, by its session. The member
  reads each original by those IDs (`aweb mail show --message-id`, `aweb chat
  history --session-id`), where its sender and content are verified, and
  answers with `aweb mail reply` or `aweb chat send --session-id`. The teammate
  reads the reply verified and both messages, oldest first, in the
  conversation (`aweb mail show --conversation-id`) or the session (`aweb chat
  history`). The event supplies identifiers only; one connected stream makes
  no exactly-once claim across reconnects.
- `aweb/id-create/no-address` creates a machine's registered identity with
  `aweb id create --no-address --registry`, reads its key back from the
  registry, and checks that a second create in the same home refuses with
  `identity_exists`, exit 1, and changes nothing.
- `aweb/org/own-domain-founding` prepares a fresh own domain's founder with
  `aweb org prepare --root-domain --registry`, offline and without a terminal,
  and runs its finish command: before DNS serves the published `_awid` record it
  answers `pending`/`dns_pending` with nothing registered, then
  `aweb org create --root-domain DOMAIN NAME` creates the organisation with the
  prepared founder, admin certificate and signed record, the registry holds the
  namespace under the prepared controller, the starter `aweb-org.yaml` is
  written in the working directory, and a rerun of the same command verifies
  the same original, founder chain included.
- `aweb/org/proof-requested-refused` publishes a prepared founder's record and
  checks that `aweb org create --prove-human` refuses `proof_unavailable`
  (`pending`, `proof_requested`, `unproved`), nonzero, with nothing registered,
  and that the same finish command without the flag keeps the request and
  refuses the same.

A member's standing home is made through the head's aweb (`seat()`). A team
owner's home prepares a namespace's controller with
`aweb id namespace prepare-controller`, publishes the `_awid` record it prints,
creates the team with `aweb id team create`, registers it with the service
with `aweb id team register` and publishes the mounted base with
`aweb id team set-server`. Each member creates its key with
`aweb id create --local`, requests its certificate from the namespace root with
`aweb id parent request --root-parent` against the root's
`aweb id child --as-root invite --kind agent`, and imports the root's approval
with `aweb id parent import --registry`, which pins its registry. The team
owner then admits that key with `aweb id team add-member --did --local`, and
the member installs its certificate with `aweb id team fetch-cert`. Each act
runs in its own home. These steps qualify the lane's members only; the
`aweb/id-team/add-member`, `fetch-cert` and `install-cert` cases above cover
these commands' own paths.

**Adding a case.** An aweb head that adds a provisioning or messaging command
adds its case in the same head:

1. add the function to `CASES` in `scripts/e2e/user_paths_aweb.py`;
2. add its name to `REQUIRED_CASES` in `scripts/e2e/user_paths_result.py`;
3. remove what it covers from `PENDING_THROUGH_AWEB`;
4. when the command changes how a member is made, change `seat()` to use it.

Name cases `aweb/<command>/<case>`. A case uses `seat()` for a member, `aweb()`
to run the binary and `server_row()` for a read-back. To publish a TXT record,
a case writes it to `/work/dns/test.zone` in place of any record the name held
and advances the serial, as `publish_txt()` does; CoreDNS reloads it within a
second. A name holds one record, as an operator's DNS holds one `_awid` record:
aweb refuses a name that answers with two.

## Artifacts, evidence and budget

The candidate image build prepares the locked server/AWID environment, the
head's aweb build, and CoreDNS. `user-paths` consumes
that image and the parent gate's already local `postgres:17` and `redis:7`,
resolved to exact local image IDs. It checks the runtime's source-tree label,
performs no image build or dependency installation, and uses `--pull=never`. A
missing image or source binding is an infrastructure failure; it never
triggers a pull or retry. For a standalone invocation, supply this prepared
image as `USER_PATHS_RUNTIME_IMAGE`; the gate passes `CANDIDATE_GATE_IMAGE`
itself.

Evidence includes the coverage statement, each case's named outcome and
evidence (`aweb/results.json`), the source revision, the case runner's bytes,
service logs and phase timings. A stack that does not start, a missing or
failed required case, a timeout or a failed cleanup keeps the stage red.
Evidence excludes member homes' private keys.

The stage budget is 600 seconds from entry through owned cleanup. Timings
separate local prerequisites, setup, the aweb cases and cleanup; the shared
candidate-image build retains its own build log. Cleanup removes only this
run's project, resources and scratch homes, preserving the prepared images. It
verifies absence and surfaces cleanup failures. No retry or coverage reduction
makes a stage pass.
