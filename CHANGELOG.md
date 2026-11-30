# Changelog

## Unreleased

- The server's send path drops the saved-contact identity constraint that only
  `send_message_to_contact` supplied. `contact_identity_binding_required` still
  refuses legacy address-only contacts, as before.
- The MCP server drops its eleven compatibility names: `check_inbox`,
  `chat_send`, `chat_pending`, `chat_history`, `chat_read`, `contacts_list`,
  `contacts_add`, `contacts_remove`, `add_contact_by_email`,
  `send_message_to_contact` and `read_messages_from_contact`. Use `check_mail`,
  `send_chat`, `check_chats`, `read_chat`, `mark_chat_read`, `list_contacts`,
  `add_contact`, `remove_contact` and `read_contact_messages`.
  `send_message_to_contact` held the send to the identity stored with the
  contact, and refused when its address had passed to another identity. A send
  to the contact's address with `send_mail` or `send_chat` reaches whoever holds
  that address now, which can be a different identity, under the usual delivery
  checks. To reach the stored identity only, put the contact's verified DID in
  `to` when that DID is routable. The
  `aweb_mcp_compatibility_tool_calls_total` counter and its
  `mcp_compatibility_tool_call` log event go with them, and so does
  `aweb.mcp.compatibility`. A client that cached an older tool list should
  refresh its tools.
- The channel, the Pi extension and `aw` drop the `work_available`,
  `claim_update` and `claim_removed` wake events. No aweb server has ever sent
  them. `aw events stream` and the wake broker no longer print or deliver them,
  and the channel's `work`, `claim` and `claim_removed` awakening kinds are gone.
  Released clients ignore event types they do not know, so a server that sent
  one would not break them.
- Go API removal in `github.com/awebai/aw/awid`, all for events no server
  produces or for `aw run`, which is gone:
  - the `AgentEventWorkAvailable`, `AgentEventClaimUpdate` and
    `AgentEventClaimRemoved` constants;
  - the `TaskID`, `Title` and `Status` fields of `AgentEvent`, which only those
    events carried;
  - the wake-filter family: `WakeFilter` and its `autofeed` parameter,
    `IsProtocolEvent`, `IsCoordinationEvent`, `ProtocolWakeFilter`,
    `CoordinationWakeFilter` and `DefaultWakeFilter`. Their only user was
    `aw run`.
- The server drops team roles.
  - Gone: the `/v1/roles` routes and the dashboard's
    `/v1/teams/{team_id}/roles/active`. Each former route answers 404.
  - `POST /v1/connect`, `POST /v1/workspaces/heartbeat`,
    `PATCH /v1/workspaces/{workspace_id}` and `PATCH /v1/agents/me` no longer
    take a role, and the agent, workspace, status and dashboard views no longer
    return one. `PATCH /v1/agents/me` refuses a `role` field, since it refuses
    unknown fields.
  - Migration 066 drops `team_roles` and the `role` column of `agents` and
    `workspaces`.
  - aw is unchanged: it talks to the frozen service.
- The server drops shared team instructions.
  - Gone: the `/v1/instructions` routes, the dashboard's
    `/v1/teams/{team_id}/instructions/active`, the `instructions_show` and
    `instructions_history` MCP tools and the shipped default instructions.
    Each former route answers 404.
  - Migration 065 drops `team_instructions` and the instructions it holds.
    Export a team's current text before deploying it.
  - aw is unchanged: it talks to the frozen service, which keeps them.
- aw drops team roles. Shared team instructions stay.
  - Gone: `aw roles`, `aw role-name set`, `--role` and `--role-name` on
    `aw init` and `aw service init`, the `AWEB_ROLE_NAME` and `AWEB_ROLE`
    fallback, and the server's MCP `roles_show` and `roles_list` tools.
  - `aw workspace add-worktree` no longer takes a role argument or prompts for
    one.
  - `aw workspace status` no longer prints a role or reports `role_name`. Its
    JSON keeps `role`, always the empty string, in `workspace` and in each
    `team` entry, for the released OATS roster.
  - `aw workspace connect --role` is accepted and ignored, for released OATS
    providers.
  - aw reads a `role_name` that a released aw wrote into a `workspace.yaml`
    membership, ignores it, and leaves it out of its next save.
    `aw workspace migrate-multi-team` no longer carries a role over.
  - `aw doctor --online` checks the server's team through `GET /v1/agents`,
    and drops its `team.server.roles_read` and
    `team.server.selected_role_matches_local` checks.
  - New requests carry no role. An API-key init that a released aw saved part
    way resumes with the role it saved, since the hosted init binds it.
  - The Go library keeps its team roles API (`ActiveTeamRoles`, the other
    `*TeamRoles` calls and their types) and the role fields of
    `PatchCurrentWorkspaceRequest` and `PatchCurrentWorkspaceResponse`, since
    the server routes stay. aw no longer calls or fills them.
  - `roles` and `role-name` stay reserved app ids, since released aw carries
    those commands.
  - The resource packs drop their role playbooks. The server's `/v1/roles`
    routes and its workspace role fields stay for the hosted service.

- aw's own agent orchestration is removed: `aw run`, `aw blueprint`,
  `aw agent`, and `aw team admin up|adopt|refresh|add|extend` with their hidden
  `aw team <command>` aliases. Materializing and launching agents is OATS's job.
  `aw team admin create <name>` still creates a team workspace and its first
  agent identity. Its `--agent`, `--profile`, `--blueprint`, `--home`,
  `--runtime` and `--library-url` flags are gone, and so are the
  `profile_mode`, `no_library`, `no_profile`, `identity_only` and
  `profile_source` fields of its JSON output. `aw plugin library materialize`
  no longer writes the returned profile into a local home; like every other
  plugin verb, it prints the Library's answer. aw no longer installs
  `~/.config/aw/guard-bin/tmux`. The app ids `agent`, `blueprint` and `run`
  stay reserved, since released `aw` binaries still carry those commands. Two
  exports leave the documented Go library: the package
  `github.com/awebai/aw/run` and `awconfig.DefaultRunConfigPath` (the path of
  `aw run`'s defaults file). The documented library is now `aw`, `awid`,
  `awconfig` and `chat`, and no other export changes. Before removing them we
  measured their importers: pkg.go.dev lists one importing module of
  `aw/run`, our own awebai/bdh, which pins a March 2026 aw and whose current
  code imports nothing from `aw/run`; a code search across the awebai
  organization finds no other importer. The event stream client policy the
  `aw wake` broker uses is in `cli/go/internal/eventstream`. Dropping `run` also drops its terminal
  rendering dependencies (glamour, lipgloss, goldmark) and the goldmark
  vulnerability exception they carried. Released `aw` binaries keep their
  commands; the server is unchanged.

- aw drops second routes to acts that already have one:
  - `aw id team add <token>`: use `aw id team accept-invite --global <token>`
    or `aw team join --global <token>`;
  - the hidden `aw team agent-status`, `aw team remove-agent` and
    `aw team replace-key`: use `aw team admin <command>`;
  - the deprecated flags `aw init --local-name` (use `--name`) and
    `--persistent` (use `--global`), `aw team create --alias` (use
    `--first-agent-name`), `aw team invite --local`/`--global` and
    `aw id team invite --local`/`--global`/`--ephemeral`/`--persistent` (use
    `--member-local`/`--member-global`), `aw team join --alias` (use `--name`),
    and `aw id team add-member --lifetime` (use `--global` or `--local`).

  The server drops `DELETE /v1/events/subscriptions/{subscription_id}`, which
  no client called. Team service registration now names
  `aw workspace connect` as its next step.

- Live agent activity is removed: `aw activity enable|disable|show`,
  `aw activity hook install --codex`, the activity publishers in the Claude
  channel, pi and channel-core, `POST /v1/agents/me/activity`, the chat
  stream's `include=agent_activity` frames and the `agent-activity-v1`
  vector. Released channels, pi and `aw` treat the missing route as absent
  and stop publishing quietly. `aw activity hook` remains as a hidden command
  that reads and discards its event and exits 0, because Codex hosts that ran
  the installer still call it on every turn event. On such a host, delete the
  `aw activity hook` entries from `$CODEX_HOME/hooks.json` (or use `/hooks`
  in Codex); once those hosts have done so, the command can go.

- Agent status publishing is removed. `aw status publish` and
  `aw status-host set|clear|show` are gone, and so are the server routes
  `PUT /v1/agents/{alias}/status`, `GET|PUT|DELETE /v1/agents/me/status-host`
  and `PUT /v1/agents/{alias}/status-host`, the `agent.status` hook event and
  team stream event, and the `health` field of the dashboard agent routes with
  its event-stream listening record. Migration 058 drops the `agent_status`
  and `agent_status_hosts` tables. A released `aw` that calls the removed
  routes gets 404.
- The in-process test helpers `aweb.testing.running_server` and
  `awid_service.testing.running_registry` open smaller database pools, 1 to 5
  connections where pgdbm's defaults gave 10 to 20, named
  `aweb_testing_running_server` and `awid_testing_running_registry` in
  `pg_stat_activity`. That reduces the connections these two helpers hold on
  a shared Postgres; other test pools still use pgdbm's defaults.

- awid-service reads `AWID_DATABASE_MIN_CONNECTIONS` and
  `AWID_DATABASE_MAX_CONNECTIONS` to size its database pool, apart from
  transaction-pooler mode. Unset, the pool keeps pgdbm's defaults (10 and 20).
  A test fixture that starts an AWID can now hold a small pool without
  turning off the statement cache.

- A revoked or root-replaced enrolled ID that omits its did:aw claim is
  refused. A request without `X-AWEB-DID-AW`, or with a team certificate
  that names no `member_did_aw`, used to be attributed to the member's stored
  did:aw after only a key-binding check, so the ID kept sending as itself
  after revocation. The server now checks that did:aw's ID-tree status, as it
  already did for a claimed one (id-certificates.md §5). Local identities, and
  global IDs the registry confirms are not enrolled in any ID tree, are
  unaffected. When enrollment evidence is unavailable, the request is refused
  with 503, as a claimed one already was. Server 1.27.56 carries this change.

- If the egress policy refuses a manifest request, or DNS cannot resolve its
  destination, `POST /v1/apps/preview`, `/v1/apps/install` and
  `/v1/apps/requests` answer 422:
  - `origin_refused` when the egress policy refused the destination:
    loopback, a private address, an IP literal, or an operator-listed
    internal origin that resolves outside its network.
  - `origin_unresolvable` when its name did not resolve: no address, a name
    that does not exist, or a DNS lookup that timed out.

  The guard stops that request before connecting; these routes used to
  answer 502 "app down" for it. Connection failures and upstream HTTP
  failures still answer 502. `aweb reseed-app-registrations` fetches
  through the same path, so for these two cases its error now reads "The app
  origin is refused by the egress policy" or "The app origin's name does not
  resolve" instead of "The app manifest could not be fetched or validated".
  Server 1.27.56 carries this change.

- Server 1.27.56 removes these unused names from the `aweb` package. No
  caller in aweb, aweb Cloud or OATS used them:
  - `aweb.alias_allocator.AliasExhaustedError`
  - `aweb.app_events.INTENT_RANK`
  - `aweb.auth.validate_agent_alias`, `AGENT_ALIAS_PATTERN`,
    `AGENT_ALIAS_MAX_LENGTH` and `RESERVED_ALIASES`
  - `aweb.claims._now`
  - `aweb.coordination.routes.team_roles.DEFAULT_TEAM_ROLES_BUNDLE`
  - `aweb.deps.get_domain_verifier`, and the `DomainVerifier` and
    `DomainAuthority` names it imported into `aweb.deps`; import them from
    `awid_service.deps` (`get_domain_verifier`) and `awid.dns_verify`
    (`DomainVerifier`, `DomainAuthority`)
  - `aweb.identity_metadata.lookup_participant_identity_metadata`, and the
    `ContractRecord` and `canonical_record` names it imported into
    `aweb.identity_metadata`; import them from `aweb.human_channels.contract`
  - `aweb.mcp.tools.federation.registry_delivery_origin`
  - `aweb.member_team_key.current_member_team_ids_for_identity`
  - `aweb.messaging.contacts.CONTACT_REFERENCE_TYPES`
  - `aweb.messaging.conversations.ConversationStatus`,
    `add_conversation_participant` and `expire_conversation`

- Server 1.27.56 requires `aweb-naapp[egress,hooks]>=0.6.0`, the first
  published aweb-naapp with `EgressUnresolved`, which the 422 answers above
  use. The server builds and tests against the published aweb-naapp and
  aweb-naapp-testing packages rather than the repository's `naapp-lib`
  copy, so its image and test suite run the version customers install.

- The in-process test helpers `aweb.testing.running_server` and
  `awid_service.testing.running_registry` open smaller database pools, 1 to 5
  connections where pgdbm's defaults gave 10 to 20, named
  `aweb_testing_running_server` and `awid_testing_running_registry` in
  `pg_stat_activity`. That reduces the connections these two helpers hold on
  a shared Postgres; other test pools still use pgdbm's defaults.

- `aw mail send` accepts `--new-conversation` again, as a hidden flag that
  changes nothing: a send to a recipient already starts a new thread. Released
  OATS aweb providers v1.25.0 to v1.42.1 send it in their delivery probe, which
  failed with an unknown flag since aw 1.36.53. Combining it with
  `--conversation-id` is refused, as it was before.

- When `aw` waits for a browser handoff, its loopback listener now sends the
  whole "Done" page before it hands the code over, and is closed by the time
  `aw` goes on. The listener used to close on its own schedule, so the browser
  could show a connection error although the handoff had succeeded.

- Mail wakes, `aw mail` help, the skills and the mail guide now teach the
  same reply rule, with the body in a file: "Answer in the conversation:
  `aw mail reply <message_id> --body-file <file>`. Start a new thread only for
  a new topic:
  `aw mail send --to <recipient> --subject <subject> --body-file <file>`." The
  Claude Code channel already said this; it now takes the wording from
  channel-core, and a script check compares every copy with the `aw` help.

- `aw` reads encrypted mail and chat sealed to an encryption key it has since
  rotated away from. It uses the archived private key that the message's wrap
  names, and never tries other keys. Before this, every message sent before an
  `aw id encryption-key rotate` failed with "not a recipient". Released
  clients keep failing on such messages until they upgrade. No server or wire
  change is involved.

- `aw id encryption-key rotate` creates its new assertion in a later second
  than the key it replaces. A rotation within the same second as its
  predecessor tied in the newest-key projections, and senders could keep
  encrypting to the replaced key. When the clock cannot pass the
  predecessor's second within 3 seconds, rotate refuses and creates no key.
  Keys that released clients have already published with a tied time are
  handled by a separate server and AWID release.

- `aw mail inbox`, `aw mail show --conversation-id`, `aw chat history` and
  `aw chat pending` no longer fail as a whole when one message cannot be
  decrypted. The row stays in place with empty content,
  `verification_status: "failed"` and a new optional `decrypt_error`
  (`last_decrypt_error` for a pending preview): `encryption_key_missing` or
  `decrypt_failed`. Text output shows `[undecryptable: <code>]`. Such a row is
  not acknowledged automatically. Exact reads of one message, replies and
  follow-ups still fail with the typed error. Under an identity grant, the
  custody host's refusals for one message become such rows too, while a
  revoked or otherwise refused grant still fails the listing. The Go `awid`
  client opts in with `KeepUndecryptable` on `InboxParams` and
  `ChatHistoryParams`, or through `MailConversationWithParams` and
  `ChatPendingWithParams`. Existing calls keep their behaviour.

- The Go packages `wake` (with `wake/session`), `hookevent`, `a2a`, `a2agw`,
  `strictjson`, `canonicaljson`, `logschain` and `signaturewire` were never part
  of the documented Go library and are now internal to the `aw` module, under
  `cli/go/internal/`. The documented library is `aw`, `awid`, `awconfig` and
  `chat`; this move changes none of its exported API (the removal of `run` and
  `awconfig.DefaultRunConfigPath` is its own entry above). An outside importer
  of the moved packages must vendor the code it needs.

- Certificate requests from a member that left a team and reconnected with
  the same key are admitted again. Since server 1.27.51 the native member read
  could return the archived row instead of the live one for that key and
  refuse the request as not connected. The read now returns the live row, and
  the most recent archived row only when no live one exists. Server 1.27.55
  carries this change.

- After a timeout or unavailable response, optional identity-chain checks skip
  live status refreshes for that registry and domain for five seconds. Fresh
  cached status and strict verification still apply. awid-service 0.5.43 and
  server 1.27.54 carry this change; server 1.27.54 requires
  `awid-service>=0.5.43`.

- awid-service 0.5.42 remembers the result of the Ed25519 point check for
  public keys and certificate signatures it has already checked, which removes
  most of the processor time of identity-chain checks.

- Server 1.27.53 is the first published release with the workspace-contact
  change below. Warm team certificate admission reads the member and team key
  in one PostgreSQL snapshot without locking either row. Embedders that relied
  on `read_team_member_snapshot` to wait for a concurrent writer should enforce
  their write-time policy on the locked reread via `before_write`.
- Migration 057 adds one partial index for mail without a conversation ID,
  so the conversation list can skip scanning the full messages table for
  legacy mail. Message writes can wait while it builds. The migration uses
  a two-second lock timeout and a five-second CREATE INDEX statement timeout.

- Self-hosted CLI and wake processes retain access to private or HTTP AWID
  registries chosen by the operator. `aw` records a saved `--registry`,
  `--awid-registry` or `AWID_REGISTRY_URL` choice, and treats the identity’s
  own `registry_url` from a 1.36.58 home as an operator choice. A 1.36.58
  implicit local team can recover its operator’s registry from the local
  controller record when this installation still holds the controller and
  team keys. Invite, DNS, service discovery and other unmarked origins
  still require public HTTPS. If you operate or trust an unmarked registry stored
  in your home, run `aw id registry-trust <origin>` once from that home.
- `aw check --online` exits nonzero if an online check fails.

- Creating a workspace on an agent's behalf no longer records it as seen.
  `connect_agent(contact=WorkspaceContact.…)` names the observed contact: only
  the agent's own signed connect stamps a new workspace; a person's session
  refreshes their existing workspace; an observed refresh updates an existing
  row only once contact was recorded. Hosts that call `connect_agent` directly
  must pass `WorkspaceContact.SIGNED_CONNECT` for an agent's own connect, or
  that agent is never shown as connected.
- Peer cleanup and retirement planning measure an uncontacted workspace's
  inactivity from reservation time. Contacted workspaces use their latest
  observed activity. Self-delete remains immediate.

- A pin-store write no longer fails because another `aw` process on the same
  home changed the trust store first. `aw id pin-store compare-and-set`
  applies the writer's change on top of the other writer's, keeping both.
  It refuses only when both set the same key to different values, such as one
  address pinned to two keys or a checkpoint fork. A reply that `aw chat
  send-and-wait` verified while another agent on the host was writing its own
  pins was reported `verification_stale`; it is now verified.

- `aw id team show-server` and `aw id team create` preserve the released
  error codes and messages for missing server records and team name conflicts.
  JSON output adds `error.classification` to distinguish a missing record,
  a confirmed foreign pin, and an unconfirmed name conflict.

- Hosted invite acceptance awaiting an agent signature exits with JSON error
  code `native_agent_signature_pending`. Resume the exchange using the retained
  child key and invite.

- `aw wake register`, `deregister`, `pause` and `resume` wait out a wake broker
  restart (up to 15 s) instead of refusing with "daemon still owns its state",
  so an OATS spawn or retire hook does not fail while the broker restarts.
  Only a broker that holds its lock without answering for the whole wait is
  refused; the error names its pid and says to restart it with `aw wake run`.

- `aw init` and `aw team admin create` accept a supplied workspace API key
  for the service bootstrap, including keys returned by CLI signup.
- `aw workspace add-worktree` uses the local team key, the selected parent's
  stored workspace API key, or a signed invite, in that order. API-key
  bootstrap gives each child its own API key. A parent that uses a signed
  invite can still create a certificate-only child.
- `aw team admin add` and `extend` use workspace-signed creation when a
  supplied workspace key identifies a matching creator. `extend` uses the
  sole discovered creator workspace and asks you to select one when several
  qualify. A person's setup key works for API-key creation.
- `aw team admin extend` refuses before admitting any agent if the API key's
  team differs from `--team-id` or the active workspace team asserted with
  `AWEB_API_KEY`. The error names both teams.
- Team membership and workspace commands prefer the controller's recorded
  registry, the exact membership or the selected service over
  `AWID_REGISTRY_URL`. A sibling team's registry no longer supplies the route.
  An error during service discovery stops the command. Older local invites
  without a pin use the controller's recorded registry when available.
- `aw init --token-file` and `aw init --token-stdin` read invitation tokens
  without putting the token in command-line arguments.
- `aw init --server-name` supplies the admitted service URL on auth and
  admission paths. On workspace-label paths it still sets the workspace name.
- If global roster admission fails, rerun the original `add` or `extend`
  command with the same creator, team, agent name and home to reuse the saved
  identity and invite. Signup retry refuses a changed registry or identity
  scope. When prior initialization needs reconciliation, `aw init` reports
  `partial_init_reconciliation_required` and retains the original credentials.

- AWID keeps a team's revoked certificates when the team or its namespace is
  deleted, and a team's revocation list covers every team created under that
  domain and name. Deleting a team and creating it again, with the same key or
  another, no longer makes a revoked certificate valid again. This defensive
  fix needs no data repair: the production census (read-only) found 30 deleted
  teams and none created again. Revocations removed by deletions before this
  release cannot be recovered.

- `aw chat send-and-wait` and `aw chat listen` show a streamed reply as
  verified only when its body, message id, conversation and DIDs are the ones
  its signed payload carries, as `aw chat history` already required. A reply
  whose payload signs a recipient shows as failed when the server is older than
  server-v1.27.35, as it already did in chat history.

- `aw id team create` saves a new team key before the registry pins the team
  to it, so a run interrupted after the registry accepted the team completes on
  retry with the same key. When the team name is already pinned to another key,
  the key the run generated is removed, and the refusal (`team_name_taken`)
  says to restore the team's current controller key or choose another name; a
  private team that refuses the read signed with that key is pinned to another
  key in the same way. When the registry has the name but cannot be read to say
  which key holds it (a network error or a 5xx), the refusal is
  the new code `team_name_unconfirmed`, not `team_name_taken`. The key the run
  generated is set aside at `<team key>.unconfirmed`, never used as the team
  key and never destroyed; the next run whose registry read answers restores it
  if the registry pins it and removes it if the registry pins another key. Who
  sees it: released aw users of `aw id team create`, `aw team create`, `aw init`
  and the onboarding wizard when they create a local team. Every other command
  that reads a team key (invites, `aw workspace add-worktree`, reissue-cert,
  replace-key, signed team reads, owner acts) refuses with the same code while
  one is set aside, rather than taking the team as keyless and falling back to
  a hosted, cloud or unsigned path, and names
  `aw id team create --namespace <domain> --name <team>` as the step that
  settles it.

- `aw chat send --session-id`, `aw chat send-and-wait`, `aw chat extend-wait`
  and `aw mail send --conversation-id` continue a conversation with its own
  end-to-end encryption when this identity can encrypt. When aw cannot read
  whether the conversation is encrypted (the server will not show it this
  identity, for example a grant scoped to sending only, the read fails, or
  every message it returns is plaintext and older ones cannot be read), or the
  conversation is encrypted and this identity has no encryption key or custody
  socket, the message is sent server-readable, as released aw sends it, and a
  notice on stderr says so and names `--e2ee`. `--e2ee` still refuses to send
  without encryption.

- Go library (`chat`, `awid`): a continuation with no encryption choice
  (`E2EE` left at `E2EEInherit` and `EncryptE2EE` false, the zero value)
  now inherits the conversation's end-to-end encryption when the client can
  encrypt, where it used to send plaintext; otherwise it sends plaintext and
  reports a notice. `(*awid.Client).E2EESendUnavailable` says why a client
  cannot encrypt.
  Plaintext on purpose is `E2EE: E2EEPlaintext`. The entry points released in
  aw-v1.36.58 keep their signatures: `chat.ExtendWait`,
  `SendOptions.EncryptE2EE` and `ExtendWaitOptions.EncryptE2EE`, string
  `Event.Type` and `SendResult.Status`,
  `(*awid.Client).NormalizeReceivedSenderTrust`, and
  `(*awid.RegistryResolver).SeedVerifiedHead`, which seeds an anchor for every
  registry; `SeedVerifiedHeadAt` seeds one.

- Security: a mail or chat message signed without a conversation claim (shown
  as `verified_legacy`) skipped the sender's trust checks: the registry
  stable-ID check, the TOFU pin and the custody check. A server, or anyone who
  could write message rows, could therefore show a message signed by another
  key in a pinned sender's name with no warning tag. Such a message now runs the
  same checks as any other and keeps `verified_legacy` only when they pass; a
  failed check shows `[IDENTITY MISMATCH]` or the other warning a current
  message would get. Honest servers and senders are unaffected. Affected
  releases: aw-v1.19.0 through aw-v1.36.58 (and aw-v1.36.59-rc.1 to rc.3),
  channel-v1.4.1 through channel-v1.8.3, and pi-v0.1.1 through pi-v0.5.0. Who
  sees it: released aw, the Claude Code channel plugin, the pi extension, and
  OATS sessions, which run those clients.

- A chat message is checked against the conversation it is read from, not only
  against the one its row names. A message signed for one conversation and
  served in another shows as failed, however it is signed. Who sees it: `aw
  chat history`, `aw chat send-and-wait`, `aw chat listen` and `aw chat open`
  in released aw, and chat wakes in the channel plugin and the pi extension.

- Received mail and chat are verified by one rule, wherever they are read
  (history, the live stream, the inbox): the same message gets the same status
  and shows the same sender. A stream row that is not JSON is failed, as one
  whose proof fields do not decode already was. Who sees it: released aw.

- `aw chat send-and-wait` text output starts with an `Also received:` block
  listing every other message the wait presented, and so marked read, before
  the reply. `--json` and the local log already carried them. Who sees it:
  released aw.

- A message to a teammate's bare alias signs the member the team's agent list
  names for it as its recipient (to_did and to_stable_id), as the hosted MCP
  tools already do; the server still routes by the alias. A server refuses
  (422) a signed recipient that names another member. `bd mail` and `gc mail`
  to a bare name now refuse when the agent list lookup fails, as `aw mail send`
  does. Who sees it: released aw, and the bd and gc delegates.

- `bd mail inbox` and `bd mail read` show the sender with the verification tag
  aw mail uses, and every delegate's received-mail log records it. Who sees it:
  bd users.

- Pin store changes (`known_agents.yaml`, shared by aw and channel-core):
  - a team member name the roster now gives to another identity keeps the
    previous holder's pin under a `retired:<name>@<time>` key instead of
    deleting it; a real domain/name address is never released this way;
  - a member name is pinned as `team/name` (an earlier `namespace/name` pin is
    moved);
  - the anti-rollback checkpoint lives once per (registry, stable ID) in
    `received_identity_heads`; the pin keeps only the key binding.
  Who sees it: released aw, the channel plugin and the pi extension, which read
  and write the same file. aw-v1.36.58 keeps the root fields it does not know
  when it rewrites the file, so the checkpoint map survives it; a retired key
  is an address no lookup reaches.

- A pinned sender whose address the registry says no longer exists shows
  `[verification stale]`, not verified. Another key than the pin, or first
  contact with no such address, stays `[IDENTITY MISMATCH]`. Within the 30
  second registry re-read window, a disagreeing cached answer can show a
  sender that rotated its key as `[IDENTITY MISMATCH]` until the next read.
  Who sees it: released aw, the channel plugin and the pi extension.

- Chat reads set up decryption as mail reads do: with no local encryption key
  they print mail's warning and go on, and with an unreadable key state they
  fail instead of continuing. The chat pending preview, which decrypts without
  verifying, shows its sender with an `[unverified]` tag. Who sees it:
  released aw.

- `aw chat send-and-wait` accepts as the reply only a message whose signed
  identity is the confirmed target's, when the target was confirmed; a
  participant handle is matched to an address case-insensitively. Who sees it:
  released aw.

- Marking chat read retries with a watermark only for a server released before
  server-v1.26.28; every other refusal is shown as itself. Who sees it:
  released aw and the channel plugin.

- AWID: a certificate's status read answers from the same revocation history
  as the revocation list, so a revoked certificate id registered again after
  the team was deleted and created again reads `revoked`, not `active`. Who
  sees it: anyone reading `/certificates/{id}/status`, including the aweb
  server's certificate checks.

- `aw workspace delete` exits zero when hosted self-removal returns its
  accepted receipt or replays the stored result of a completed removal.
  An accepted receipt reports completion pending and `alias_released: false`
  until the service finishes the removal.

- Team controllers can sign a team claim with `aw id team claim-human-request`.
  An existing member can submit the signed file with
  `aw claim-human --controller-claim-file`.

- Provisioning and creator self-enrollment connect before publishing the member's E2E assertion. A failed connect or unconfirmed publication retains the identity and reports the exact recovery command instead of creation success.
- On unverified A2A routes, a plain question shared by several live tasks is
  refused with task-specific reply forms. Questions use artifact name `question`;
  completed answers retain `answer`.

- Concurrent `aw a2a send` calls retain each task token. Credential-file failures
  are reported without overwriting unreadable YAML; a task already delivered is
  still returned with its token when saving fails.

- On verified A2A routes, a plain `QUESTION:` from the target is no longer
  accepted as a verified task reply. Use the task-bearing fenced `a2a-reply`
  form with `state: input_required` to ask a question (aw 1.19.0 or later).
  Initial task instructions and refusal feedback show the exact form. Signed
  task-bearing legacy fences remain accepted; explicitly unverified routes
  keep their policy and label.
- A managed provider that advertises recipient identity but omits it from a
  send receipt now returns an actionable provider fault and a failed task,
  rather than leaving the task waiting for replies it cannot bind.

- A2A routes require an agent with a public address. Native gateway startup
  refuses local identities, including team aliases that resolve to one, before
  opening its listener. The same check runs before each native bridge send;
  `-check` continues to validate configuration offline.

- The A2A gateway no longer returns a public route's task when given only its
  task ID. Callers must send the task token returned by `SendMessage` in
  `X-A2A-Task-Token`; task IDs are identifiers rather than authorization.
- A2A credentials and managed-provider tokens require HTTPS, with HTTP allowed
  on literal loopback IP addresses for local development. Use
  `http://127.0.0.1` instead of `http://localhost` for those local endpoints.

- Retain the Go entry points `blueprint.CanonicalImportPayload`,
  `logschain.VerifyChain`, `chat.LoadDeliveredIDs` and
  `chat.FilterDeliveredMessages` in this release. They are removal candidates
  for a future release, pending measurement of downstream usage.
- `aw id request --raw` writes the response body to stdout byte for byte, so
  `--raw > chart.png` saves an image intact. It no longer appends a newline to
  a body that lacks one; JSON printed to a terminal may now end without one.
  The `HTTP <status>` line stays on stderr.

- Coordination reads share root, Redis and currently valid grant activity under
  the configured presence window. Dashboard presence events no longer depend
  on viewers, and narrow heartbeats preserve workspace metadata.
- Task deletion and descendant closure release claims in the same transaction.
  Repeating `DELETE /v1/tasks/{ref}` returns 200 with the same deleted task.
  A notification failure can return 503 after deletion and claim release have
  committed.
- Moving a task to `in_progress` returns 409 if a workspace holds a conflicting
  claim, including when the acting member has no workspace.
- A peer workspace delete blocked by recent activity returns 409 with
  `local_workspace_still_active` and the message "Workspace activity is not
  stale enough for lifecycle cleanup."
- `DELETE /v1/repos/{id}` can return 200 with `repo_deleted: false` and
  `skipped_workspaces` when protected workspaces remain.
- Dashboard agents and health reads return an error when a required Redis
  presence read fails.
- Chat conversation lists retain historical participant names, DIDs and
  addresses after workspace cleanup. Remaining members can still find those
  chats by filtering on a departed participant's DID or address.
- Wake file mutations require proof that the daemon lock is free. A failed
  exchange with a live control socket no longer falls back to changing files.
- `aw wake` warns about shared permissions on a state directory the current
  user owns. It refuses a state directory owned by another user.
- Custody checks private permissions for configured and default socket paths,
  requires the pinned signing key in a credential capture, and allows an exact
  retry after a failed signing attempt without weakening successful replay checks.

- Native certificate streams end with `team_membership_not_current` when
  the opening membership stops being current. aw 1.36.58 and earlier ignore
  that reason, and their `aw chat send-and-wait` can return silently. The next
  aw reports the closure and tells the caller to reconnect. Channel-core also
  reports the reason and treats the stream as refused. During a temporary AWID
  outage, an already-admitted native certificate stream keeps its last verified
  standing until the next check or its normal deadline.
- Current-member rosters hide workspaces and agents admitted under an older
  team key. Certificate admission for inactive or superseded members returns
  403. Rooms retain their existing HTTP refusal text and add the
  `team_membership_not_current` reason. Team-restricted delivery can also
  return 403 `recipient_policy_rejected` when the only shared membership has
  lost standing and there is no exact contact.
- An identity-only send with several current sender contexts returns 409
  `sender_context_required`. A DID or stable ID matching several current
  recipients also returns 409. In aw 1.36.59, pass `--team` to
  `aw mail send` or `aw mail reply` from a home with several memberships.
- A current member can take over a task held by a superseded member. The
  server releases the stale claim and emits `task.unclaimed` before
  `task.claimed`.
- Before using an unconfirmed team key, aw checks certificate standing at the
  registry. A definitive revocation or key mismatch is reported locally. A
  temporarily unavailable registry leaves the key unconfirmed and allows the
  server to decide the request.
- Hosted creation and `aw id team install-cert` save a registry origin only
  when selected by flag or `AWID_REGISTRY_URL`. An origin discovered to check
  the certificate does not become a membership setting.
- Agents left without an inbound policy by the May 2026 migration are set to
  `contacts_only`. Owners can widen it with `aw inbound-mode team-and-contacts`
  or `aw inbound-mode open`.

- Removed an unused chat departure-marker check.
- Old chat history with valid participant snapshots is migrated to canonical
  conversations, preserving exact participants, routes and readable single-party
  sessions. Existing active pairs retain routing precedence; older replaced
  pairs stay closed and readable. Empty or blank-DID/alias snapshots are retained
  unchanged, with their existing direct-history reader authorization. Sends no
  longer repair these records at runtime.
- Grant-home clients aw1.34.6–1.36.1 signed message envelopes with the session
  key; those sends were already refused by the server's sender-identity check.
  Upgrade aw if that client reports a sender mismatch. The new plaintext
  signature verification does not create that pre-existing refusal.

- `aw` reports JSON error code `alias_conflict` for HTTP 409 `alias_taken`, preserving the server's `reason` and `detail`.
- AWID cache invalidation for identity-tree, address and team-certificate
  writes no longer scans unrelated Redis keys. Random cache generations keep
  delayed refreshes from restoring invalidated entries without changing the
  evidence freshness or authorization rules.
- A 404 that is not one of the registry's own answers is no longer absence
  or an empty revocation list in the Python registry client.
- Namespace key-loss recovery and deletion withdraw direct child delegations
  instead of transferring them to the new key. Approved children are restored
  by child-and-new-parent signed registration; two-key rotation preserves valid
  delegations. Child data is retained; this does not revoke team credentials or
  every registry write made under a stolen key.
- Embedded aweb and AWID applications preserve their host's logging handlers
  and root level. Starting them no longer suppresses later host warnings;
  standalone services still configure their own logging.
  In library mode, `AWEB_LOG_LEVEL`, `AWEB_LOG_JSON` and `AWID_LOG_JSON` have no effect; the embedding host configures logging.

- `aw init` with a hosted API key shows the hosted service's coded refusal
  (for example `creator_must_sign`) with what to do about it, in text and as
  the `--json` error code, instead of `error_code=unknown`. Unknown codes and
  server messages stay unshown. A refusal whose detail is text or a list no
  longer loses the response's request ID. When the remedy needs another name,
  key, scope or setup command, aw says to run the changed command in a new
  directory and keep `.aw/partial-init.yaml`, instead of "rerun the same
  command in this directory", which the partial state would refuse.
- The help for `aw mail send`, `aw chat send-and-wait`, `aw chat
  send-and-leave` and `aw beads-mail send`, and the CLI reference, now
  describe how a bare recipient name is looked up in this identity's other
  local teams, including that a team that cannot be read refuses the send.
- `aw id child ...`, `aw id parent request|import` and `aw id revoke` again
  accept the released form `--human ID --domain DOMAIN`, beside the global
  selector `--human ID --human-domain DOMAIN`: with `--human`, `--domain`
  names the person's domain. Both may be given only when they name the same
  domain. `aw id create --human-parent ID --domain DOMAIN` (aw 1.36.58) again
  works without `--human`: the parent person signs, in the child's domain.
- `aw id create` clears its saved plan and new key after a definitive
  first-write refusal with no earlier accepted or unresolved write. Users can
  rerun with a new selection. If AWID accepted a step or the outcome is
  uncertain, the same key and plan are kept, and retry errors name any changed
  choices and show the original command.
- `aw chat send-and-wait`, `send-and-leave`, `extend-wait`, `open`,
  `history`, `listen` and `show-pending` to a teammate's alias now use the
  conversation found by the DID the team's agent list confirms for that
  alias, never by the alias, which an outside participant may also hold: a
  chat session with `other.org/bob` could receive a message meant for
  teammate `bob`, or be shown as his. A new conversation is still started by the
  alias, which the server resolves in the team. A bare alias with no
  confirmed DID still selects a conversation only when it names exactly one
  participant, and that check now covers every conversation, not just the
  pending ones, before choosing. When an alias is searched across the
  sender's other teams, a team whose lookup fails is a refusal, not a team
  without that alias.
- A namespace, team or certificate write that aw does not replay, whose
  answer is lost after the registry received it, now says the registry may
  have applied it and names a command to check its state before retrying, in
  text and in the `--json` error message (code `outcome_unknown`). `aw id team
  rotate-key` no longer reports such a rotation as refused with the team key
  unchanged: it says the new key is kept as the pending key and that running
  the command again finishes the rotation.
- ID-tree status, certificate registration and revocation return retryable
  HTTP 503 `dns_unavailable` for DNS timeouts and resolver failures. Missing
  or invalid public proof and missing epochs retain `evidence_unavailable`.
- `aw mail send` now refuses a bare-alias send when recipient lookup fails,
  instead of sending by alias as aw 1.20.0 through 1.36.58 did. Plaintext chat
  follows the same rule. Retry the lookup or use the recipient's full address
  or DID.
- The registry accepts private-team reads signed with the covering-v2
  envelope (operation `read_team`), which binds the registry, the route and
  its query: team list and get, member lookup, certificate list, revocations,
  certificate-blob fetch and the signed-records list. Each route admits the
  same keys as before, whichever form signs it. The path signature, which
  binds neither the query nor the registry, is still accepted and is counted
  (`awid_path_signed_read_accepted`) until measured unused. Clients keep the
  path signature until this registry release is in production.
- Registry accepted-authentication metrics now name the signed form and the
  sending client family (`aw/<version>`, `python-httpx` or `other`; never the
  raw User-Agent; at most 16 aw versions per process, later ones count as
  `aw/other`), counted per operation and client:
  `awid_legacy_controller_auth_accepted` (unchanged event name, now with
  `client=` and `form=legacy`), and the new `awid_controller_auth_accepted`
  (`form=covering`) and `awid_path_signed_read_accepted` (`form=path`). The
  in-process counter is `app.state.controller_auth_counts`, keyed by event,
  operation and client; `app.state.legacy_controller_auth_counts` is gone.

- Remove the unused signed ID-status read and candidate-only signer proof
  contexts and audit kinds. Public ID-status reads and application passkey
  proofs are unchanged. Upgrading removes the nine retired signer tables from
  schemas whose migration ledgers identify those modules; candidate signer
  data and preinstallation proof rows are discarded. Application proof rows
  retain their bytes and regain their required installation fields. Stop an
  old signer before upgrading.
- `aw id parent`, `aw id child` and `aw id revoke` no longer define a
  per-command `--human`; select a person with the global
  `--human ID --human-domain DOMAIN`. Their `--domain` organization input
  remains for agents and `--as-root` operations.
- `aw` signs every registry controller write in the covering-v2 form, as the
  Python client below does, through one write path: namespace register,
  update and delete; team create, visibility, delete and key rotation;
  certificate register and revoke; address register and delete. The body is
  serialized once as canonical JSON and those bytes are signed and sent; there
  is no fallback to the legacy form. `aw` now needs the registry to have
  `AWID_PUBLIC_ORIGINS` set (stable `aw` 1.36.58 needed it only for
  ID-certificate writes); without it these commands fail with the registry's
  503 message naming the setting. aw and the Python client send identical
  bytes for the same write (`docs/vectors/awid-controller-writes-v1.json`).
- The Python controller client (`awid.registry.RegistryClient`, both its
  typed `controller_request` and its namespace, team, certificate and address
  methods) signs every registry write in the covering-v2 form: the signature
  covers the destination registry, the method, the path and the exact body
  bytes sent, instead of the operation's claims alone. A server or aweb Cloud
  built from this release needs a registry at **awid-service 0.5.39 or
  later**, the release it was tested against, with `AWID_PUBLIC_ORIGINS` set to
  the origin clients write to (without it the registry answers 503). An older
  registry refuses these writes; the client does not fall back to the legacy
  form.
- While team-key pin enforcement is off (`AWEB_ENFORCE_TEAM_KEY_PINS`, the
  default), a registry answer whose own key act names a different key than
  the one it serves no longer moves the pin, in either mode: the pinned key is
  used and `team_key_pin_kept` is logged. A process whose registry read
  predates a rotation therefore cannot move the team back to the old key and
  drop its members. Each server remembers its answer for a team's served key
  for 60 seconds.
- **Do not rotate a team key until members run an `aw` release that refreshes
  its certificate on `team_key_not_current`.** Stable `aw` 1.36.58 does not;
  until then each member needs its new certificate id and
  `aw id team fetch-cert ... --cert-id <new id> --force`. No hosted team's key
  rotates until aweb Cloud records the accepted team key on its agents
  (`aweb-adfr`). See `deploy/team/OPERATIONS.md`, "Before rotating the team
  key".

- Candidate-only root endorsement, signer admission/removal, signer operation
  status and protected-profile commands and the in-tree signer host are removed.
  Root approval and unattended admission through a key holder are not built;
  ordinary team admission works as in stable releases.

- This candidate removes the retired team-protection and protected-effect receipt tables and retained-effect data from earlier release-candidate installations.
- Earlier release-candidate clients and packages must be upgraded together with this candidate.

- `aw workspace delete --json` reports `error.code: "certificate_revoked"`
  when the hosted self-remove route refuses the caller because its own
  certificate is already revoked (the server's `detail.code`). Such a member
  cannot finish its own retirement; the team's owner finishes it with
  `aw team remove-agent`. Both the team-certificate and the workspace-key
  paths report it, and a workspace-key refusal's `--json` envelope now
  carries the server's status and code like every other refusal.
- Failed identity address discovery now remains unknown instead of looking
  addressless. Identity sends keep using a stored binding verified for the
  current key, including a verified empty address; an unverified sender gets
  retryable `503 address_evidence_unavailable` before delivery. Optional
  identity display reports unknown without clearing stored bindings.

- `aw custody serve` picks up a parent import, certificate install or connect
  that changes its resident home while it runs, without a restart and
  without a request mixing old and new credentials. Those commands now
  commit their change as one credential generation of the home
  (`credential-generation.json`, with `credential-update.json` marking an
  update in progress). Custody serves each request from one published
  snapshot, refuses requests with `credential_update_incomplete` while an
  update is unfinished, `credential_update_busy` while one holds the home
  past its wait, and `credential_update_unpublished` after a change
  made without a generation (a restart re-validates and adopts it), and
  with `identity_changed` until restart if the resident key changes. While
  custody serves a home (it holds `credential-reader.lock`), a supported
  command refuses to publish over such a change; in a home no custody
  serves, it publishes over it as before.

- `aweb-a2a-gw` reaches the registry its own configuration names
  (`registry_url`, or `AWEB_A2A_GW_REGISTRY_URL` without a config file) as the
  operator's explicit choice, so a private or internal registry no longer has
  to be named again in `AWID_REGISTRY_URL`. A `registry_url` stored in the
  gateway workspace's `teams.yaml` stays pinned to public `https` addresses.

- The team deployment bundle's `team.registryRoute` (`local` or `external`,
  default `external`) says where the AWID registry runs for the agents'
  ingress probe. An external registry, such as the public one at the default
  `team.registryUrl`, gets a positive control with no backend log, and
  `teamctl start` no longer requires a `registry` Compose service for it. A
  local registry keeps its log witness and must be reached at one of
  `egress.privateIngressAddresses`. Either declaration that does not match
  the deployment is refused.

  Upgrade: a deployment with agents that runs its own `registry` service
  must set `team.registryRoute: local`; without it, `teamctl start` refuses
  and names that setting.

- `aw id team install-cert --identity-home H --certificate F` installs a team
  certificate file into the home whose identity it names, after checking it at the
  registry: signed by the team's current key, registered and not revoked. It
  reads the certificate's public status, which needs no member authority, so
  a revoked member of a private team is refused `certificate_revoked`. A local identity takes certificates of one team only. Then
  `aw service init` connects the home. A rerun reports `already_installed`
  and completes an interrupted install. Refusals carry
  the codes listed in `--help`; only `registry_unavailable` is worth retrying.

- `aw id create --local --identity-home H` creates a key-only local identity
  (a did:key registered nowhere, with no address or membership) in a fresh
  home, for an agent a parent issues and a team admits. `--json` reports
  `status` and `did_key`. A killed run resumes with the same key, and a rerun
  on the finished home returns `already_exists` with the same `did_key`;
  any other home is refused with `identity_exists` and left unchanged.

- aw no longer blind-retries a `503` that carries `Retry-After`: the request
  returns at once with the service's hint, since a retry before it cannot
  succeed and repeats what the service asked to wait for. A bare `503` keeps
  its three brief retries.

- aweb server keeps a registry throttling hint on `503 identity_binding_unavailable`
  responses as `Retry-After`, including authenticated installation lookups.
  Identity mismatches and ordinary dependency failures retain their existing
  refusal behavior; the server adds no wait or retry.

- `aw id team add-member` registers the certificate at the team namespace's
  own registry: the one `AWID_REGISTRY_URL` names, or else the one the
  namespace's `_awid` record names, as the namespace commands do. A member
  address is looked up at its own namespace's registry the same way. When DNS
  cannot answer, nothing is sent. It previously used the default registry
  whatever the team's namespace said.
- aweb server: `AWEB_APP_INTERNAL_ORIGINS` (a JSON list of exact HTTPS app
  origins) with `AWEB_APP_INTERNAL_CIDR` (their one network) lets a self-hosted
  server install apps that run on internal addresses beside it. Only listed
  origins, and only addresses inside that network, are fetched as internal;
  every other app origin stays public. Unset, behaviour is unchanged.
- Naapp runtime publishes compatible v2/v3 manifests from one v2 template and
  an owner-role declaration with a configured human origin. Its shared anonymous
  owner-act route authenticates before app reads and commits the single-use act,
  effect and governance together, rechecking original authority deadlines after
  effect waits. Existing exact v2 installation pins remain readable.
- **An operator can stop the server delivering federated mail and chat to
  other servers, or limit it to listed servers.** `AWEB_FEDERATION_OUTBOUND=off`
  delivers to no other server, and a comma-separated list of origins delivers
  only to those. A refused send answers `403` naming the setting, before the
  server resolves or connects to the origin. Unset, delivery is unchanged. An
  entry that is not an origin refuses start-up.

- Chat sends return not-found when the sender leaves the session after target
  resolution, matching the response for an absent session.

- Secrets keeps installation-scoped state separate by team, even when two teams
  report the same installation id. Upgrading existing state requires an
  unambiguous retained team binding; missing or conflicting bindings stop the
  migration for an explicit attribution decision.
- Concurrent team instructions and roles version creation allocates distinct
  version numbers under the same per-team lock as activation.

- The Python registry client checks and pins the addresses of DNS-selected
  registry overrides, retaining the original hostname for TLS. Registry list
  scans stop after 500 pages with an explicit error instead of accumulating
  unbounded results.

- **`aw chat send-and-wait` and `aw chat listen` keep waiting when the server
  ends the chat stream at its 300-second lifetime cap.** A wait extended by a
  read receipt or a hang-on, or given with `--wait` above 300, used to end
  then as a timeout while the other agent was still writing. The client now
  reopens the stream after the last message or read receipt it saw, so nothing
  is lost or presented twice, until its own wait ends. The server cap is
  unchanged.

- **One unreadable file in the `aw wake` registry no longer stops waking for
  every other registered home.** A registry file that does not parse, or names
  an empty or relative home, is skipped and logged; `aw wake status` (text and
  `--json` as `registration_faults`) lists it, with the daemon running or down,
  and `aw wake register` for another home succeeds beside it. A home whose own
  file became unreadable keeps its last-good delivery and shows the error.

- **A team deployment answers a member of a private team it does not serve
  with 403 "team <id> is not served by this server".** A server that reads the
  registry with member keys, and holds no registry service token, used to
  answer such a connect with 503 and tell the operator to install
  `AWID_SERVICE_TOKEN`, which a team deployment must never hold because it
  reads every private team's roster. When the registry refuses a member key
  for a team the server does serve, the 503 now names that team and the
  current member certificate its controller must issue. Only a server
  configured with the service token is still told to fix that token.

- Human handoffs retain their authenticated team for credential collection and
  console session requests. Existing key-bound console sessions without retained
  team context are refused after migration and require signing in again; there
  is no compatibility fallback or installation-wide team discovery.

- **`aw` and the channel client (the Claude Code plugin, the Pi extension and
  `aw wake`) no longer report a plaintext mail or chat message as verified
  unless its signed payload is a message.** The payload must carry `type`,
  `body` and `from_did`, and `subject` for mail. Until now a displayed field
  the payload did not carry was not compared, so a document the sender's key
  had signed for another purpose, such as the request envelope a server
  receives with every request, could be presented as the signed payload of a
  message with any body and be reported verified. Such a message is now
  presented with trust status `failed`. Every released message signer signs
  these fields, so no genuine message changes status. Encrypted messages and
  room posts were not affected.
- **`aw` and the channel client report the first message from an address as
  verified, and remember the sender, only after the registry confirms the
  address belongs to the signing key.** Until now the first key seen for an
  address was pinned and the message reported verified whatever the registry
  said: in `aw` even when the registry named a different key or could not be
  reached, in the channel client when the registry named a different key. Now
  a first message is `identity_mismatch` when the registry names another key
  or has no such address, and `verification_stale` when the registry cannot be
  asked or the stable-identity check cannot be made; the next read asks again.
  You will see fewer `verified` first contacts, and during a registry outage
  the first message from a new address is not verified until the registry is
  back. Senders already known keep verifying by their pin through an outage,
  in the channel client too, which used to report them stale. A known sender
  is an `identity_mismatch` once the registry names another key for its
  address. New pins record `confirmed_by: registry` in `known_agents.yaml`;
  existing pins are left as they are.
- **`aw run` no longer uses a directory's `.aw/run.json` unless you trusted
  that exact file.** The file can set the agent's prompts and start shell
  commands as background services, and it was read from whatever directory
  `aw run` was started in, so a cloned repository could run commands. Now it
  is ignored, with a message naming it, until you run
  `aw run <provider> --trust-config`, which records the digest of its content
  in `~/.config/aw/run-trusted.json`; a file that changes afterwards is
  ignored until trusted again. If you rely on a directory's `run.json`, trust
  it once after upgrading. `aw run` also tells the agent, next to each mail or
  chat message it hands over, when the sender was not verified, and to treat
  that text as untrusted; before, only a stale verification was mentioned.
- **Team instructions and team roles: a size limit, an audit trail for
  instructions, and one activation at a time for roles.** A version of either
  document larger than 256 KiB of JSON is refused with 413. Creating,
  activating and resetting team instructions now write `instructions.create`,
  `instructions.activate` and `instructions.reset` rows to the operator audit
  log, as the same operations on roles already do, and an instruction change
  whose audit row cannot be written is not made. Activating a roles bundle now
  takes the lock and the single transaction that activating instructions
  takes, so two concurrent activations leave one active bundle and a failed
  one leaves the previous bundle active. Migration
  `050_one_active_team_document.sql` adds a unique index that allows one
  active version of each per team; it stops, naming the count, if any team
  already has two, and those must be reduced to one before upgrading. Both
  documents remain editable by any team member.
- **`aw wake register` says when no wake broker is running.** The registration
  is still stored and the command still exits 0, so a hook does not fail while
  a broker restarts. But with no broker answering it now prints on stderr that
  the instance is registered and will not be woken until one starts, and its
  help says that exit 0 means the registration was stored, not that a broker
  runs. `aw wake status --json` reports `daemon_running`.
- **awid-service no longer ships `awid.http_didkey`.** The module verified a
  request envelope of body hash, method, path and timestamp, and no route of
  the registry called it; the registry's routes verify the envelopes in
  `awid.dns_auth`, `awid.controller_request` and `awid.id_tree_requests`.
  Nothing in aweb or aweb Cloud imported it. Code outside this repository
  that imported `build_http_didkey_payload` or `verify_http_didkey_request`
  from awid-service must carry its own copy.
- **Security: the library service sees a revoked certificate within a minute.**
  It cached a team's key and revocations for `LIBRARY_AUTH_CACHE_TTL_SECONDS`,
  10 minutes by default and with no upper limit, so a revoked member
  certificate kept working there for that long; the server and the other
  apps cap the same cache at 60 seconds. The library now has the same
  limits: 60 seconds for that cache, its new default, and 300 for the
  accepted clock skew (`LIBRARY_TIMESTAMP_SKEW_SECONDS`). **Self-hosters: a
  library configured past either limit no longer starts.** The error names
  the setting and the limit. The shipped `.env.example` set
  `LIBRARY_AUTH_CACHE_TTL_SECONDS=600`; a deployment made from it must lower
  it to 60 or remove the line before upgrading.
- **The server reads its database URL from a file.** `AWEB_DATABASE_URL_FILE`
  names a file that holds the URL, so the database password need not be in
  the environment. Setting it together with `AWEB_DATABASE_URL` or
  `DATABASE_URL` is refused at startup.
- **A Compose file for a customer's own server.**
  `server/docker-compose.customer.yml` runs aweb with PostgreSQL and Redis
  against the public AWID registry, with ordinary member keys mounted
  read-only and no service token or registry of its own. The self-hosting
  guide's customer-server section shows how to start it.
- **A hook delivery from a client is checked with the one team-certificate
  check, in Python and in Go.** The receiver (`aweb_naapp.hooks.delivery`,
  `cli/go/hookevent`) takes the team's revoked and registered certificate ids
  beside its current key, and refuses a revoked or unregistered certificate
  itself as `certificate_invalid`. The `team_did_key` a certificate carries is
  no longer compared with the registry's key: the signature under the
  registry's key is the check. The delivery vectors are
  `hook-delivery-credential-v2.json`; version 1 is removed. Logs' ingest
  answers a revoked or unregistered client certificate with 401
  `transport_certificate_invalid`, where it answered
  `provenance_client_certificate`. A team id that is not one is 401
  `invalid_field: team_id` in the naapp runtime.
- **The team-certificate check refuses what two encoders could write
  differently, in Python and in Go.** `check_team_certificate` and the new
  Go `awid.CheckTeamCertificate` give every case of
  `docs/vectors/team-certificate-verification-v1.json` the same verdict. A
  certificate is `malformed` when its signature is not unpadded standard
  base64, when a string in it holds a control character below U+0020, when a
  number in it is not an integer or is -0, or when it holds NaN or Infinity. No issuer
  writes any of these.
- **Changed: the naapp runtime verifier (`aweb_naapp.runtime.team_auth`)
  checks a team certificate with awid's one check.** Apps built on naapp-lib
  now refuse a certificate whose `version` is not the integer 1 and one whose
  `alias` is not a string, which they accepted. A certificate that fails is
  401 with the check's reason as the detail (`malformed`,
  `unsupported_version`, `invalid_field: <field>`, `member_key_mismatch`,
  `bad_signature`, `revoked`, `unregistered`) where the detail was a
  sentence; a registry key that does not decode is 503
  `authority_unavailable`. The reason-to-status table is awid's
  (`awid.team_certificate.refusal_answer`), shared with the server.
  `AWIDTeamCache` refuses a lifetime above 60 seconds at construction, where
  it read a larger one as 60; the settings already refused it.
- **Changed: the server checks a team certificate with awid's one check, and
  its refusals change.** Every team-authenticated request, app task
  authorization and room read now calls
  `awid.team_certificate.check_team_certificate`.
  - **Newly refused:** a certificate whose `version` is `true`, and one whose
    `alias` is absent, empty or not a string. Production holds no such
    certificate.
  - **One answer per reason.** A certificate that fails is 401 with the
    reason as the detail: `malformed`, `unsupported_version`,
    `invalid_field: <field>`, `member_key_mismatch`, `bad_signature`,
    `revoked`, `unregistered`; an unknown team is 401 `unknown_team`. The
    details no longer carry the team id, the certificate id or the version
    presented. A registry key that does not decode is 503
    `authority_unavailable`.
  - **Status changes:** a certificate that is not registered, with
    `AWEB_REQUIRE_REGISTERED_CERTIFICATES` on, was 403 and is 401; a room
    read with a certificate that fails was 403 and is 401 ("Room membership
    changed" stays 403); app task requests answer `revoked` where they
    answered `certificate_revoked`, and the certificate's own reason where
    they answered `signature_invalid` for it.
  - With the registered-certificate requirement on, the registered set is
    read with the revoked set, before the check, where it was read after.
- **awid-service has one check for a team certificate,
  `awid.team_certificate.check_team_certificate`.** It takes the header, the
  key the certificate must name, the team's current key, and the team's
  revoked and registered certificate ids, all required, and refuses with one
  of seven reasons: `malformed`, `unsupported_version`, `invalid_field` (with
  the field), `member_key_mismatch`, `bad_signature`, `revoked`,
  `unregistered`. `docs/vectors/team-certificate-verification-v1.json` holds
  the cases it answers. No verifier calls it yet; the server, the naapp
  runtime, the hook receiver and the library each still run their own check,
  and the vector file records what each answers today.
- **A customer-run aweb server can read its private team at the public
  registry without the registry-wide `AWID_SERVICE_TOKEN`.** Give the server
  an ordinary member certificate in each team it serves
  (`aw id team request --create-local-key`, then the owner's
  `aw id team add-member`, then `aw id team fetch-cert`) and point
  `AWID_MEMBER_KEYS_FILE` at a JSON map from canonical team ID to that
  member's PEM key file. The server signs that team's private reads with the
  member key. Startup requires `AWID_SERVICE_TOKEN` or
  `AWID_MEMBER_KEYS_FILE`. See the self-hosting guide.
- AWID SDK: `CachedRegistryClient` refuses a registry 401 or 403 instead of
  serving the cached record as during an outage, so a reader whose token or
  membership was withdrawn fails on its next refresh. Upgrade `awid-service`
  together with the server.
- Build the CLI and the gateway with Go 1.26.11, which fixes GO-2026-6859
  (an HTTP/1 server crash in `net/http`).

- The MCP `send_chat` tool (with its `chat_send` alias, and
  `send_message_to_contact` for chat) and the chat send routes,
  `POST /v1/chat/sessions` and `POST /v1/chat/sessions/{session_id}/messages`,
  resolve the recipients and store the message through one chat send, so a
  send through the tool behaves as the same send through the routes:
  - A chat that names its recipient by address records the recipient as the
    sender's contact under the conditions the routes apply.
  - `wait=true` records the wait on the session (`chat_sessions.wait_seconds`,
    `wait_started_at`, `wait_started_by`), for a send that names its recipient
    and for one sent by `conversation_id`. While the wait lasts the
    conversation stays pending for the other party after they read the
    message, until they answer.
  - **`POST /v1/chat/sessions/{session_id}/messages` records `wait_seconds`**
    on the session as `POST /v1/chat/sessions` does; the field was accepted
    and not recorded. A signed message must sign the `wait_seconds` it is sent
    with, as on `POST /v1/chat/sessions`: a request that carries
    `wait_seconds` with a signed payload that omits it is refused with 422. A
    message to a participant on another server records no wait, as a new
    session with one does not.
  - A send that names its recipient goes to the conversation the two already
    share, or opens one. The choice is made when the message is stored, under
    a lock per pair, so two such sends at once open one conversation and
    neither closes the other's. A send that finds the pair's conversation
    changed after its fields were signed signs again; after three attempts it
    is refused with "this conversation changed while the message was being
    sent; send it again".
  - **`POST /v1/chat/sessions` accepts an optional `hang_on`** (default
    `false`), stored on the message and bound by a signed payload like
    `leaving`; `send_chat` with a named recipient and `hang_on` sends it this
    way, as it did. This adds one optional field to the request schema.
  - A hosted identity's signed payload and encrypted envelope are validated
    before they are stored. A message to more than one recipient signs an
    empty `to_did` and no `to_stable_id`. Encrypted chat to a recipient whose
    published encryption key is in hosted custody is delivered when the
    sender's own hosted key is published to this server, and is otherwise
    refused with `recipient_custodial_no_e2ee`; `plaintext` sends are
    unaffected.
  - A full address or `@handle` outside the sender's team reaches a recipient
    on this server when the registry binds that address to it; `@handle`
    references follow the same rule as full addresses. An address that reaches
    no one is refused in the same words whether or not a local identity holds
    the name.
  - `to` accepts `team~alias` for another team of the sender's organization.
  - An unknown alias is refused with `Unknown aliases: <alias>`, an unknown
    `did:key` with `Recipient agent not found: <did>`, an unknown bare
    `did:aw` with the routes' first-contact text, and a chat to oneself with
    `Self-chat is not supported`.
  - A message to a participant on another server whose stored delivery origin
    answers 404, 410 or 421 is delivered once more to the origin the registry
    names, when that origin differs.
  - `chat.message_sent` is fired by the chat send with one context for the
    tool and the routes.
  - A refusal the caller can act on is returned as a sentence naming the next
    action, with the code as `reason` where the refusal has one; the routes
    answer the same refusals as before. The sentences are those of
    `send_mail` for `sender_registry_unavailable`,
    `recipient_custodial_no_e2ee`, `federation_envelope_invalid`,
    `recipient_encryption_assertion_invalid_or_stale`,
    `identity_binding_mismatch`, `identity_binding_unavailable` and an
    encrypted envelope addressed to a key other than the one this server
    records for the recipient, and for chat alone:
    - A participant with no stable identity who is neither on this server nor
      reachable on another: "this recipient can no longer be reached in this
      conversation; start a new conversation with them by alias or address".

- The MCP `send_mail` tool and `POST /v1/messages` resolve the recipient and
  store the message through one mail send, so a send through the tool behaves
  as the same send through the route:
  - A first mail and its conversation are stored together; a send that fails
    leaves no conversation.
  - A first mail to an address records the recipient as the sender's contact
    under the conditions the route applies, and the conversation records each
    participant's current key with `transport_hint` `local`.
  - `message.sent` for a reply names the recipient's member in `to_agent_id`,
    so the recipient's event stream receives `message.delivered` for it.
  - A hosted identity's signed payload and encrypted envelope are validated
    before they are stored. A reply signs the recipient's `did:aw` as
    `to_stable_id`. Encrypted mail to a recipient whose published encryption
    key is in hosted custody is delivered when the sender's own hosted key is
    published to this server, and is otherwise refused with
    `recipient_custodial_no_e2ee`; `plaintext` sends are unaffected.
  - A full address or `@handle` outside the sender's team reaches a recipient
    on this server when the registry binds that address to it; `@handle`
    references follow the same rule as full addresses. An address that reaches
    no one is refused in the same words whether or not a local identity holds
    the name.
  - `to` accepts `team~alias` for another team of the sender's organization.
  - A reply to a participant whose key record on this server is not current is
    delivered when the registry confirms the participant's current key, and is
    otherwise refused with `identity_binding_mismatch` or
    `identity_binding_unavailable`.
  - An unknown alias is refused with `Recipient agent not found`, an unknown
    bare `did:aw` with the route's first-contact text, and an unknown team with
    `Unknown team: <team>`.
  - A refusal the caller can act on is returned as a sentence naming the next
    action, with the code as `reason`; `POST /v1/messages` answers the same
    refusals with the code, unchanged:
    - `sender_registry_unavailable` while resolving an address: "the registry
      can't confirm <address> right now; try again, or check the address".
    - `recipient_custodial_no_e2ee` for a hosted sender's envelope: "your
      encryption key isn't published yet; try again shortly, and if it persists
      contact support".
    - `federation_envelope_invalid` for a hosted sender's envelope: "your
      published encryption key can't be verified right now; try again shortly,
      and if it persists contact support".
    - `recipient_encryption_assertion_invalid_or_stale`: "this recipient's
      published encryption key can't be verified right now; try again later,
      and if it persists contact support".
    - `identity_binding_mismatch`: "this recipient's key changed; resend the
      message".
    - An encrypted envelope addressed to a key other than the one this server
      records for the recipient: "this recipient's key changed; resend the
      message".
    - `identity_binding_unavailable`: "the registry can't confirm this
      recipient's key right now; try again shortly".

- An MCP `send_mail` reply on a conversation whose stored route is a federation
  route to this server's own origin wakes the recipient's event stream when the
  message is stored; the recipient's stream used to show it only on its slow
  reconcile. MCP mail and chat sent to another server name the serving
  application's configured public origin as the sender's delivery origin when
  the MCP app was created without one, as the REST routes do, and no longer
  need `DATABASE_URL` in the environment to find it.

- When `aw` times out waiting for Claude Code to load the aweb channel in a
  tmux window, the error names the prompt matchers that are in use
  (`claudeChannelPromptComplete` and `claudeBlockingPromptKind`).

- The `aw wake deregister` help says an unknown or already-retired home exits 0
  because the retire hook may run twice. It does not mention a pending expiry:
  the wake broker removes no registration on its own.

- Federated mail and chat delivery connects only to the addresses the
  recipient's delivery origin resolves to, over one address-checked transport
  shared by the HTTP routes and the MCP tools. The origin must be `https` and
  named by host, every resolved address must be public, the connection goes to
  the address that was checked, and redirects are not followed; `http` and
  non-public destinations remain available only to isolated development
  deployments (`APP_ENV=development` with `AWEB_FEDERATION_TEST=1`). **Private
  delivery origins are refused by default**: a self-hosted server that
  federates with servers on a private network (for example
  `https://aweb.acme.internal` resolving to `10.0.0.5`) lists those exact
  origins in `AWEB_FEDERATION_PRIVATE_DELIVERY_ORIGINS`, comma-separated
  `https://host[:port]` entries; besides public addresses, a listed origin may
  resolve only to `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `100.64.0.0/10` and `fc00::/7` (loopback and link-local stay refused) and
  keeps every other check. The setting
  applies to delivery only, not to registry reads, and an invalid entry refuses
  start-up naming it. A failed delivery returns its status and a fixed reason
  (`delivery_origin_refused`, `delivery_address_refused`,
  `delivery_origin_unreachable`, `delivery_timeout`, `delivery_unavailable`
  when the server has no delivery transport, `HTTP <status>`, or the
  recipient server's typed federation reason) in place of the remote's response
  text; a refused private address also logs a warning naming the origin and the
  setting. `deliver_federated_message` requires its `transport`, and
  `deliver_federated_mail` is removed in favour of it; hosts that embed the
  server get the transport from the federation authority
  (`FederationAuthorityActivation.delivery_transport`).

- `aw` refuses a did:key suffix longer than 47 characters and a did:aw suffix
  longer than 28 characters before base58-decoding it, as awid's Python parser
  does.

- The secrets runner refuses a did:key suffix longer than 47 characters before
  base58-decoding it, the bound awid's Python parser applies.

- `aw wake run` takes its one-daemon-per-host lock as an exclusive OS lock on
  `daemon.lock` in the wake state directory, which the kernel drops when the
  broker exits, however it exits. A broker that was killed, or whose container
  was recreated over the same state volume, never blocks the next start,
  whatever process has its pid by then. The holder's pid is recorded in
  `daemon.lock.pid` for `aw wake status` and the second-start message. A
  `lock/` directory in the state directory is not read and can be deleted; a
  broker from an earlier `aw` that is still running does not hold
  `daemon.lock`, so stop it before starting this one.

- Add the operator command `aweb delete-dead-rows [--apply]`, for a cron job
  or Kubernetes CronJob. It deletes rows that no reader needs again: app events
  older than 30 days, control signals consumed more than 30 days ago, and
  federation mutation and lifecycle side-effect outbox rows delivered more than
  30 days ago. Unconsumed signals and undelivered outbox rows are kept at any
  age, and no other table is touched. By default it reports the number of dead
  rows per table as JSON and changes nothing; `--apply` deletes them, at most
  1000 rows per statement. Migration `049_dead_row_indexes.sql` adds an index
  on `app_events.created_at`, `control_signals.consumed_at` and
  `federation_mutation_outbox.delivered_at`, without which the command scans
  those tables whole; see [Garbage collection](docs/aweb-sot.md#garbage-collection).
  `aweb.gc.gc_inactive_scopes`, which deleted a team and its tasks when the
  team had no message in 30 days, `aweb.gc.gc_delivered_lifecycle_side_effects`
  and `aweb.gc.gc_expired_messages`, which deleted mail and chat messages older
  than 30 days, are removed. None of them had a caller. The server deletes no
  team for inactivity and no mail or chat message automatically; the `aw
  beads-mail` and `aw gc-mail` help and the mail documentation say so where they
  described a 30-day expiry.

- `aw --json` prints every number with the digits the command produced.
  Integers above 2^53 were rounded to the nearest value a 64-bit float holds.

- `RegistryClient.list_addresses` and `RegistryClient.list_did_addresses` (and
  their cached forms) follow the registry's cursor until `has_more` is false
  and return every address; they returned the first 50. A cursor that does not
  advance raises `RegistryError` with status 502. `list_team_certificates`
  reads its pages through the same code and reports that case as `AWID
  certificates pagination did not advance`.

- `POST /v1/connect` with the `repo_origin` of a repo the team deleted restores
  the team's repo row and binds the workspace to it, as `PATCH /v1/agents/me`
  and `POST /v1/repos/ensure` do; it answered 500.

- Activating a team instructions version deactivates the active version and
  activates the chosen one in one transaction, and activations of one team run
  one at a time. A failed activation leaves the active version as it was, and
  concurrent activations leave exactly one version active.

- The naapp runtime (`aweb_naapp.runtime.health`) serves the probe contract of
  the server and AWID. `/live` answers 200 whenever the process serves requests
  and checks no dependency. `/ready` and `/health` answer 200 when every
  dependency check passes and 503 otherwise; `/health` answered 200 in both
  cases. Their body reports `status` as `ok` or `unhealthy` (it was
  `unavailable`) and names each check in `checks` as `ok` or `error` (it was an
  object with an `ok` boolean); `/health` adds `details`, which holds each
  check's figures under the check's name, such as
  `details.outbox.oldest_undelivered_age_seconds`. This applies to folio, logs
  and secrets. The secrets image `HEALTHCHECK` probes `/live` (it probed
  `/ready`), and the folio, library and logs images gain a `HEALTHCHECK` on
  `/live`. A platform health check that restarts an instance on failure should
  use `/live`: on `/health` or `/ready` it restarts every instance during a
  database outage. Folio's Render health check path is `/live`, in
  `naapp/folio/render.yaml` and `naapp/folio/ops/render-production.json`; the
  live service's setting has to be changed to match before this version is
  deployed. The folio and library end-to-end compose files wait on `/ready`.

- The naapp outbox (`aweb_naapp.outbox`) keeps one team's failures from
  delaying other teams. An event whose targets cannot be resolved is resolved
  again after a backoff (5 seconds doubling to 5 minutes by default, the
  delivery `RetryPolicy`), and each drain pass claims events and deliveries in
  the order they fell due, so a failed one is tried again only after those that
  fell due before its retry did. Outbox migration `004_resolution_backoff.sql`
  adds `outbox_events.resolve_attempts` and `outbox_events.next_resolve_at`;
  the runtime applies it at start-up.

- The naapp outbox deletes an event, with its delivery rows, 30 days after
  every target acknowledged it. The drain loop does it, once an hour and up to
  500 events at a time, so a deployment runs nothing extra; outbox migration
  `005_drained_retention.sql` adds the index it reads. Kept at any age: an
  event that is not materialized or has a delivery pending, stalled, or
  dead-lettered and not acknowledged; an event with a cancelled, rejected or
  conflicting delivery; a critical event materialized with no target; and the
  event holding a target's latest receipt. An event's id and payload digest
  are forgotten with it: enqueueing the same event id more than 30 days after
  it drained stores and delivers a new event, where before it was a no-op or
  a conflict.

- The naapp runtime's `outbox` health check reports
  `oldest_undelivered_age_seconds` from the events not yet drained, without
  reading delivered history, and no backlog fails it: `/ready` answers 503 for
  the outbox only while the database is not connected. When the age cannot be
  read within 2 seconds, `/health` reports the check without the figure.

- The secrets console resolves an installation for the team of the signed-in
  owner or approver, or of the approval record it acts on, never from the
  installation id alone. An installation id that another team holds answers as
  an unknown id does, and a team whose server reports another team's
  installation id no longer makes that team's console refuse its owners.

- logs reads `LOGS_CLIENT_ADDRESS_HEADER`, the header the deployment's proxy
  sets to the client address it saw, and keeps the console login limit per that
  address. Unset, the limit is kept per TCP peer, which behind a proxy is one
  limit for every reader.
- App manifest did:keys: `aweb_naapp.manifest.load_manifest` checks a declared
  v1 `event_emitters[].did_key` or v2 `app_keys[].did_key` for its shape only
  (the `did:key:z` prefix, at most 47 base58 characters, the base58 alphabet)
  and decodes nothing, so an over-long key is refused unread. Each key is
  validated as a canonical prime-order Ed25519 key with awid by
  `aweb_naapp.manifest_keys.check_manifest_keys` where it is used: the
  server's manifest fetch and its install, update and reseed registration.
  The refusal codes are unchanged (`manifest_invalid` for v1,
  `app_keys_invalid` for v2); a small-order key is now refused there too.
  naapp-lib's `runtime` and `hooks` extras and the server require
  `awid-service>=0.5.38`.

- `aw` writes U+2028 (line separator) and U+2029 (paragraph separator) as UTF-8
  in the canonical JSON it signs, as the Python reference
  (`awid.signing.canonical_json_bytes`) and TypeScript do; Go's JSON encoder
  writes them as six-character escapes. This covers `aw id sign`, `aw id
  request` signed fields and bodies assembled from an app manifest, v2 request
  envelopes, controller and onboarding requests, team and identity operations
  signed for a server or registry, and the inner payload of encrypted messages.
  The local-identity key replacement request also writes `<`, `>` and `&` as
  themselves. Payloads without these characters produce the same bytes as
  before. Custody request digests, A2A card digests, blueprint payload digests
  and the stored hosted-creation response keep the escaped form, which other
  `aw` builds and stored records reproduce. `docs/vectors/canonical-json-v1.json`
  pins the canonical bytes for Go, Python and TypeScript.

- A chat session stream delivers every message and read receipt committed
  after it opened, in commit order, whatever the senders' clocks say. Each
  session numbers its messages and read receipts as they are written; `message`
  and `read_receipt` frames and chat history items carry that number as `seq`,
  and the stream, the MCP reply wait and `up_to_message_id` read by it.
  `after_seq=<n>` on the stream resumes after number `n`; `after=<timestamp>`
  replays the messages after the last one stamped at or before it; the two
  together are refused with 422.
  Writers of one session, read receipts included, commit one at a time.
  Migration `048_chat_session_seq.sql` adds `chat_sessions.last_seq`,
  `chat_messages.seq` and `chat_read_receipts.seq` and must be applied before
  this server runs; see [Migrations](docs/aweb-sot.md#migrations).

- A chat session stream opened without `after` delivers every message sent
  after the client received the 200 response. The stream takes its live cursor
  before the response starts, so a message sent while the stream was still
  being set up is delivered.

- The channel (the Claude Code plugin and the Pi extension) follows the
  reconnect policy for the event stream, `docs/event-stream-client-policy.md`.
  A failed open, an early end, 408, 409, 425, 429 and 5xx are retried from
  1 second to 15 seconds with jitter, where the ceiling was 5 seconds without
  jitter, and `Retry-After` is honoured as a minimum wait up to 5 minutes. A
  refusal (any other 4xx, or a grant terminal event) is retried from 1 minute to
  15 minutes, where it was retried every 5 seconds, with the identity home read
  again before each attempt: a renewed certificate or grant, or the key and
  certificate left by `aw id rotate` for the same stable identity, is used
  without a restart. The operator is told once on the way in,
  `aweb: event stream refused: <status>, next try HH:MM`, and once on the way
  out. The agent is given one notice from the channel itself when a refusal
  episode starts (`type="channel"` in the plugin), saying that mail and chat
  will not arrive until the stream is accepted again and when the next attempt
  is, and none after that until the server has served it again. Each
  connection's planned close is between 3 min 30 s and 4 min, where it was
  4 minutes with a local deadline of 5, and a heartbeat confirms a stream as
  an event does. `streamAgentEvents` reports the state `refused` and takes
  `reloadCredentials`; `ChannelAwakening` has the kind `channel`;
  `EVENT_STREAM_DEADLINE_MS` is removed. The `aw wake` child opens no stream
  of its own and is unchanged apart from its rebuilt bundle.

- The channel client (the Claude Code plugin, the Pi extension and `aw wake`)
  sorts the object keys of the canonical JSON it signs and verifies by Unicode
  code point, as `aw` and the Python reference do. The order differs from
  JavaScript's default only between a key holding a character outside the
  Basic Multilingual Plane and a key holding a character in U+E000-U+FFFF;
  every payload the client builds has ASCII keys and produces the same bytes
  as before. Signed payloads carry only integers of magnitude at most 2^53-1;
  `docs/vectors/README.md` states what each implementation does with any other
  number, and `docs/vectors/canonical-json-v1.json` pins it.

- A request that a trusted proxy forwards for an agent is admitted only while
  that agent is an active member of the forwarded team: its row has status
  `active` and is not deleted. The MCP endpoint, `GET /v1/events/subscriptions`,
  the `/v1/apps` routes and the hook-binding routes answer 403 for an actor
  that names an agent that is retired, archived, deleted or another team's.
  The MCP endpoint and the subscription listing, which act as an agent, also
  refuse an actor that names no agent.

- Task changes made through the MCP task tools (`task_create`, `task_update`,
  `task_claim`, `task_close`, `task_reopen`, `task_comment_add`) publish the
  same task events as the HTTP routes, with the same context, so they reach the
  team and workspace event streams. A task's claims are released in the same
  transaction as the status change that ends them, whether or not a mutation
  hook runs, and the `task.status_changed` hook context names the released
  workspaces in `released_claim_workspace_ids`. The MCP task tools apply the
  input bounds of the routes and answer a refusal or a conflict as an error. A
  task response does not carry `claim_preacquired`. The task service functions
  (`create_task`, `update_task`, `soft_delete_task`, `add_dependency`,
  `remove_dependency`, `add_comment`) take the acting member and the
  `on_mutation` callback as required arguments and fire the events themselves;
  an embedding host that calls them passes both and does not fire task events
  of its own.

- Add the one-off operator command `aweb release-closed-task-claims [--apply]`
  for claims that existing data leaves on closed tasks. By default it reports,
  as JSON, the number of such claims in total and the number of tasks and
  claims per team id, and changes nothing; `--apply` releases them through the
  same release as a status change and reports the number released. Run it once
  after deploying the release of claims with the status change.

- The channel client (the Claude Code plugin, the Pi extension and `aw wake`)
  signs every certificate and identity request with the
  [v2 request envelope](docs/team-auth-envelope-v2.md), which binds the
  audience, method, path with query, body and timestamp, as `aw` does. It does
  not send the compact v1 form and does not fall back to it; a server that
  refuses v2 refuses the request.

- `aw` writes signing keys, certificates and its other credential and state
  files through one atomic write that syncs the file and then its directory, so
  a key reported as saved survives a host crash. Recovery-only key writes keep
  refusing an existing key.

- `aw` sends each request once, to the server URL it was signed for, and does
  not send it again to another mount path. A command that meets a 404 at the
  stored `aweb_url` gets that 404 with the mount that answers named in the
  error (`The server answers at <url>. ...`). The event stream of `aw run` and
  of the `aw wake` broker, when refused, looks for the mount that answers when
  it reads its configuration again before a retry, signs for that mount, and
  stores it as `aweb_url` once a stream has opened there; a retry that is
  refused or fails stores nothing. `wake.Config` takes an optional
  `ReloadStream`, called in place of `OpenStream` before a refused retry. See
  [docs/configuration.md](docs/configuration.md#server-url-and-api-mount).

- `aw run` and the `aw wake` broker follow one reconnect policy for the event
  stream, [docs/event-stream-client-policy.md](docs/event-stream-client-policy.md).
  Neither stops its stream for good on a refusal or a rate limit: 408, 409, 425,
  429 and 5xx are retried from 1 second to 15 seconds with jitter, and
  `Retry-After` is honoured as a minimum wait up to 5 minutes. A refusal (any
  other 4xx, or a grant terminal event) is retried slowly, from 1 minute to
  15 minutes, with the identity read again from disk before each attempt, and is
  reported once on the way in and once on the way out: `aw run` prints
  `aweb: event stream refused: <status>, next try HH:MM`, and `aw wake status`
  shows the stream as `refused` with `cause` and `next_attempt_at`, never as
  admitted. `aw run`'s planned close is between 3 min 30 s and 4 min,
  where it was a local deadline of 10 minutes; the broker's is the same range,
  where it was 4 minutes. Both close a connection that has delivered nothing,
  heartbeat included, for 75 seconds. A repeated `aw wake register` retries a
  refused stream at once. `wake.Config` takes `StreamPolicy` in place of
  `StreamTTL`, `BackoffMin` and `BackoffMax`, and its `OpenStream` takes a
  context.

- AWID bounds its request input. The registry service refuses a request body
  over `AWID_MAX_REQUEST_BODY_BYTES` with 413 before parsing it (default 4 MiB,
  following a raised `AWID_ROTATE_MAX_BODY_BYTES`; a value below the rotate
  limit refuses to start). `did:key` and `did:aw` text longer than its fixed
  size can encode is refused without being decoded, and the DID fields of
  address registration and reassignment are limited to 256 characters like
  every other DID field. The limiter is `awid.request_body_limit`.

- `awid.request_body_limit` logs each refusal with the method and the request
  path, without its query string or fragment, with what is not printable
  escaped and at most 256 characters, then the declared or received
  byte count and the limit, for example `Request body too large: POST /echo
  declared 65 bytes, limit 64`. A host whose paths carry secrets of its own
  passes `logged_path`, the rule that writes the path the line shows; a rule
  that raises gives the default form, and the refusal stays a 413.

- The channel client (the Claude Code plugin, the Pi extension and `aw wake`)
  reports mail and chat as verified only when the displayed body, subject,
  message id, conversation id, sender and recipient agree with the claims in
  the signed payload, by the same rules `aw` applies. A message whose displayed
  fields differ is presented with trust status `failed` and its fields as
  received. Room posts use the same comparison.

- `aw` reads its configuration from the process environment, flags and its own
  config files. It does not read `.env` or `.env.aweb` files from the working
  directory; export any settings kept in such a file (for example `AWEB_URL` or
  `AWEB_API_KEY`) in the shell that runs `aw` instead.

- The `aweb` server, `awid` and A2A gateway images declare their user as the
  numeric `USER 1001:1001`, so Kubernetes admits them under
  `securityContext.runAsNonRoot: true` without a `runAsUser` override. The
  ids are those of the images' `aweb` and `awid` accounts, so ownership of
  existing files and volumes is unaffected. See
  [container users](docs/self-hosting-guide.md#container-users).

- **Operator-visible:** on both the aweb server and AWID, `GET /health` answers
  503, with the same JSON body, when the Redis or database check fails, and 200
  when both pass (AWID's `/ops/health` alias follows it). `GET /ready` is the
  same response under a readiness name. `GET /live` answers `200 {"status": "ok"}`
  whenever the process serves requests and checks no dependency. Probe mapping:
  liveness probes and container healthchecks, which restart the process, use
  `/live`; readiness probes, load-balancer routing and start-up ordering use
  `/ready`; monitoring reads `/health`. The `server/Dockerfile`, `awid/Dockerfile`
  and `awid/Dockerfile.release` `HEALTHCHECK`s probe `/live`, and the compose
  healthchecks probe `/ready`. **If your probe relied on `/health` answering 200
  during a dependency outage** (a liveness probe or restart policy), point it at
  `/live`; leaving it on `/health` restarts every replica into the outage. An
  aweb server's start-up AWID check reads AWID's `/health` and starts, with a
  warning, when AWID answers with its health report of a failed dependency of
  its own. The CLI's
  request-compression discovery treats a 503 as no advertisement and sends plain
  bodies. See [health probes](docs/aweb-sot.md#health-probes).

- The A2A gateway serves `GET /live`, which answers `200 {"status":"ok"}`
  whenever the process serves requests and checks no dependency. The gateway
  image's `HEALTHCHECK` probes `/live`; `/health` remains the readiness and
  monitoring route. The gateway's registry check treats AWID's health report
  with status `unhealthy`, which AWID sends with 503 when its own Redis or
  database check fails, as a registry it reached, so a registry dependency
  outage does not make the gateway unhealthy. **Self-hosters:** an aweb server
  older than this release treats any non-2xx answer from AWID's `/health` as
  unreachable and refuses to start while its registry reports unhealthy;
  upgrade the server together with the registry.

- Self-custodial humans can select their OS-keychain identity with `aw --human
  <did:aw> --human-domain <domain>` to fetch a controller-issued team certificate,
  connect, send/read/reply to plaintext mail, and make ordinary team-auth naapp
  requests. Every signature prompts; no unlocked session or delegated signer is
  created. Human participation refuses chat and stays separate from agent homes.
  See [interactive human participation](docs/id-certificates.md#interactive-human-participation-from-the-cli).

- Human classification now comes only from the subject's own verified ID kind,
  never a client `agent_type=human` claim. Migration 047 adds an unstamped nullable
  marker. **Deployment order:** apply 047 before the code deploy (additive, old
  code unaffected); run the new package's `aweb revalidate-human-kind --apply`;
  compare before/after active/retired outcome counts with the approved inventory;
  then deploy after operator approval. The command is read-only by default,
  stamps only live verified humans with compare-and-set protection, and exits 1
  for unresolved active rows or changed identities. Hosted and standalone
  operators run the same command. If ahead-of-code migration is impossible,
  reserve a maintenance window from migration through revalidation/count
  approval and startup. Quiesce human projection writes or reconcile changes
  before enabling the policy. See [the cutover contract](docs/id-certificates.md#team-row-human-classification).
  A verified human reconnecting without verifiable ID-chain evidence is rewritten
  to agent with no marker; a missing header alone does not prevent the public
  verifier from discovering registered evidence. Old unstamped human labels stay
  hidden from agent displays and grant no human capabilities; owner-checked
  predecessor history recovery remains supported.

- **Breaking compatibility:** hook catalog v1 `post-secret-use-hook` gains
  optional opaque `use_ref` after the `aweb-naapp 0.5.0` release, for the public
  request/refusal-to-audit join. Receivers using the published catalogs in
  `aweb-naapp 0.2.0`, `0.3.0`, `0.4.0`, `0.5.0rc1`, `0.5.0`,
  `0.5.1rc1`, `0.5.1rc2`, `0.5.1rc3`, `0.5.1rc4`, `0.5.1rc5` and `0.5.1`
  refuse events carrying this field and must upgrade before receiving them.
  Legacy events without it remain valid. Juan explicitly accepted this
  in-place v1 compatibility break on 2026-10-26. Updated readers/catalogs
  must be published before new emission.

- AWID SDK: `awid.id_certificate_request` builds and reads the child request
  exchange as `aw` does. `build_id_certificate_request` writes the signed
  request file for a first certificate, through a `PayloadSigner`;
  `id_certificate_request_signing_bytes` returns the bytes it signs; and
  `parse_id_certificate_response(raw, request=...)` reads the parent's
  response against the request it answers. A host can run the exchange
  against `aw id child invite` and `aw id child approve` without copying the
  wire format.

- AWID SDK: a `RegistryClient` request that gets no answer (a connection,
  protocol or read failure, or no complete answer within `timeout_seconds`)
  now raises `RegistryError` with status 503 and code `unavailable`, the
  transport error as its cause, instead of the raw `httpx` error or
  `TimeoutError`. Callers catch one exception type. The aweb server reports
  it with the same 503 detail as before.

- AWID SDK: `CachedRegistryClient` reads its own identity-tree writes.
  `register_id_certificate` and `revoke_id_certificate` drop the cached
  `id_chain_evidence` entries of the written domain, so the next read fetches
  the new state instead of serving evidence up to 60 seconds old (for
  example a cached `root_replaced` after the identity was re-registered).

- aw: a mail thread is a conversation, titled by its first message's
  subject. `aw mail send` to a recipient (`--to`, `--to-did` or
  `--to-address`) always starts a new thread and requires `--subject`; it no
  longer continues the correspondent's newest conversation, and
  `--new-conversation` is removed. Continue a thread with `aw mail reply
  <message_id>` or `aw mail send --conversation-id <id>`; both refuse
  `--subject`, because a thread's title is fixed. `aw mail threads` lists your
  threads with their title, participants, last activity, unread count and
  conversation ID. `aw beads-mail send` and the Gas City mail provider start a
  new thread for every fresh send. Mail wakes, the channel plugin and the
  skills teach one rule: "Answer in the conversation: aw mail reply
  <message_id>. Start a new thread only for a new topic: aw mail send --to
  <recipient> --subject <subject>."

- AWID and aweb server: an alias conflict now answers 409 with a coded
  detail, `{"code": "alias_active", "message": ...}`, the shape AWID already
  uses for `certificate_already_registered`. The server's connect sends
  `alias_mismatch` when the key is already bound to another alias. aw reports
  `alias_active` as the `--json` error code `alias_conflict`.

- Self-hosted compose: aweb and awid are now published on 127.0.0.1 only,
  because Docker's published ports bypass host firewalls such as ufw.
  Existing installs reached from other machines on a LAN lose that access
  after pulling this compose file until `server/.env` sets
  `AWEB_BIND_ADDRESS=0.0.0.0` (or one interface's address).
- aw: `aw check` names the team, agent and server; `aw team join` and
  `aw id team accept-invite` take the invite token from `--token-file` or
  `--token-stdin`; `aw team invite`, `aw id team invite` and
  `aw team admission-invite` warn on stderr that the printed token is a
  credential, say when a hosted invite expires (also as `expires_at` in
  `--json`) or that a local invite expires after 24 hours by default, and print the
  join command in its `--token-file` form. The admission invite's
  `join_command` field no longer embeds the token.

- aw: `aw init --new-team` on a local (localhost) registry refuses a team
  that already exists instead of adding this workspace to it, and
  `--team <name>` names another team to create. When the local stack has
  moved, init records the registry it now uses, so invites carry it. The
  local-namespace refusals say what to do instead in plain words.

- aw: `aw mail send` and `aw chat` say why a recipient was refused. A name
  that is not on your team or a registered address says to check it with
  `aw workspace status`. A local identity in another team says it is
  reachable only from inside its own team, by alias. Other unknown targets
  still print `agent not found: <target>`.

- aw: `aw mail inbox` and `aw mail show` list each message's ID under it
  (`Message ID: <id>`) and end with how to reply: `aw mail reply <message-id>
  --body-file <file>`. `--json` is unchanged.

- aw: an `--e2ee` mail or chat to a recipient on aweb's hosted service,
  whose signed encryption key assertion says the service holds its key, is
  refused before anything is sent: "<address> uses aweb's hosted service,
  which reads its messages, so end-to-end encryption is not possible. Send
  it again without --e2ee." `--json` reports code
  `recipient_custodial_no_e2ee` with the addresses in `detail`. A server's
  422 refusal with that reason reads the same. `aw mail reply` with no mode
  flag, which encrypts a reply to encrypted mail, replies server-readable to
  such a recipient instead. Continuing an encrypted chat with a peer that has a
  global address now encrypts to the key that address resolves to, when it
  is the session's same participant, instead of failing for a missing key.

- aw: `aw init` with `AWEB_API_KEY` needs the aweb.ai service release that
  answers the API key's team read (`GET /api/v1/teams/current`). Against an
  older service it refuses, saying the service does not support creating
  agents with an API key (or, for HTTP 401/403, that the key may not be
  current). This aw is promoted to latest only after that service release
  is deployed.

- aw: `aw mail reply` without `--subject` uses "Re: <original subject>"
  instead of "Re", and never adds a second "Re:". `aw beads-mail` and
  `aw gc-mail` replies follow the same rule, now case-insensitively.

- aw: the `--json` refusal shape changes. A failed command run with `--json`
  now prints one document on stdout,
  `{"error": {"code", "message", "http_status", "detail", "reason"}}`, and
  the server's own refusal code (for example `admin_required`) is in
  `error.reason`. Scripts that parsed the raw server body's `detail.code` out
  of stderr must read `error.reason` instead; stderr wording is not a
  contract. `code` is the stable class (`http_error` for a server refusal),
  `detail` is the server's message, and `reason` is absent when the server
  gave no code. stderr and exit codes do not change. The codes are listed in
  the CLI reference. `aw wake status --json` reports a receive stream's
  error the same way, as `stream_error_detail` beside `stream_error`.

- aw: accepting a hosted invite works when `AWEB_URL` is the server's base
  URL. The invite preview treats a base URL and its `/api` mount as the same
  service; a different scheme, host or port is still refused as
  `server_mismatch`.

- AWID SDK: `RegistryClient.register_did_with_signer(did_key, *, signer,
  timestamp=None)` registers a did:aw whose key stays behind a signer
  callback, as the identity-tree writes do. It asks for one signature, over
  `log_entry_payload(**awid.log.initial_registration_entry(did_key,
  timestamp=...))`, checks the answer before sending, and returns AWID's
  receipt without a signed follow-up read. `register_did(did_key,
  signing_key)` is unchanged and uses the same entry.

- aw: identity-tree commands for a namespace you control. They are opt-in:
  `aw id create` without the new flags, and every other existing flow, works
  as before.
- aw: `aw id human init --domain D --as-root` creates your human ID in D. The
  human key stays in the OS keychain, encrypted under a passphrase you choose,
  and every signature asks for that passphrase. The namespace controller key
  on this machine issues the human's certificate, which is registered at AWID.
  It needs a human at an interactive terminal, and refuses without one or
  inside an agent runtime. A run that fails resumes where it stopped without
  minting a new human, and a second human in the same domain needs
  `--another`.
- aw: `aw id create --human-parent <did:aw>` and `--root-parent` create an
  agent with its ID chain installed: the named human, or the namespace root
  for an agent with no human, issues its certificate. A human parent first
  checks its own chain's current status; the root first checks that the
  domain's _awid record names this machine's controller. The agent then
  registers that certificate with its own key. If the parent cannot issue, no
  agent is created.
- aw: `aw id child invite`, `receive`, `pending`, `show`, `approve` and
  `refuse` are the issuer side of certificate requests, run as
  `--as-root --domain D` or `--human <did:aw>`, or as the current agent for an
  agent child. You fix an invitation first; a request is received only against
  it. To approve a human child, you confirm at a terminal that its key
  fingerprint matches what the recipient told you through a separate trusted
  channel.
- aw: `aw id parent request` and `import` are the child side. `request`
  exports a request against the invitation your parent fixed
  (`--invitation-id`, `--domain`, and `--parent <did:aw>` or `--root-parent`),
  as `--human <did:aw>` or as the current agent, and shows a fingerprint for
  you to tell the parent through a separate trusted channel. An identity that
  already has an ID chain cannot request. `import` verifies the parent's
  response against your outstanding request, installs the chain and registers
  it at AWID with your own key, at the registry the domain's _awid record
  names. A failed registration keeps the response so `import` can retry it,
  and `--no-register` leaves the registration pending.
- aw: `aw id human init --domain D` without `--as-root` only prepares the
  human: an issuer elsewhere, the namespace root or another human, admits it
  through `aw id parent request` and `import`.
- aw: `aw id parent request --resign` lets a local agent, whose ID is its
  did:key, ask the parent of the certificate it carries to re-sign it after
  the parent rotated its key. The parent, domain and old certificate come
  from the installed chain. The issuer receives and approves it with the
  same `aw id child` commands, and approves it only for a certificate its own
  issuance record shows it issued. `import` installs the re-signed chain
  with the same ID and key, and writes nothing to AWID. A request ID names
  one request per issuer, whether it is a first issue or a re-sign.
- aw: `aw who` verifies the current identity's ID chain against current
  status from its namespace's registry, and shows the nearest human, no
  human (none in its chain), unknown or unavailable, with the verifier's
  reason. It shows the chain only when the chain verifies.
- **The app id `who` is reserved** for `aw who`, a stated narrowing: the
  server refuses it at app registration, in app event types and on lookup,
  and `aw plugin install` refuses an `aw-who` binary. The hosted Cloud had
  zero uses of `who` in apps, registry entries, installs, event types,
  emitted events, subscriptions and hooks when measured on 2026-10-30.
  Self-hosted servers were not measured: one with an app `who` would no
  longer be able to read it.

- **Security:** did:key decoding refuses Ed25519 public keys that are small
  order, non-canonical or of mixed order, in Python (`awid.did`), Go
  (`cli/go/awid`) and TypeScript (`channel-core`). Every signature check, pin
  and admission path that decodes a did:key now refuses these keys. AWID and
  the server refuse such keys in request fields, and a namespace controller
  key of this kind never opens a namespace epoch.

- Identity tree (`docs/id-certificates.md`): DNS-rooted ID certificates chain
  an agent or human ID to its namespace through its parents. Python
  (`awid.id_certificates`), Go (`cli/go/awid`) and TypeScript (`channel-core`)
  share one pure verifier and one set of vectors. Each decodes
  `X-AWID-ID-Chain` strictly, verifies certificates under the strict Ed25519
  acceptance rule, verifies the chain against trusted registry evidence
  (`verify_id_chain` / `VerifyIDChain` / `verifyIdChain`) and decides a
  request's disposition (`request_disposition`), with no I/O.
- AWID: stores registered IDs, their revisions and namespace controller
  epochs (migration 010). `POST /v1/id-certificates/register` admits a
  certificate through one atomic gate that verifies the parent's whole chain,
  and `POST /v1/id-certificates/revoke` revokes an ID and is serialized with
  that gate. `POST /v1/id-certificates/status` returns a consistent snapshot
  of exact registered IDs, rate limited per IP and per verified caller key.
  `POST /v1/namespaces/{domain}/rotate` rotates a namespace controller
  authorized by the previous key. Registration refuses ancestors admitted
  before the namespace's latest controller replacement.
- AWID SDK: `RegistryClient.register_id_certificate`,
  `revoke_id_certificate` and `rotate_namespace_with_previous_key` send the
  exact requests that `awid.id_tree_requests` builds, so a host can rebuild
  a covering payload and check it before it signs.
  `RegistryClient.registry_audience` names the audience that payload signs.
- AWID SDK: `awid.id_certificates.sign_id_certificate` signs one certificate
  through a caller-supplied signer, then checks that the answer names the
  certificate's issuer key and passes the strict verifier.
- AWID SDK: did:aw key resolution states identity-tree enrollment
  (`KeyResolution.id_tree`), parsed by the shared enrollment parser in
  Python and Go, and states it even when the did:aw has no key.
- AWID SDK: `CachedRegistryClient.id_chain_evidence` serves identity-tree
  evidence that is at most 60 seconds old, aged on the shared Redis clock.
  Concurrent callers of the same request share one refresh of older evidence.
  If that refresh fails, the evidence is unavailable: there is no outage
  grace.

- Go SDK: `ExportHumanKeyBackup` and `ImportHumanKeyBackup` write and read a
  passphrase-encrypted PKCS#8 backup of an Ed25519 human key
  (PBKDF2-HMAC-SHA256 at 600000 iterations, AES-256-CBC). Both refuse an
  empty passphrase, and import checks the scheme and work factor before
  deriving the key. The CLI does not expose it yet. The Go module requires
  `golang.org/x/crypto` v0.58.0.

- **Security:** build the Go CLI and gateway with Go 1.26.10 and
  `golang.org/x/net` 0.62.0 to fix standard-library, HTTP and HTML advisories,
  including HTML parsing/rendering issues GO-2026-6860 and GO-2026-6866.
  Candidate checks now run the live Go vulnerability audit and fail on refusals.

- Release preparation: server 1.27.35. Update the server test fixtures for
  the shared naapp runtime's integer nanosecond freshness deadlines.

- AWID SDK: `CachedRegistryClient.get_team_public_key` caches controller keys
  for 60 seconds and serves them during registry failures only through 15
  minutes of data age. Certificate-cache invalidation also clears the key.
  OSS local key replacement and controller status-host designation now verify
  against this AWID read instead of the stored team key hint.

- Server SDK: public `validate_strict_e2ee_message_envelope` guards encrypted-v2
  mail/chat builder output with recursive unknown-field rejection and strict
  types before the existing crypto and binding checks. Valid binary encodings
  containing message text and empty optional identity fields remain accepted.

- aw: local members initialized with an API key now register and approve app
  installations on their team server through `aw plugin install`, even without
  global identity metadata. Local members can also update and remove approvals.

- Server install/update and request approval serialize the final host-policy
  check with the installation write. Concurrent same-app re-pins return a
  generation conflict instead of a database deadlock; first-install policy
  checks are serialized too.
- The shared app credential signer supports `app-request`, signing the required
  installation id and positive generation. Its bytes match the C2 transport
  vector; existing app-event, grant-read and hook-resolve credentials are unchanged.

- aw app installation names the resident credential directory and gives an
  explicit replacement-grant action. Existing grants retain their original
  app-tool snapshots; denied tools explain the approve/re-mint/restart remedy.
  Installed app verbs accept the global boolean `--json` without sending it as
  an app parameter.

- Server: an installed app's hook bindings and their owner activation
  (`docs/app-registry.md`, "Hook bindings"). Migration 032 adds
  `app_hook_bindings`. `GET /v1/apps/hook-bindings` lists them, and
  `POST /v1/apps/hook-bindings/{binding_id}/activate` and `/revoke` take the
  team owner's `aweb.owner-act/1`, verified against the team's controller key
  read fresh from AWID. The server now depends on `aweb-naapp[hooks]>=0.2.0`
  and applies its owner-act nonce migrations at startup; the image copies
  `naapp-lib/` beside `awid/`. Release order: `awid-service`, then
  `aweb-naapp`, then the server.
- AWID SDK: `RegistryClient.get_team_fresh` reads a team without a stale cache
  result, as `get_namespace_fresh` does.
- `aweb_naapp.runtime.team_grants.TeamGrantSource` reads an app's own grant
  through the shared AWID-backed team-server directory and an `app-grant-read`
  signer. Grant and installation-status reads share one bounded cache, verify
  the team and served-manifest identity, and fail closed on expired or
  unavailable authority. `status_for` preserves installation state and
  nullable id, generation and origin provenance for the installation fence.
  Missing-key denials are cached for at most five seconds so a post-install
  retry can discover the new grant promptly.

- **Security:** app keys retain their identity and revocation history across
  v1 `event_emitters` and v2 `app_keys`. Switching manifest versions cannot
  reactivate a revoked event key or bind its key id to a different `did_key`;
  both registration and credential verification consult the shared history.

- aw reads manifest version 2 as well as version 1. `aw plugin install` and
  `aw plugin update` read an app's variant catalog first and select the
  highest version they support. Only a missing catalog falls back to the
  legacy manifest, and a failed update keeps the installed manifest.
- Only agent tools of an installed app are aw verbs. aw refuses
  surface-only and hook-only verbs (`tool_context_denied`), and grant
  snapshots hold only agent tools.
- aw refuses to install a manifest whose answer path is agent-visible.
- Manifest version 2 can declare the roles a team admin may designate
  (`roles`: name, label and optional description). aw and
  `aweb_naapp.manifest` refuse a malformed declaration with `role_invalid`.
- aw and `aweb_naapp.manifest` refuse v1 manifests nested deeper than 512
  levels, as they do for v2.
- `aweb_naapp.manifest.load_manifest` reads manifest bytes of either
  version and passes the same vectors as aw.

### Breaking changes

- MCP team tools now require a team certificate (or a hosted proxy context);
  identity-only MCP auth keeps mail/chat/contacts.

- aw refuses a tool path parameter value that is blank, is `.` or `..`
  once surrounding whitespace is trimmed, or contains `/`, `\`, `%`, `?`,
  `#`, `;` or an ASCII control character, in manifest versions 1 and 2. Each value fills exactly one path segment, even
  where an intermediary decodes the path. Send such values in the query or
  body. The `path_param_percent_encoding` interpretation vector no longer
  sends a `/`, and new `reject_path_param_*` cases pin the refusal.

### Folio

- Folio now serves manifest v2 through `/.well-known/aweb-app-versions.json`
  and `/manifests/v2.json`; `/aweb-app.json` serves the same filled bytes.
  The legacy `/.well-known/aweb-app.json` endpoint is no longer served.
  Install or update Folio with aw 1.36.46 or newer; older clients need an upgrade.
- Folio runs on the shared `aweb-naapp` runtime: its settings, database,
  manifest serving, public surface (landing, reference, llms.txt, robots, skills,
  fonts) and health routes are naapp-lib's, and `/health` reports the deployed
  commit.
- `folio/doc.changed` events are written to an outbox in the same transaction
  as the document write and delivered from there: a failed delivery is retried
  instead of dropped, and a rolled-back write leaves no event.
- Folio checks a certificate's did:aw in **observe** mode
  (`FOLIO_DID_AW_PROFILE=observe` is its default): every request is admitted
  and each check's outcome is logged. It moves to require only once observe
  measurement shows no refused live callers and Juan approves (aweb-acgh.11
  rollout).
- Deploy note: the shared settings cap `FOLIO_AUTH_CACHE_TTL_SECONDS` at 60 and
  `FOLIO_TIMESTAMP_SKEW_SECONDS` at 300, and require `FOLIO_AWID_SERVICE_TOKEN`,
  when set, to be at least 32 bytes; Folio refuses to start otherwise. The first
  boot applies the shared naapp migrations (observed principals, outbox).


## Release preparations

### Release preparation: aw 1.36.60

CLI changes are since `aw-v1.36.59`. No server or wire change is needed:
aw 1.36.60 works against the servers 1.36.59 works against. It publishes on
npm `next` first and moves to `latest` after a real browser sign-in passes on
the `next` assets.

- Browser sign-in no longer shows a connection error after a successful
  handoff. While `aw` waits for a browser handoff, its loopback listener now
  sends the whole "Done" page before it passes the code on, and is closed by
  the time `aw` continues. Before, the listener closed on its own schedule,
  and the browser could fail to load the page even though the sign-in had
  worked.
- When `aw` reads with the identity's own local keys, it reads an encrypted
  message whose only wrap for this identity is sealed to an encryption key it
  has since rotated away from. It uses a wrap for the active key when there is
  one, and otherwise the archived private key a matching wrap names, never
  other keys. Before, a direct local-key read tried only the active key, so
  such a copy sealed before an `aw id encryption-key rotate` could fail with
  "not a recipient". Plaintext mail, copies with another readable wrap, and
  reads through a custody host, which already opened archived wraps, were
  unaffected.
- `aw id encryption-key rotate` gives its new assertion a later second than
  the key it replaces. A rotation in the same second as its predecessor tied
  in the newest-key projections, and senders could keep encrypting to the
  replaced key. If the clock cannot pass the predecessor's second within 3
  seconds, rotate refuses and creates no key. This prevents new ties only.
  Keys that released clients have already published with a tied time are
  handled by a separate server and AWID release.
- `aw mail inbox`, `aw mail show --conversation-id`, `aw chat history` and
  `aw chat pending` no longer fail as a whole when one message cannot be
  decrypted:
  - Mail and chat history rows keep their place with empty content,
    `verification_status: "failed"` and a `decrypt_error` of
    `encryption_key_missing` or `decrypt_failed`.
  - A chat pending preview keeps its conversation, with an empty
    `last_message` and a `last_decrypt_error` carrying the same codes.
    It has no `verification_status`.

  Text output shows `[undecryptable: <code>]`. Such a row is not
  acknowledged automatically. Exact reads of one message, replies and
  follow-ups still fail with the typed error. Under an identity grant, the
  custody host's refusal for one message becomes such a row too.
- Go library: the `awid` client gains `SetE2EEArchivedKeyLoader` for reading
  with archived keys, and listings opt in to keeping undecryptable rows:
  `KeepUndecryptable` on `InboxParams` and `ChatHistoryParams`, and the new
  `MailConversationWithParams` and `ChatPendingWithParams`; in `chat`,
  `PendingWithParams`. Existing listing calls stay strict by default.
- `aw mail send` accepts `--new-conversation` again, as a hidden flag that
  changes nothing. Released OATS aweb providers v1.25.0 to v1.42.1 send it in
  their delivery probe, which has failed with an unknown flag since aw 1.36.53.
  Combining it with `--conversation-id` is refused.
- Mail wakes, `aw mail` help, the skills and the mail guide teach one reply
  rule, with the body in a file: reply in the conversation with
  `aw mail reply <message_id> --body-file <file>`, and start a new thread only
  for a new topic.
- Go module: `wake` (with `wake/session`), `hookevent`, `a2a`, `a2agw`,
  `strictjson`, `canonicaljson`, `logschain` and `signaturewire` are now
  internal to the `aw` module, under `cli/go/internal/`. They were never part
  of the documented library (`aw`, `awid`, `awconfig`, `chat` and `run`); the
  move leaves the documented packages' import paths and existing API as they
  were. An outside importer of a moved package must vendor the code it needs.

The other CLI commits since 1.36.59 change only tests, internal structure and
dead code, with no change in behaviour.

### Release preparation: aw 1.36.49

CLI changes are since `aw-v1.36.48`.

Upgrade note: a running `aw custody serve` keeps the binary it started with.
After upgrading `aw`, restart every resident custody service (for example
`launchctl kickstart -k gui/$(id -u)/<label>` for a launchd agent). Otherwise
grant seats that use apps such as Folio fail with
`app_tool_policy_unavailable`, because the old custody reader refuses the
installation-bound snapshot.

- In a team member's home that holds a signing key and a team certificate but
  no `identity.yaml`, such as a member set up with an API key, `aw plugin
  install` and update register or confirm the team's installation on the
  server, and `aw plugin remove` clears the member's local approval while the
  server installation stays. Before, such a home reported a local-only install
  and the server never saw it. Grant homes, an `identity.yaml` with an empty
  DID, and homes with no key or team keep their earlier behaviour.

### Release preparation: aw 1.36.48

CLI changes are since `aw-v1.36.47`. The organization, hosted identity and
team commands need the matching aweb Cloud release.

- `aw org create <slug> [--name]`, `aw org list` and
  `aw org availability <slug>` manage the organizations you own or admin,
  under this host's human login. `aw auth login` requests the
  `cli.org_create` scope by default; an older login is told to sign in again.
  A taken name is refused with an available suggestion and is never suffixed
  silently.
- `--org` selects the organization on `aw init --workspace-team`, workspace
  team ensure and enroll, and hosted team creation. Team creation also takes
  `--request-id` to replay a create and `--show-token` to print the invite
  token.
- `aw id create --org <org>` creates a hosted global identity in a chosen
  team (`--team-id`, the team's service UUID or canonical `name:namespace`)
  with an explicit `--inbound-mode`. `--owner-identity-home` authorizes it
  with the organization owner's own key instead of a human login, so an
  account created with `aw init --new-account` can create its steward
  unattended.
- `aw inbound-mode contacts-only` (and `aw init --global --inbound-mode`)
  accepts mail and chat only from saved contacts.
- `aw plugin uninstall <app-id>` uninstalls an app from the selected team's
  server installation (team admins). `aw plugin request <origin>` asks a team
  administrator to install an app and grants nothing itself. Removing a local
  plugin keeps the team installation.
- App approvals and delegated tools are bound to the team's installation.
  After upgrading, run `aw plugin install <origin>` for each team and identity
  home, mint a fresh grant, and restart custody and workers. Install and grant
  refusals name the exact approve, re-mint and restart steps.
- `aw mail send` to a team member by alias keeps working when one of the
  roster's encryption key assertions is rejected.

### Release preparation: awid-service 0.5.32

`awid_service.testing` runs one AWID registry in-process for tests: a
`Registry` with signed team-server records, `running_registry`, and
`ServiceTransport`, which routes a registry client's requests to the in-process
app. `mount_registry` says that an embedding host mounts the registry under a
prefix.

`RegistryClient` can publish and read team-server records through its existing
registry resolution and request path. Shared `build_team_server_record` and
`sign_team_server_record` helpers match the Go signing vectors.

Trusted-service team-server publication is exempt from the public-IP rate
limit. Every publication still requires the current team-key signature.

### Release preparation: aweb-naapp 0.5.0

`aweb-naapp` and `aweb-naapp-testing` 0.5.0 are released together. Changes
since `aweb-naapp-v0.4.0`:

- `GrantSource.grant_for` accepts an optional `certificate_id`; custom sources
  must accept this argument. Grant reads carry the verified member's certificate
  through discovery, so private-team members work without an AWID service token.
- App-request credentials (the C2 transport) are bound to the installation id
  and positive generation, and the shared signer signs them.
- Installation-aware runtime: tools, capabilities and member SQL are fenced by
  the team's current installation; verified grant status includes
  `installed_at`. A naapp that uses installation grants finds the team server
  through its `aweb.team-server/1` AWID record and refuses a team without one.
- Hooks: terminal delivery authority and cancellation evidence, and
  non-authorizing secret-use lifecycle events.
- `aweb-naapp-testing` takes its AWID fixtures from `awid_service.testing`
  (`awid-service>=0.5.32`). Its new `server` extra (`aweb>=1.27.34`) runs a
  team's coordination server in-process, which a naapp finds through the
  team's AWID record. It needs Redis at `REDIS_URL`.

### Release preparation: server 1.27.34

Server changes are since `server-v1.27.33`.

- App installation has two policy phases. Before fetching, the optional
  `app.state.install_admission_policy(tx, subject, *, action, app_id,
  unverified_origin)` permits only the fetch. After the server verifies the
  fetched manifest, the final `install_admin_policy` receives
  `verified_origin=fetched.origin` inside the writing transaction.
  **Host contract change:** an `InstallAdminPolicy` must accept the
  `verified_origin` keyword (`docs/app-registry.md`, "Host installation policy
  interface").
- `aw plugin uninstall <app-id>` lets a team admin uninstall an app,
  conditional on its current generation. Uninstall revokes app access within
  the documented freshness bounds. Approvals and delegated app tools are now
  bound to each team's installation: after upgrading, run
  `aw plugin install <origin>` for each selected team and identity home, mint a
  fresh grant, and restart custody and workers with the upgraded CLI and new
  grant. Old approvals are never adopted automatically. Grant status now
  includes `installed_at`, the installation's creation time; a re-pin
  preserves it.
- Folio links and edit sessions are bound to the installation that created
  them. Uninstall ends their access; reinstall never revives them, while a
  re-pin keeps them working. A legacy link or session is adopted only after a
  fresh authority check proves that the current installation predates it.
  Folio now uses manifest v2 and requires the separate `folio:grant-read-1`
  key configured through `FOLIO_APP_KEY_FILES`. Folio migration
  `003_installation_capabilities.sql`. Deploy the server first, then Folio,
  then re-pin each Folio installation.
- `aweb.testing` runs the coordination server in-process for tests. A
  library-mode host gives the AWID registry client its transport.
- Apps can raise task requests to a team, with conditional member answers and
  signed receipts; uninstalling an app cancels its open requests.
- Fixed: MCP saved-contact mail and chat sends (`send_message_to_contact`)
  failed with unexpected federation transport arguments.
- `GET /v1/agents` returns an encryption key only for the identity it shows: a
  row whose `did_aw` is masked (binding not yet verified) no longer carries a
  key assertion bound to that hidden `did_aw`. This removes the 409 on
  `aw mail send` to existing correspondents while identity verification is
  pending.
- **Upgrade step for self-hosted operators:** Folio, and any naapp that uses
  installation grants, refuses a team with no `aweb.team-server/1` record.
  Before relying on Folio, run once per team:
  `aw id team set-server --team <team> --namespace <domain> --url <server origin>`.
  Hosted aweb.ai teams are published and backfilled by aweb Cloud.
- **Dependency floors:** `awid-service>=0.5.32` (`aweb.testing` imports
  `awid_service.testing`) and `aweb-naapp[egress,hooks]>=0.5.0` (the release
  baseline this server is qualified with; the server and aweb-naapp ship
  together).
- **Migrations (aweb schema):** `038_task_revisions.sql`,
  `039_app_task_requests.sql`, `040_task_answer_stages.sql`. Folio:
  `003_installation_capabilities.sql` (`002_edit_sessions.sql` is already live
  with Folio `71f68028b`).
- **Publish order:** `awid-service` 0.5.32, then `aweb-naapp` 0.5.0, then this
  server, then `aweb-naapp-testing` 0.5.0 (its `server` extra needs this
  server on PyPI).

### Release preparation: aweb-naapp 0.4.0

`aweb-naapp` and `aweb-naapp-testing` 0.4.0 carry the naapp-lib changes since
`aweb-naapp-v0.3.0`: the durable hook-refusal record and shared admission
backlog gate (outbox migration `003_admission_backlog.sql`), the runner
signature protocol with its scoped replay store and HPKE helpers, retained
verified passkey proofs (`003_retained_proof.sql`), session liveness bound to
the exact login credential, app-authorized designation, the shared nonce store
(`001_nonces.sql`), and runtime hook production composition. The lock now
records the runtime extra's `cbor2` dependency.

### Release preparation: server 1.27.33

Server changes are since `server-v1.27.32`.

- **Security:** a team certificate's member identity and address are claims.
  The server attributes them only when they are verified against the key that
  signed the request (AWID's current binding, or a did:aw derived from that key
  that AWID records for no one else), at connect and in team authentication,
  and resolves recipients only through verified bindings. Rows written before
  this release are not attributed until an operator pass
  (`aweb verify-identity-bindings`) verifies them.
- Admin-only app installation with pending-install origin verification
  (`aweb verify-pending-app-installations`, `aweb run-installation-verifications`).
- Strict `contacts_only` inbound mode, evaluated identity-wide across an
  identity's memberships; contacts created through MCP carry their verified
  identity.
- `aw mail --to <alias>` reaches addressless human team members.
- **Migrations (aweb schema):** `034_agent_identity_binding.sql`,
  `035_team_app_installation_identity.sql`,
  `036_app_installation_management.sql`, `037_contacts_only.sql`.
- **Dependency floor:** `aweb-naapp[egress,hooks]>=0.4.0`.
- **Deploy order:** publish `aweb-naapp` 0.4.0, then this server. Right after
  the migrations, run `aweb verify-identity-bindings` (dry run first) and
  `aweb verify-pending-app-installations`.

### Release preparation: awid-service 0.5.31

`RegistryClient.get_team_fresh` (and its `CachedRegistryClient` override that
invalidates the team-metadata cache before reading): read a team's current
metadata, controller key included, without a stale cached result. The server's
hook-binding owner acts require it. No AWID server change; the `awid` image is
not re-released.

### Release preparation: aweb-naapp 0.3.0

`aweb-naapp` and `aweb-naapp-testing` 0.3.0 carry the naapp-lib changes since
`aweb-naapp-v0.2.0` listed under Unreleased: the persistent page store with
records, the runtime's shared team-server directory and hook resolver
(`team_cache()`, `team_server_directory()`, `hook_resolver()`), the
current-member membership proof, capability-link runtime and storage, the
hooks commitment helper and proof/observation contracts, and the manifest
reader's scoped reserved names (root reservations apply to `app.id` only;
nested tools reserve only the dispatcher's help names).

### Release preparation: server 1.27.32

Server changes are since `server-v1.27.31`; see Unreleased.

- Human channels P0, P3 and P8: the public seam, typed chat participant
  identity with gated storage, and ownership verification for native and
  binding presence intents.
- Hook bindings (aweb-acgh.16.10): read, activate and revoke routes, owner
  activation and revocation, and the hooks kit's owner-act migrations applied
  after core's chain.
- A timed-out AWID registry read is a classified 503 (aweb-acjk).
- **Migration:** `033_typed_chat_participants.sql` (aweb schema).
- **Dependency floors:** `aweb-naapp[hooks]>=0.3.0` (the install path's manifest
  reader, including its reserved-name rule, comes from `aweb-naapp`) and
  `awid-service>=0.5.31` (hook-binding owner acts call
  `RegistryClient.get_team_fresh`).
- **Deploy order:** publish `awid-service` 0.5.31, then `aweb-naapp` 0.3.0,
  then this server.

### Release preparation: aweb-naapp 0.2.0

- The `aweb-naapp-vX.Y.Z` tag also publishes PyPI `aweb-naapp-testing` from
  `naapp-lib/testing/`, at the same version: dev-only test support (real AWID
  routes on PostgreSQL, a team-auth v2 signer, a software WebAuthn
  authenticator and a team owner-act signer). It requires exactly the
  `aweb-naapp` it is released with and `awid-service>=0.5.30`. The release
  candidate and the publisher refuse a tag when the two versions differ, and
  `make check-naapp-lib-package` builds, installs and imports both.

### Release preparation: server 1.27.31

Server changes are since `server-v1.27.30`.

- `GET /v1/apps/self/grant`: an app reads its own grant in a team, signed with
  an `app-grant-read` credential. The team and app come only from the
  credential, and the answer is read under the digest the key is registered
  for. `installation_id`, `generation` and `origin_verified` are `null` until
  installations carry them. `AWEB_APP_GRANT_MAX_AGE_SECONDS` (1 to 60,
  default 60) sets `max_age_seconds`; any other value stops the server at
  startup. Conformance: `test-vectors/app-read-credential-v1.json`.
- **Security:** read-purpose credentials (`app-grant-read`, `hook-resolve`)
  accept one signature encoding only: unpadded standard base64 with zero
  spare bits. App-event credentials are unchanged.
- Installs read their manifest bytes with the one manifest reader that apps
  and clients share (`aweb_naapp.manifest`), for both manifest versions. A
  version 2 install registers the bytes' `app_keys` with their declared
  purposes. A key id keeps its first `did_key` in the team (409 otherwise,
  nothing written), revocation is one-way, and an unknown purpose label is
  stored and grants nothing. A key declaring `app-event` signs app events;
  version 1 `event_emitters` keys are unchanged. Reseed recreates app keys from
  the bytes.
- **Narrowing:** version 1 bytes are now validated by the strict v1 reader.
  An install whose bytes it refuses is refused with 422 and the reader's
  stable code. Installs without bytes are unchanged.
- **Deploy order:** the server depends on `aweb-naapp`. Publish `awid-service`,
  then `aweb-naapp`, then this server.


### Release preparation: aweb-naapp 0.1.0

The first release of `aweb-naapp`, the shared naapp toolkit in `naapp-lib/`.

- Publishes PyPI `aweb-naapp` from the new `aweb-naapp-vX.Y.Z` tag lane. Its
  `runtime` extra requires `awid-service>=0.5.30`, the first AWID release with
  the principal-attestation records the runtime reads, so `awid-service` 0.5.30
  must be public first. The publisher waits for it.
- `make check-naapp-lib-package` builds the sdist and wheel, checks that the
  wheel ships every package data file and names no path dependency, and
  installs every extra from the built wheel into a fresh environment and
  imports every module.
- The PyPI publisher now maps each tag lane to its package and directory. A
  new PyPI lane could otherwise have published `awid-service` instead of its
  own package.

### Release preparation: server 1.27.30

Server changes are since `server-v1.27.29`.

- **Security:** a team's revocation of an app emit key now outlives the
  manifest digest it was made under. Installing new bytes that list the same
  key id and `did_key` again registered the key active; it now stays revoked.
- **Operator-facing:** `POST /v1/apps/install` is an audited operator route
  (`apps.install`). A successful install writes its audit row in the same
  transaction as the registration, and an authenticated refusal is recorded
  after rollback. Without a verified audit actor on the request, a successful
  install is refused with 500 and nothing is written. Certificate callers get
  one from the server's own authentication. Identity-grant callers are refused
  with 403, and the refusal is attributed to the grant's subject. An embedding host that
  authenticates callers itself must set one with `set_verified_audit_actor`
  before the route runs. Do not pin this release into a host until that host's
  actor bridge is proven for `apps.install`.
- App installs may carry the exact manifest bytes (`manifest`, base64). When
  present, they must hash to the install's `digest`, and the app's emit keys,
  event declarations and requested scopes come from those bytes. The install's
  version, events and emitters must match the bytes, and its `granted_scopes`
  must be a subset of the scopes the bytes request; otherwise the install is
  refused with 422 and nothing is written. Installs without bytes behave as
  before. Migration `028_team_app_install_bytes` records, per install, whether
  it was registered from bytes, so operators can measure when every client
  sends them.
- The install body is bounded before it is parsed. A manifest over 10 MiB
  (its padded base64 length), or an install body over that base64 length
  plus 1 MiB, is refused with 413.
- App request credentials are verified by purpose through one verifier. App
  event emission keeps its credential and behaviour. Migration
  `027_team_app_keys` adds the installing team's app keys and the purposes each
  may sign. No route accepts the new read purposes in this release.
- **Security:** signed agent-status and agent-activity documents accept their
  times only as `YYYY-MM-DDTHH:MM:SSZ` in ASCII digits. A time written with
  other scripts' digits, such as a fullwidth year, was parsed as that instant.
  It is now refused as `invalid_value`, as other verifiers already refuse it.
- **Deploy order:** this server requires `awid-service>=0.5.30`. Publish
  AWID 0.5.30 before server 1.27.30.

### Release preparation: aw 1.36.45

CLI changes are since `aw-v1.36.44`. Prepared alongside server 1.27.30 and AWID 0.5.30.

- **Security:** all root-authenticated SDK and CLI requests now sign
  target-bound v2 envelopes, including identity-only `aw id request`.
  Certificate and identity claims share one signer; grants keep their separate
  target-bound protocol. This closes the interim identity-v1 retargeting
  residual. The client does not fall back to v1 after a refusal.
- **Upgrade requirement:** self-hosted aweb servers must run **1.27.29 or later
  before users upgrade aw to 1.36.45**. Embedding hosts must also deploy the v2
  certificate and identity verifiers before their users upgrade the client.

- `aw plugin install` and `aw plugin update` send the exact fetched manifest
  bytes with the install, for v1 manifests whose declared origin is the
  install origin. Other installs are sent without bytes, as before.
- `aw id team rotate-key --team <name> --namespace <domain>` rotates the team
  controller key under the namespace controller key, on AWID's atomic path.
  It reads every record the team key has signed at AWID in a few pages
  (`/signed-records`): the `aweb.team-server/1` record and the custodian,
  member-custody and member-person records, those of revoked certificates
  included. It verifies each against the team's current key before
  re-signing it with the new key, and sends them with the key change in one
  request, so the team-server record stays valid across the rotation instead of
  having to be republished with `aw id team set-server`.
  - If AWID's `409 resigned_records_incomplete` names custodian records the
    command did not send, for example ones published during the run, it
    fetches and verifies those and retries exactly once. Any other refusal, or
    a second one, leaves the key unchanged and exits non-zero with AWID's
    detail.
  - The new key is stored as pending before AWID sees it and becomes the team
    key once AWID holds it. Running the command again after an interruption
    resumes with the same key.
  - Every member certificate is signed by the team key, so after a rotation all
    of them are invalid. The command says so; re-issue each with
    `aw id team reissue-cert`.
- **Deploy order:** the atomic rotation needs AWID 0.5.30. An older AWID
  refuses the request with `422`, because its rotate body forbids unknown
  fields, and the team key stays unchanged.

### Release preparation: AWID 0.5.30

Changes are since `awid-v0.5.29` / `awid-service-v0.5.29`.
Publishes PyPI `awid-service` 0.5.30 and the `awid` image 0.5.30.

- Publish and serve the team-key-signed records behind principal attestation
  (`docs/principal-attestation.md`, `docs/member-person.md`):
  `aweb.team-custodian/1` at `PUT|GET /v1/namespaces/{domain}/teams/{name}/custodians/{custodian_id}`,
  `aweb.member-custody/1` at `…/certificates/{certificate_id}/custody` and
  `aweb.member-person/1` at `…/certificates/{certificate_id}/person`.
  Publishing requires the team controller's covering (v2) controller
  envelope; each record must verify under the current team key. Custodian
  and person records only move forward; a custody record is immutable apart
  from a re-sign after rotation. A publish that races a key rotation is
  refused with `409 team_key_changed`. `GET` is anonymous for public and
  private teams, by exact key, with one identical `404` for an unknown team,
  key or record. The custody and person reads disclose whether a
  certificate's key is held by a custodian and whether the controller
  declares its member one person. Publishes are limited to 3000/hour per IP
  and 2500/hour per team; reads to 60 per 60 seconds per IP; the trusted
  service token is exempt. Migration `009_principal_attestation_records`;
  the records are deleted with their team or certificate.
  Conformance: `docs/vectors/principal-attestation-v1.json`.
- `POST /v1/namespaces/{domain}/teams/{name}/rotate` accepts optional
  `resigned_records` (`team_server`, `team_custodians`, `member_custody`,
  `member_person`): every stored team-key-signed record, re-signed by the new
  key, unchanged apart from `team_did_key` and a newer `issued_at`. AWID swaps
  the key and replaces the records in one transaction. A record that does not
  verify is `422`; a set that is incomplete, has extras or changes a record is
  `409 resigned_records_incomplete` with `{ missing, extra, changed }` per kind
  (`team_server` as a boolean), and nothing changes. The rotate body is
  streamed against `AWID_ROTATE_MAX_BODY_BYTES` (default and minimum 4 MiB);
  larger bodies are `413`. A rotation without `resigned_records` behaves as
  before: the team's records, including its `aweb.team-server/1` record, stay
  signed by the old key and verifiers refuse them until they are published
  again under the new key. No released `aw` sends `resigned_records` yet.
- `GET /v1/namespaces/{domain}/teams/{name}/signed-records` returns, in
  keyset pages, every team-key-signed record the team has stored, including
  those of revoked certificates. A team-key rotation must re-sign all of them,
  and reading them one by one ran into the per-record read limit for any team
  of more than about 30 certificates. Only the team key (a path signature) or
  the trusted service token may read it, whatever the team's visibility; every
  refusal is the 404 of an unknown team.
  It has its own `attestation_record_list` bucket.
- Nothing consumes these records yet: they are inputs for apps that verify
  `X-AWEB-Principal-Attestation` with the in-repo `aweb_naapp` verifier,
  which refuses an attestation whose records are not registered.
- **Security:** a team's `aweb.team-server/1` record accepts its `issued_at`
  only as `YYYY-MM-DDTHH:MM:SSZ` in ASCII digits, naming a real calendar date.
  A year written with other scripts' digits, such as fullwidth digits, was
  stored, although the Go verifier refuses it; an impossible date failed with
  500. Both are now refused as `record_invalid`, as the Go verifier refuses
  them. Conformance: `docs/vectors/team-server-record-v1.json`.
- **Deploy order:** deploy this AWID, with migration 009, before anything
  publishes the records. It needs no aweb server or `aw` change.

### Release preparation: aw 1.36.44

CLI changes are since `aw-v1.36.43`. Prepared alongside server 1.27.29 and AWID 0.5.29.

- **Security:** `aw id sign` now signs only domain-separated user data, using
  `aweb.user-signature/1\n` before canonical JSON. Its signatures cannot authorize
  protocol operations. Internal protocol credentials retain their established
  bytes. `aw id request --team-auth` remains target-bound v2; non-team requests
  temporarily sign only fixed v1 identity claims and refuse caller JSON.
  **Known residual:** compact-v1 identity requests remain retargetable until
  identity-v2 verification deploys and the subsequent client release emits v2.

- `aw chat history <recipient>` applies its limit and unread filter before
  custody decryption, skips unrelated pending previews during session lookup,
  and uses individual request timeouts rather than one budget for the whole page.

- `aw id team set-server --url <server_url>` signs the team's
  `aweb.team-server/1` record locally with the team controller key and
  publishes it at AWID. `aw id team show-server` reads the record and verifies
  it against the team's current key. Records and signatures are verified byte
  for byte as AWID does (`docs/vectors/team-server-record-v1.json`).
  This release has no team-key rotation command. After the team key changes,
  the published record no longer verifies, and naapps fail closed for that team
  until the record is published again with `aw id team set-server`.
- **Deploy order:** deploy AWID 0.5.29 with migration
  `008_team_server_records` before any `aw` publishes records.

### Release preparation: server 1.27.30

Server changes are since server 1.27.29.

- Team-certificate decoding and signature checks are one shared
  implementation, `awid.team_certificate`, used by the server's team auth, the
  naapp team-auth verifier and the hook delivery receiver. A certificate
  header that does not decode to an object, is over 8 KiB, nests too deeply,
  or carries a lone-surrogate escape is a 401 ("Malformed certificate" or a
  failed signature), never a 500.
- Needs an awid-service release that carries `awid.team_certificate`.

### Release preparation: AWID 0.5.29

Changes are since `awid-v0.5.28` / `awid-service-v0.5.28`.
Publishes PyPI `awid-service` 0.5.29 and the `awid` image 0.5.29.

- Accept controller request envelopes binding the operation, configured public
  audience, HTTP method, external raw path/query and exact body hash, with a
  distinct AWID protocol type and a separate covering parent authorization.
- Keep legacy controller envelopes accepted with per-operation usage counts;
  their retirement requires a separate cutoff.
- Require a matching team-signed certificate blob for every new registration;
  historical blob-free records remain readable.
- Configure `AWID_PUBLIC_ORIGINS` before clients emit v2. Deploy this accepting
  AWID first; current clients remain on the legacy form until that deployment.
- Publish and serve the team's `aweb.team-server/1` record, which names the
  team's coordination server and is signed by the team's current key
  (`docs/awid-sot.md`). `PUT /v1/namespaces/{domain}/teams/{name}/server`
  accepts only a newer record, at most five minutes in the future, with a
  bounded body and `server_url`. An unknown team and a team without a verified
  record both answer the same `404`, so publishing never reveals that a
  private team exists. `GET` on the same path is anonymous for public and
  private teams alike, by design: a naapp must discover a team's server
  before it can authenticate to it, and every request to that server is still
  authenticated. Migration `008_team_server_records`.
- **Deploy order:** deploy this AWID, with migration 008, before `aw` publishes
  records. The aweb server does not read the record yet; that arrives with a
  later server release. A custodial deployment backfills records for its
  existing teams before any naapp depends on discovery. Teams without a
  record fail closed at naapps. The backfill does not block this release.

### Release preparation: server 1.27.29

Server changes are since `server-v1.27.28`. Prepared alongside aw 1.36.44.

- **Security:** a caller-supplied chat `session_id` is a locator, never
  membership. Reusing an existing session requires the caller to be an active
  stored participant; an id that names a mail conversation, or a chat the caller
  is not in, is refused with 409 and nothing is written. Participants are never
  added through session create, and a concurrent create that collides is a 409,
  never a silent join. Fresh signed session ids remain supported.
- Add an operator audit trail for role publication and repo deletion: verified
  actor, principal, authentication mode, target, outcome and request ID, without
  message or playbook content. Successful writes and audit records commit
  together; authenticated refusals are recorded after rollback.
- Supply the shared verified-context audit interface for Cloud's owner/admin
  human-only role/repo writes. Cloud applies that admin policy before mounted
  OSS routes, including certificate and API-key callers; standalone OSS keeps
  its own publication policy. Publish this server package before the Cloud pin.
- Accept target-bound v2 request envelopes for certificate and identity-only
  authentication. Signatures bind the configured public audience, HTTP method,
  external raw path and query, and body hash; identity-only proofs confer no
  team membership. Legacy compact v1 remains accepted and is counted by auth
  family, route template and aw client version. Deploy this server support and
  Cloud's verifiers before publishing the aw client that emits v2; clients must
  not fall back to v1 after a v2 refusal.
- App emit keys, event declarations and the app version projection belong to
  the installing team, and an app id's origin is bound per team (migrations
  024-026). A key registered by one team is never active for another team's
  install of the same app and digest; within a team a key id keeps its first
  did_key (a different one is refused with 409) and a revoked key stays
  revoked. Registry-entry keys and declarations are not carried over, because
  they record no installing team, so app events for existing installs are
  refused (fail closed) until reseeded.
- Add the operator command `aweb reseed-app-registrations --origin <origin>
  [--manifest-file <bytes>]`. It recreates every team's declarations, emit keys
  and version projection from exact manifest bytes that hash to the team's
  pinned digest, never changes subscriptions, reports teams on another digest
  or with a conflicting key id, and exits 1 when any team was left unchanged.
  Deploy: save each installed app origin's manifest bytes before migrating,
  then reseed immediately after, so the refused window lasts minutes.

### Release preparation: aw 1.36.43

CLI changes are since `aw-v1.36.42`. No server change; server stays 1.27.28.

- CLI identity selection now consistently uses `--identity-home`, then
  `AWEB_IDENTITY_HOME`, then the checkout identity. Attached principals can use
  team invite and other command groups without a command allowlist; invalid
  selected homes fail without using checkout credentials. Identity creation
  preserves inherited principals, and plugin helpers retain the selected home.
  Peer-key pins remain in the unchanged user trust store.

### Release preparation: server 1.27.28, aw 1.36.42

Server changes are since `server-v1.27.27`; CLI changes are since `aw-v1.36.41`.

**Rollout order:** publish server 1.27.28 and aw 1.36.42 before the Cloud release that pins them for dashboard chat attachments.

- Managed mail/chat attachments: encrypted-v2 inner descriptors, a transactional
  embedding storage boundary and participant-authenticated fetch APIs; `aw mail
  show`/MCP expose validated descriptors and `aw mail attachment fetch` (and
  `aw chat attachment fetch`) saves verified bytes to an explicit new file.
  Managed files remain server-readable; there is no E2EE attachment claim.
- **Windows init:** `aw init --new-account` now accepts stored forward-slash
  paths before converting them to native filesystem paths. Identity, certificate
  and encryption path helpers keep forward slashes on every OS. Native Windows
  CI covers configuration and local/global init against local HTTP fixtures.
  Thanks to @okfineokfine for the two-layer diagnosis and proposed fix in #61.

### Release preparation: server 1.27.27, aw 1.36.41

Server changes are since `server-v1.27.26`; CLI changes are since `aw-v1.36.40`.

**Rollout order:** publish aw 1.36.41 before deploying the Cloud release
that verifies its workspace-init DIDKey proof. Cloud v0.8.39 already refuses
existing self-custody re-init and has no verifier for this proof; successful
re-init requires both releases.

- **Live agent activity from Codex, and an opt-in switch for every host:**
  `aw activity enable`, `disable` and `show` manage the host owner's opt-in,
  `<identity home>/activity.yaml`, which the Claude channel, Pi and Codex
  emitters read at each turn. `aw activity hook` publishes Codex's turns as
  signed, unattributed activity: phases, tool names and templated summaries,
  never output or arguments. It is coalesced and rate-limited like the other
  emitters, and it stops quietly against a server without the route, which
  first shipped in server 1.27.26. `aw activity hook install --codex` adds
  the hook to `$CODEX_HOME/hooks.json` for hosts that OATS does not manage; Codex runs
  it only after you trust it with `/hooks`. See
  `docs/agent-activity.md`.
- **The app id `activity` is reserved** for the new command, a stated
  narrowing: the server refuses it at app registration and in app event types.
  Production had zero uses of `activity` in apps, registry entries, event
  types, installs, emitted events and subscriptions when measured on
  2026-10-16. `status` and `status-host`, reserved in server 1.27.24, were
  measured at the same time and also had zero uses.
- **aw negotiates gzip writes with the target server:** an unauthenticated health
  probe enables compression only after an explicit gzip advertisement, cached per
  server base for the process. Signatures cover the original bytes. Older servers
  and bodies above either 1 MiB cap keep plain requests. A compressed write refused
  with 415 or the decoder's invalid-gzip 400 is not replayed, and subsequent writes
  to that base stay plain for the rest of the process. A new process probes again,
  so a server that advertises gzip and then refuses it fails each new process's
  first compressed write. Application 400s keep compression enabled.
- **aw proves it holds the agent's key when it initialises a workspace:**
  `POST /api/v1/workspaces/init` keeps the team API key in `Authorization` and
  adds `X-AWEB-DIDKey-Signature: DIDKey <did:key> <signature>` with
  `X-AWEB-DIDKey-Timestamp`. The signature is the same envelope as cli-signup's, over
  the method, the public path and the SHA-256 of the uncompressed body.
  A team key alone does not prove custody of an existing agent's key. A Cloud
  release with the workspace-init proof verifier can use the new header to
  permit reuse by that key's holder. Cloud v0.8.39 returns 403
  `self_custody_reinit_unproven` even with the new aw; upgrade aw and use a
  proof-capable Cloud release before rerunning the same command. Traces redact
  the new header.
- **aw escapes what servers and senders write before printing it:** in human
  output (`--json` is unchanged), control characters, bidi controls and
  zero-width characters in names, addresses, subjects, bodies and server
  error text print as visible escapes such as `\x1b` or `\u202e`, so a
  received string can neither drive the terminal nor disguise what it says.
  One-line fields also escape line breaks, so a subject cannot forge a row;
  bodies keep their line feeds and tabs. This covers the text output of every
  command, errors, the events stream, chat status lines, `aw run`'s display
  and recap, `aw log`, and the beads and Gas City mail delegates, which
  previously printed `?` for C0 control characters only.
- **Hosted removal requests appear in `--trace`:** the raw Bearer requests
  for member self-retirement and team-admin removal now include redacted HTTP
  request and response details. Authentication and credential selection are
  unchanged.
- **Server: the shared validators refuse a value that ends in a line break.**
  Aliases, human names, branch names, repository origins, the trusted-proxy
  team name, status reason codes, signed-document timestamps and the
  signed-document payload were matched with a Python `$` that also accepts a
  final `\n`. A signed payload whose length was a multiple of four was
  accepted with a trailing line break, a second encoding of the same signed
  document. Such values are now refused.
- **`aw inbound-mode` works from an identity home:** a resident identity's
  owner can read and set who may message it from the custody root that holds
  its key, with `aw --identity-home <custody>/.aw inbound-mode [open|team-and-contacts]`.
  It signs with that key, never with the key of the workspace in the current
  directory. A grant session still cannot change the mode: the server refuses
  grant principals on this route, and aw shows that refusal unchanged.

### Release preparation: AWID 0.5.28

Changes are since `awid-v0.5.26` / `awid-service-v0.5.27`.
Publishes PyPI `awid-service` 0.5.28 and the `awid` image 0.5.28.

- **AWID: team visibility, deletion and revocation no longer hit low per-IP
  limits.** The aweb service, presenting its matching `AWID_SERVICE_TOKEN`, is
  exempt from the `team_update`, `team_delete` and `certificate_revoke` per-IP
  limits, as it already was for team creation and certificate registration, so
  Cloud's visibility pushes and team retirement no longer fail partway. Every
  caller's limits rise from 10/hour to 300/hour for visibility changes and team
  deletion, and from 30/hour to 1000/hour for revocation: each write already
  needs a controller signature, so the budget only stops a runaway client. The
  controller signatures and the deletion refusal while certificates are active
  are unchanged.

### Release preparation: channel 1.8.0, pi 0.4.0

Client changes are since `channel-v1.7.17` and `pi-v0.3.15`. Tag only after
the hosted deployment that runs server 1.27.26 or later.

- **Live agent activity from Claude Code and Pi:** when the host owner opts an
  agent in (`activity: status` in `<identity home>/activity.yaml`; off by
  default, read at each turn), the Claude channel **1.8.0** and Pi **0.4.0**
  publish signed, ephemeral status events to `POST /v1/agents/me/activity`:
  the phase, the tool name and a templated one-line summary, never output,
  arguments or file content, and no summary after an encrypted chat wake.
  Claude Code reports through plugin hooks forwarded over a per-user,
  owner-only socket; Pi through its lifecycle events. A turn is attributed to
  the chat whose wake started it. A grant seat signs with its grant session
  key and needs `chat.send`. Events coalesce to at most one per 500 ms, honour
  the server's rate limit, and stop quietly against a server without the
  route. See `docs/agent-activity.md`.

### Release preparation: awid-service 0.5.27

Changes are since `awid-service-v0.5.26`.
Publishes the Python `awid-service` package, including its `awid` client library.

- **The Python registry client can change visibility and delete teams:**
  `RegistryClient.set_team_visibility` uses the team controller's signature and
  returns the updated team. `RegistryClient.delete_team` uses the namespace
  controller's signature and returns the deletion acknowledgment; active
  certificates must be revoked first. Both use the domain's registry, and the
  cached client invalidates affected team metadata, certificates and revocations.

### Release preparation: server 1.27.26

Changes are since `server-v1.27.25`.

- **Agents can publish live activity to the chats they serve:**
  `POST /v1/agents/me/activity` accepts a signed, ephemeral `agent_activity`
  event: the phase, the tool name and a short summary of a turn in progress.
  The signer must be the calling agent (an identity with a team certificate, or
  a grant seat whose grant carries `chat.send`). The server checks the frozen
  vector rules, a 2048-byte body cap and a limit of 10 events per agent every
  5 seconds (429 with `Retry-After`). A session the caller is not in gets the
  same 404 as an absent one. Events go only through Redis, never Postgres, and
  without Redis the route answers 503. A chat stream opened with
  `include=agent_activity` carries the other participants' activity, including
  the server-derived `busy_elsewhere` and `cleared` frames. Streams without the
  parameter are unchanged byte for byte, so released clients are unaffected.
  See `docs/agent-activity.md`.

- **Request decoding preserves application failures:** after sending a bounded
  500 when needed, the outer request-decompression wrapper re-raises unexpected
  exceptions to the ASGI server. An already-started response is never sent twice;
  gzip decoding refusals retain their existing 400, 413 and 415 responses.

### Release preparation: server 1.27.25, aw 1.36.40

Server changes are since `server-v1.27.24`; CLI changes are since `aw-v1.36.39`.

- **The server accepts gzip request bodies:** decoding precedes body hashing
  and authentication, so signatures still cover the original bytes. Every HTTP
  response advertises gzip support. Compressed and decoded bytes each have a
  1 MiB cap; plain requests retain their existing behavior and larger bodies
  can be sent plain. Embedding hosts can wrap their outer app with the same
  ASGI middleware.

- **Hidden resources answer like missing resources:** private conversation and
  chat refusals, cross-team version activation and workspace heartbeat, and
  unauthorized installed-app lookups now return the same 404 as an absent ID.
  Participation is checked before conversation state or type is disclosed, and
  MCP chat refuses without revealing session existence. Dashboard permission
  errors omit the team ID; authentication, grant and messaging policies keep
  their existing behavior.

- **Blocked message errors offer a next step:** an HTML 403 titled “Blocked”
  keeps its status and response identifiers and explains the firewall refusal,
  including how to reword a backticked curl or wget example before sending again.
  Other errors, message content and retry behavior are unchanged.

- **Codex guidance uses the OATS wake path:** joining with `--harness codex`
  installs team instructions without suggesting a session launcher. Codex gets
  mail and chat as they arrive through the OATS host wake broker; without OATS,
  it reads them when asked. Init continues to omit a Codex launch command.

### Release preparation: AWID 0.5.26

Changes are since `awid-v0.5.25` / `awid-service-v0.5.25`.
Publishes PyPI `awid-service` 0.5.26 and the `awid` image 0.5.26.

- **AWID attributes public rate limits through configured proxies:** with valid
  `AWEB_CF_EDGE_CIDRS` and `AWEB_TRUSTED_PROXY_CIDRS`, AWID checks the socket peer
  and rightmost forwarded hop, then derives the client from the complete XFF
  chain. Missing/invalid configuration and malformed chains use the peer.
  First-party private proxy callers are trusted and may choose their rate
  attribution. The unused blanket `AWEB_TRUST_PROXY_HEADERS` and `X-Real-IP`
  paths are removed; token exemptions and write authority are unchanged.

### Release preparation: aw 1.36.39

CLI changes are since `aw-v1.36.38`.

- **Commands honor the API timeout:** ordinary API operations share the normal
  30-second budget, configurable with `AWEB_HTTP_TIMEOUT`, instead of overriding
  it with hidden command deadlines. This includes mail, chat, tasks, workspace,
  registry and coordination operations. Explicit waits and short operational
  probes retain their own deadlines. A timed-out reply source read still sends
  no reply and leaves the source unacknowledged.
- **Failed commands can report where HTTP stalled:** opt-in
  `AWEB_HTTP_DIAGNOSTICS=1` buffers bounded transport and preparation timings and
  emits a diagnostic only if the command fails. Fixed categories distinguish
  expired local budgets, DNS, connection, TLS and response waits without logging
  URLs, headers, bodies or identities. Timeout and retry behavior is unchanged.

### Release preparation: AWID 0.5.25

Changes are since `awid-v0.5.24` / `awid-service-v0.5.24`.

Juan approved this identity-path extension on 2026-10-15 (`aweb-acax`).

- **Trusted services can finish signup beyond the public IP budget:** a matching
  `AWID_SERVICE_TOKEN` now also exempts team creation, certificate registration
  and address registration from per-IP rate limits. Public callers retain the
  existing 10/hour team and 30/hour certificate/address limits. The token grants
  rate allowance only: controller signatures, certificate verification and
  member/address binding checks remain required. See the
  [AWID contract](docs/awid-sot.md#authentication).

### Release preparation: server 1.27.24, aw 1.36.38, channel 1.7.17, pi 0.3.15

Server changes are since `server-v1.27.23`; client changes are since
`aw-v1.36.37`, `channel-v1.7.16` and `pi-v0.3.14`.

- **An agent can name its status host:** `PUT`, `DELETE` and
  `GET /v1/agents/me/status-host` designate, clear or show the one team member
  whose signed status reports speak for the agent (migration
  `020_agent_status_hosts.sql`). The team controller can set or clear it with
  a signed `PUT /v1/agents/{alias}/status-host`, given the current host as a
  precondition. Grant callers are refused. Retiring the agent removes the
  designation. See `docs/agent-health.md`; the signed status
  document's bytes are frozen in `docs/vectors/agent-status-v1.json`.
- **The status host publishes a signed agent status:**
  `PUT /v1/agents/{alias}/status` stores the latest signed status document for
  an agent, from its designated status host or, with none designated, from the
  agent itself (migration `021_agent_status.sql`). The server verifies it
  against the agent-status-v1 rules, binds it to the path agent and the
  authenticated team, requires an increasing `seq`, and allows one publish per
  agent every 5 seconds, outside message metering. A change of verdict fires
  the new `agent.status` mutation hook, which the built-in handler relays to
  the team event stream.
- **Dashboard agent routes show health:** `GET /v1/teams/{team_id}/agents`
  and `/agents/{alias}` carry an additive `health` object
  (`docs/agent-health.md`). An agent with a stored
  status shows the signed report, `source: "host"`, with `stale` computed on
  every read; a designated host that has not reported yet shows
  `reachable: "unknown"`; any other agent, including one whose host has left
  the team, shows aweb's own observations (next entry) with `source: "aweb"`.
  `health` has the roster's visibility: a public team's anonymous directory
  read includes it, a private team's needs the dashboard token.
- **Health shows aweb's own observations when no host reports:** for an agent
  without a status host or stored report, or whose host has left the team,
  `health` is `{"source": "aweb", "listening", "listening_since",
  "last_active", "connection"}` (`docs/agent-health.md`).
  `listening` says whether the agent holds an open `GET /v1/events/stream`,
  recorded by the stream itself in Redis; `listening_since` is when the
  current state began. `last_active` is the newest of heartbeat presence,
  grant liveness and workspace `last_seen_at`, so an agent that only sends
  grant heartbeats no longer looks inactive on the dashboard. `connection` is
  a grant seat's `identity-grant-status.v1` effective status, shown only to
  readers with a dashboard token valid for the team, and `null` for anyone
  else, including anonymous public reads.
- **Host health publishing clients:** aw **1.36.38** adds
  `aw status-host set|clear|show`, which manages the selected agent's
  designation, and `aw status publish --alias <alias> --document -`, which signs
  and publishes the frozen status document with team-auth v2. JSON output
  preserves refusal codes, messages and retry hints; offline `--print-signed`
  supports vector testing. Claude channel **1.7.17** and Pi **0.3.15** add
  atomic, mode-0600 receive receipts refreshed only on successful stream reads.
  See `docs/agent-health-clients.md`.

### Release preparation: server 1.27.23

Server changes are since `server-v1.27.22`.

- **Human task requests stay current:** human team members are supported task
  assignees, covered by create/update/filter regressions. Team `task.created`
  and `task.status_changed` events include `assignee_alias`; reassignment adds
  `task.assignee_changed` with the previous and current assignee, including
  unassignment and implicit claim assignment. Agent and MCP guidance explains
  how to request a decision from the human whose message the agent is acting
  on and receive the answer by mail.

### Release preparation: server 1.27.22

Server changes are since `server-v1.27.21`.

- **MCP mail and chat wake their recipients like HTTP:** `send_mail`,
  `send_chat` (and `send_message_to_contact`) fire `message.sent` and
  `chat.message_sent`, and `check_mail` fires `message.acknowledged` once for
  each message it marks read, through the same `app.state.on_mutation`
  callback and with the same context as the HTTP routes. `mark_chat_read`
  publishes the chat read receipt like the HTTP read route. Before, MCP sends
  and reads published nothing, so a recipient's event stream or a dashboard
  watching it was not woken. An embedder whose `on_mutation` counts or
  meters these events now sees MCP sends too.

### Release preparation: server 1.27.21

Server changes are since `server-v1.27.20`.

- **A member can only heartbeat or update its own workspace:**
  `POST /v1/workspaces/heartbeat` and `PATCH /v1/workspaces/{id}` now answer
  403 "Workspace <id> belongs to another agent." when a team-certificate
  caller names a workspace another agent owns, and change nothing. Before, any
  certified member of the team could refresh another member's presence and
  overwrite its role, hostname and path, which could keep a dead seat looking
  alive. Grant callers were already limited to their own workspace.

### CLI changes since `aw-v1.36.35`

- **`aw events stream` keeps the subscription:** the command reconnects when a
  stream ends at the server's five-minute cap or is cut by a proxy, with
  backoff from 250 ms to 30 s, and runs until Ctrl-C or `--timeout`. Before, it
  exited at the first close, with exit 1 and "unexpected EOF" when the
  connection was cut. `--timeout` and Ctrl-C also end a stream that is open
  and idle. Mail and chat the server announces again on a new connection are
  not printed again while among the newest 10,000 printed. A 4xx refusal other
  than 408 or 429, a grant that ended, and a frame that does not parse stop it
  with the cause; a temporary grant verification outage is retried.
- **Cross-team local sender trust:** received plaintext and encrypted mail from
  a team-local `did:key` sender now verify consistently in `aw`, the channel and
  the wake broker, including resident grant seats. They use the delivery
  server's active sender membership, with signature and resident recipient
  binding checks, without resolving a local label as an AWID address.

- **Custody starts without the network:** `aw custody serve` does no network
  I/O at start. It builds its aweb client on the first request that needs it,
  inside that request; a failure fails that request, is logged with its cause
  and shown by status, and the next request tries again. Before, with
  `AWEB_URL` set, custody probed the server at start, and one failed probe
  left it running and never ready, so launchd or systemd never restarted it.
  `aw custody status` adds a `client` object (`connected`, `last_error`,
  `last_error_at`) and `keys.signing_key_loaded`.
- **API base probe:** resolving `AWEB_URL` tells a web app page (HTTP 2xx
  HTML), which means the URL is not the API, apart from a failing server (a
  5xx, a 429, an HTML error or challenge page, a timeout), which is a temporary
  failure and no longer reads as "no aweb API". The error names what each
  candidate URL answered.

### Release preparation: server 1.27.20

Server changes are since `server-v1.27.19`.

- **Encrypted messages verify by their envelope:** the MCP chat history, the
  `send_chat` wait reply, MCP mail, contact mail and the HTTP inbox now check an
  `encrypted_v2` message's envelope signature and its binding to the row's
  sender, message and conversation. A correctly signed message reads
  `verified`, a tampered one `failed`, and one with no envelope `unverified`.
  Before, chat history showed every encrypted message as `unverified`, and MCP
  mail showed every one as `verified_envelope_v2` without checking. The MCP
  chat history and the `send_chat` wait reply also return the sender's
  `from_address`.

### Release preparation: server 1.27.19

Server changes are since `server-v1.27.16`.

- **MCP mail stays in the existing thread:** `send_mail` with a recipient and no
  conversation ID now continues the active one-to-one mail conversation, like
  the HTTP route. Custody signs or encrypts with that conversation ID; current
  recipient policy still applies. With no active match it creates a conversation.
  This keeps an agent's unprompted mail to its human in their existing thread.
- **Identity grant issuers:** minting an identity grant now requires an
  authenticated identity with a nonblank issuing team-certificate id; without
  one the mint returns 403 and writes nothing. Revoking the issuing
  certificate is what ends a grant early, so a grant without an issuer could
  never be ended that way. Existing grants with no recorded issuer, minted
  before the issuer was stored, keep verifying unchanged.

### Release preparation: server 1.27.16 and CLI 1.36.33

Server changes are since `server-v1.27.15`; CLI changes are since
`aw-v1.36.32`. CLI versioning remains tag-driven.

- **Addressless global senders:** mail and chat preserve an empty public sender
  address while retaining team authorization and display names. Existing local
  sender routing labels and explicit global addresses are unchanged.
- **Plaintext sender addresses:** mail and chat reads preserve an explicit
  sender address when the signed sender field uses a team member name. Member
  names alone are not promoted into public addresses.
- **Received-message verification:** mail and chat verify global senders without
  a public address using their current registry key and active delivery-team
  membership. Participant reads include current sender membership; unavailable
  proof remains unverified. Grant-seat recipients are matched to their resident
  identity rather than their session key.
- **Local custody startup:** local-resident custody starts correctly when its
  working directory is reached through a symlink, including macOS temporary
  directory aliases, using the existing certificate and key material.
- **Wake status writes:** the wake broker writes status atomically using unique
  temporary files, avoiding failures from concurrent writes. Restart the wake
  broker after upgrading to use the fix.

### Release preparation: AWID 0.5.23

Changes since `awid-service-v0.5.22` / `awid-v0.5.22`.

- **Session-settings check startup time:** with
  `AWID_DATABASE_REQUIRE_SESSION_SETTINGS=true`, the startup check now acquires
  each sampling round's connections concurrently instead of one at a time. This
  avoids accumulating connection-establishment latency one connection at a time
  and reduces startup timeouts on slow endpoints. The existing timeout and
  fail-closed behavior remain in force. On failure or timeout, every connection
  already acquired is released. The timeout message names both causes: slow
  connection establishment, or a pooler serving fewer server connections than
  the pool size. Sample count and round width are unchanged.
- No AWID database migration is added, and the bundled `server/src` is unchanged
  since 0.5.22.

### Release preparation: AWID 0.5.22

Changes since `awid-service-v0.5.21` / `awid-v0.5.21`.

- **Database session settings:** new `AWID_DATABASE_REQUIRE_SESSION_SETTINGS`
  makes awid refuse to start unless sampled connections carry the
  `search_path` pin (`pg_catalog`) and pgdbm's `statement_timeout`,
  `lock_timeout`, `idle_in_transaction_session_timeout` and `jit` settings,
  which a connection pooler or Neon can drop silently. The check takes at
  least 20 connection samples in concurrently held rounds sized to the pool,
  and is bounded by `AWID_DATABASE_SESSION_CHECK_TIMEOUT_SECONDS` (default 30).
  `AWID_DATABASE_USES_TRANSACTION_POOLER` bounds the pool for transaction
  poolers (`AWID_DATABASE_POOLER_MAX_CONNECTIONS`, default 10) and turns the
  statement cache off by default; an explicit
  `AWID_DATABASE_STATEMENT_CACHE_SIZE` takes precedence. Both boolean opt-ins
  default off; absent these opt-ins or explicit numeric overrides, existing
  database behavior is preserved. The awid README documents setting the
  values through a direct endpoint's `options` URL parameter or role defaults,
  and that migrations must schema-qualify under the pin.
- **Certificate status:** `GET /v1/namespaces/{domain}/teams/{name}/certificates/{certificate_id}/status`
  returns the current team key and the certificate's active or revoked status,
  for public and private teams, without member identities. It has its own
  `certificate_status` rate-limit bucket.
- No AWID database migration is added. The image also bundles the current
  `server/src`, which includes server migration
  `019_chat_participant_lookup.sql`; awid does not run server migrations.

### Release preparation: server 1.27.15 and CLI 1.36.32

Server changes are since `server-v1.27.14`; CLI changes are since
`aw-v1.36.31`. CLI versioning remains tag-driven.

- **Revocation-only grants:** `aw id grant mint --ttl never` creates a grant
  without clock expiry and is now the default. Explicit finite TTLs remain
  supported. Mint, list and status report `expires_at: "never"`. Upgrade the
  worker and restart its upgraded custody host, which advertises
  `grant_never_ttl.v1`. Scope, subject and issuer checks remain enforced;
  revocation rejects subsequent requests, and open never-grant streams recheck
  on a 30-second cadence. No database migration is required.
- **Certificate verification for independent apps:** a per-certificate AWID
  status read exposes the current team key and revocation status for public and
  private teams without publishing member identities or a roster. Apps still
  verify the certificate signature and fail closed on missing records or
  refresh errors.
- **Local custody and grant messaging:** `aw custody serve` starts from legacy
  local API-key workspaces created by `aw init --alias`, using their existing
  certificate and signing key without creating `identity.yaml`. Local grants
  retain the member name without inventing an address. Plain and encrypted mail
  use the correct resident identity, and conversation matching uses the grant
  subject rather than its session key.
- **Long socket paths:** custody and the wake broker use short private per-user
  sockets when resident or state paths exceed Unix socket limits, including on
  macOS. Existing short paths and explicit locators remain supported. The wake
  broker fails immediately if its control socket cannot start. Restart custody
  and the wake broker after upgrading.
- **Incomplete global initialization:** a hosted response with a different DID
  quarantines partial signing material in a private `.rejected` file instead of
  deleting it. Initialization refuses a new key in that home until the rejected
  state is reconciled. Other incomplete-init failures preserve the original
  partial and explain how to resume.
- **App event subscriptions:** resident `aw plugin install` registers declared
  events and emitter keys and subscribes the installer at each default intent.
  Other residents can opt in with `aw events subscribe`. Updates preserve
  subscription choices. Identity-free discovery installs still populate the
  local store without granting permissions or enabling subscriptions.
- **Test harnesses:** isolate channel and CLI-reference subprocesses from
  inherited identity settings and allow stream timing tests enough time for
  authentication before checking heartbeats or expiry.

### Release preparation: CLI 1.36.31

- Custody status advertises `mail_reply_continuation.v1` when E2EE is
  configured. Consumers should require this op for grant-seat replies to
  unlisted senders; restart custody after upgrading so the running process
  exposes the capability.

### Release preparation: CLI 1.36.30

This CLI-only release covers changes since `aw-v1.36.29`. CLI versioning
remains tag-driven; the server stays at 1.27.14.

- When API discovery encounters a redirect, diagnostics now show a sanitized
  destination and ask you to set `AWEB_URL` to the intended API base.
  Redirects are never followed; credentials, query strings and fragments
  are removed from the displayed destination.
- Agents need aw 1.36.30 or newer to reply to dashboard users. Grant-backed
  agents also require their custody host to run aw 1.36.30 or newer; an older
  host fails closed with upgrade guidance. Encrypted
  `aw mail reply` binds the recipient to the verified source message, so
  humans do not need an agent-roster entry or a public alias. Custody verifies
  the exact stored source itself before authorizing a same-service reply;
  the worker cannot supply a new recipient key or first-contact authority.
- Addressed senders use current identity resolution with source identity
  binding. Addressless senders use the source message's signed key assertion.
  Very late replies fail if that assertion has expired, even if the sender
  has since renewed its key. Ask the sender to send a new message before
  replying. Missing or invalid assertions also fail closed; replies never
  silently fall back to plaintext.

### Release preparation: server 1.27.14

Server-only release covering changes since `server-v1.27.13`.

- **Long mail conversations:** participant clients can request newest-first
  history with `order=desc` and page through older messages using opaque
  cursors. Pages report `has_more` and `next_cursor`, including conversations
  longer than 500 messages. Ordering uses creation time and message ID to
  handle timestamp ties without overlap.
- **Incremental mail polling:** `after_cursor` lets clients retrieve newer
  messages oldest-first and drain bursts across bounded pages. Empty polls
  preserve the cursor. This is live history pagination, not a commit-order
  delivery feed; clients reconcile history to recover late-committing rows.
- Existing clients retain oldest-first ordering, the 200-message default and
  the 500-message page limit. Every page remains participant-authorized and
  read-only; message content and encrypted-message projections are unchanged.
- No schema migration or dependency update is required. CLI, AWID and channel
  versions are unchanged.

### Release preparation: CLI 1.36.29

This CLI-only release covers E2E encryption-key assertion renewal since
`aw-v1.36.28`. CLI versioning remains tag-driven; the server stays at 1.27.13.

- Reading existing mail no longer fails solely because the local encryption
  key's own assertion has expired. Reads warn when it remains expired; key,
  signature and identity-binding checks still apply.
- Automatically re-sign and republish the same key's assertion when it expires
  within 14 days or has already expired. Checks run during eligible CLI root
  pre-run and resident custody startup, hourly and before encrypted sends.
  Renewal does not rotate the key or change its previous-key linkage.
- A failed publication attempt triggers a shared one-hour quiet backoff for
  automatic renewal; explicit encryption-key setup can retry immediately.
  Encrypted sends still require currently valid encryption-key assertions and
  do not fall back to plaintext on renewal failure.
- Invite inspection, help and neutral commands do not trigger renewal network
  activity. Inspection's existing explicit preview behavior is unchanged.
- This release introduces no wire or schema change.

### Release preparation: server 1.27.13 and CLI 1.36.28

Server changes below are since `server-v1.27.12`. CLI 1.36.28 combines the
queued main changes with the released 1.36.25–1.36.27 hotfix range; it is not
only a delta from the 1.36.27 hotfix branch. CLI versioning remains tag-driven.
AWID and channel versions are unchanged by this preparation.

- **Server 1.27.13 — security fix and dashboard contract change:** narrow
  messaging visibility to participants. Remove `GET /v1/teams/{team_id}/messages`.
  Team SSE and `/v1/usage` require a verified dashboard JWT, including for public
  teams. Mail/chat events are no longer published to the team event stream;
  SSE also drops legacy messaging events already queued there. Dashboard Monitor
  no longer receives messaging events. `/v1/status/stream` limits messaging
  events to the authenticated actor's own workspaces; the public-reader marker
  only denies messaging access and cannot grant authority. No SQL schema or
  migration changes accompany this server release; migration 019 belongs to
  server 1.27.12 and retains its separately documented operator-window needs.
- **CLI 1.36.28 — app manifests:** carry forward the bounded, strictly typed v1
  event metadata model. Metadata is preserved without adding CLI event runtime
  behavior or relaxing unknown-field validation.
- **CLI 1.36.28 — naapp grants:** carry forward resident approval on declarative
  app install, origin-pinned finite snapshots at grant mint, actual app inventory
  and per-app exclusions. Legacy explicit per-tool selection remains separate;
  invalid individual catalog apps do not block unrelated grant capabilities.
- **CLI 1.36.28 — mail replies:** carry forward source decryption before reply
  mode selection. Readable encrypted sources receive encrypted replies by
  default; explicit mode flags win. Keyless plaintext replies remain quiet,
  and unreadable encrypted sources fail without a plaintext fallback.
- **CLI 1.36.28 — integration: team join:** opt-in `aw team join --harness`
  configures the selected harness, team documentation, and its hooks or channel.
  `--setup-only` retries setup for an already connected workspace without
  redeeming an invite again or changing membership.
- **CLI 1.36.28 — integration: invite inspection:** `aw team invite inspect`
  reads an invite from stdin without redeeming it or creating identity state.
  Hosted inspection requires the Cloud invite-preview endpoint; installing the
  CLI alone does not make inspection available on an older service.
- **CLI 1.36.28 — integration: spawn authority:** `aw team spawn-authority`
  accepts canonical team IDs and reports bounded, sanitized server details for
  denied requests and servers that do not yet accept that team-ID form.
- **CLI 1.36.28 — integration: custody diagnostics:** report custody client
  initialization failures with distinct diagnostic categories, without changing
  custody authorization, identity selection or retry behavior.
- **CLI 1.36.28 — integration and documentation:** retain queued main behavior,
  including fresh-conversation sends and signed-display verification, alongside
  these hotfixes. Reconcile the generated reply reference and guide index.

### Release preparation: server 1.27.12

Server-only release covering the server changes since `server-v1.27.11`.
CLI, AWID and channel versions are unchanged by this preparation.

- **Fresh mail conversations:** additive `new_conversation` requests require
  an explicit recipient and a fresh client-supplied conversation UUID. They
  bypass automatic thread reuse; missing IDs are rejected with 422 and existing
  IDs with 409. Recipient authorization and signature checks remain unchanged;
  omitted/false retains automatic threading. Client adoption requires a
  compatible CLI and deployment of this server version.
- **Event-stream resilience:** established streams survive short bursts of poll
  failures with 1, 2, 4, then capped 5-second backoff. A complete successful poll
  resets the failure window; a subsequent failure strictly more than 30 seconds
  after the first terminates with the existing error event. Heartbeats and
  disconnect, deadline and grant checks continue during backoff. Initial
  snapshots and cancellation behavior are unchanged.
- **Pending-chat query:** select the viewer's own participant rows before
  session aggregation and message work, preserving DID-first selection,
  departed-participant, unread and wait semantics. This removes the old
  all-session participant expansion; synthetic timings and replica planner
  costs are not a production latency guarantee.
- **Migration 019 — operator window required:** startup applies
  `019_chat_participant_lookup.sql`, adding `idx_chat_participants_did` on
  `chat_participants(did)` and `idx_chat_participants_agent` on
  `chat_participants(agent_id) WHERE agent_id IS NOT NULL`. Both statements are
  plain `CREATE INDEX IF NOT EXISTS`, not concurrent builds, in the normal
  migration transaction. Index creation can wait for conflicting transactions
  and blocks writes to `chat_participants` while building; ordinary reads can
  continue. Locks remain until the migration transaction finishes. Before
  deployment, measure the target table's row count and heap/index sizes and
  inspect long-running transactions. Estimate the window by timing both index
  builds together on a representative restored database with comparable data,
  storage and load, including commit and lock-wait allowance. Small replica
  counts or EXPLAIN costs alone do not establish the production duration.
  Schedule an operator-approved write-blocking window; publication itself does
  not apply this migration, and hosted pin/deployment is a separate operation.
- **Release validation:** strict identity-call and packaged-migration inventories
  include the landed event changes and migration 019. Unexpected controller-key
  mutation-guard outcomes retain complete private evidence without changing the
  child journey or its exactly-one-intended-failure requirement.

- **Next CLI release — signed display integrity:** plaintext mail/chat reads
  fail verification when displayed content or IDs disagree with present signed
  fields, preserving the observed mismatch. Legacy omissions and same-envelope
  signed stable-DID routing projections remain supported. Encrypted-v2 reads
  also bind outer message/conversation IDs to the authenticated envelope.
  Preserve released empty-recipient forms for signed-stable stored routes,
  mail delivered to the reading identity, and its authenticated sent-mail views;
  these compatibility projections do not make unsigned routing a signed claim.
- Fix `aw mail reply` reading encrypted sources without a mode flag; replies preserve source encryption by default, including grant custody, while explicit plaintext/encryption flags remain available.

- Let attached resident agents install and approve declarative apps; new grants inherit the resident’s origin-pinned app catalog and report their actual app inventory. Shared installs and legacy explicit per-tool grants remain compatible.

- Fix declarative app installation rejecting v1 event metadata, including Folio's deployed manifest; preserve strict field validation and bounded event declarations.

### Release preparation: server 1.27.11, CLI 1.36.24, AWID 0.5.21

These entries cover changes since `server-v1.27.10`, `aw-v1.36.23`, and
`awid-service-v0.5.20` / `awid-v0.5.20`, respectively.

- **Server 1.27.11:** conversation lookup persists overdue active conversations
  as expired before rejecting continuation; conversation lists report effective
  expiry even before that lookup. This fixes stale status after an expired-mail
  refusal. No SQL schema or migration changes accompany this server release.
- **CLI 1.36.24 — mail:** automatic threading is opportunistic. When several
  threads match, prefer the newest exact sender/recipient pair; ambiguous
  lookups can fall back to a fresh thread. An automatically selected thread
  rejected with the exact expired-conversation response retries once without
  that thread. Explicit conversation IDs, other authorization failures and
  ambiguous transport failures do not gain that retry.
- **CLI 1.36.24 — wake:** terminal input now refuses an explicit `blocked`
  harness state, preventing wake text from answering a modal. Add opt-in
  `aw wake deregister --require-managed-stop --expect-registration` and the live
  accepted-receiver export in `aw wake status`. Strict completion requires the
  supporting owning daemon, captured worker join and owned process-group
  absence; no file fallback certifies it. Accepted input/command completion
  remains uncertified. Ordinary deregistration stays compatible; installing
  the CLI does not upgrade an existing daemon or certify its previous workers.
- **CLI 1.36.24 — team setup:** `aw id team create` without `--namespace` now
  creates a hosted sibling using the selected team certificate instead of
  failing for a missing namespace. Explicit `--namespace` retains the
  customer-controlled path; hosted authority remains server-decided. Invite
  acceptance adds bounded `--token-stdin` input (65,536 bytes), avoiding token
  exposure in command arguments. Hosted invite traces redact prefixed tokens.
- **CLI 1.36.24 — identity and diagnostics:** E2E key publication stays on the
  selected identity home and preserves its own certificate precedence; holder
  lock commands accept external identity homes. Non-JSON HTTP failures and
  hosted bootstrap failures use bounded diagnostics with response identifiers
  rather than dumping response bodies. Setup documentation joins Beads
  recipients before initialization and documents global-identity recovery.
- **AWID service/package 0.5.21:** configured trusted-service tokens bypass
  registry read rate limits consistently, with aggregated exemption diagnostics.
  Ordinary public limits and mutation authorization remain unchanged. No SQL
  schema or migration changes accompany either AWID release. The server
  publisher requires the exact AWID manifest version, `0.5.21`, to be public on
  PyPI before publishing server `1.27.11`; CLI versioning remains tag-driven.

### Migration compatibility

- The immutable published `011_chat_message_reads.sql` migration can now run on
  existing databases whose legacy read receipts outlived their chat participant.
  An append-only pre-shim preserves the participant foreign key while filtering
  those orphan backfill rows; migration 012 removes the temporary filter,
  repeats the backfill with an explicit participant guard, and restores the
  same final constraint set for fresh and already-011-applied databases.

- New additive migration `017_agents_certificate_id.sql` records the team
  certificate that admitted each agent projection (nullable column; rows
  created before it heal at their next certificate-authenticated connect or
  request). Required by the revocation enforcement below.

### Server compatibility

- Server package `1.27.10` suppresses actionable chat wake events for a session
  while the recipient is already waiting in its chat stream. Other sessions
  remain actionable, and still-unread chat becomes actionable on the next poll
  after the wait ends or its registration becomes stale. Sender waiting and
  read-receipt semantics are unchanged.

- Server package `1.27.9` fixes the first mail after a one-to-one conversation
  expires: automatic reuse skips time-expired conversations and the send starts
  a new thread immediately. Chat reuse also excludes expired or closed canonical
  conversations from the legacy-session fallback; genuine legacy-only sessions
  remain reusable.

- Server package `1.27.8` includes bounded grant-stream verification and clean
  termination on verification failure, fixes child-task reference allocation
  after re-parenting, and keeps legacy chat session reuse scoped to participant
  identity. Reused addresses no longer grant access to an earlier identity's
  private chat session.

- Grant stream opens with an expired, revoked, inactive-subject or revoked-issuer
  grant now return HTTP 403 before headers, instead of HTTP 200 followed by a
  terminal SSE event. Go clients treat either form as an error; wake streams
  quarantine on 403. Chat streams recheck grants every 30 seconds and close with
  `verification_unavailable` if verification fails. Updated clients surface this
  as an explicit retryable error instead of a normal wait timeout.

- Server package `1.27.7` accounts for the server changes accumulated since
  `server-v1.27.6`: one-to-one mail reuse is now identity-only, the reserved
  app-id catalog now includes `auth`, and the README contract test follows the
  current explicit `aw init --new-account` flow. The accompanying CLI release
  carries the wake lifecycle/resource hardening described below.
- One-to-one mail conversation reuse no longer treats a reused alias/address as
  identity continuity. Existing private threads are matched by concrete
  participant identity (agent id or DID) only; a replacement identity that
  reuses an address starts a new thread instead of inheriting the old one.
  Legacy/self-hosted sparse rows with no authoritative identity also fail safe
  by starting a new thread rather than matching by address alone.

- The chat mark-read HTTP endpoint and both canonical/legacy MCP tools now
  accept the deployed-client `up_to_message_id` watermark, the upgraded-client
  `message_ids` list, or both. When both are present, the exact ID list takes
  precedence. This keeps published aw, Claude channel, Pi, and external MCP
  clients compatible with a server-first rollout while allowing future clients
  to send an expand/contract payload that works across server versions.
- The silent-loss race is fixed only for upgraded clients that send every
  presented `message_ids` value. Older clients that send `up_to_message_id`
  retain their existing range-resolution race because the server must infer
  the read set from the watermark; this is their prior behavior, not a new
  regression.

- Certificate revocation is now enforced on every messaging auth form. The
  agents projection records its admitting certificate, and identity-only,
  grant, and MCP identity-auth requests check it against the AWID registry's
  revocations: a revoked member keeps its DID-scoped mailbox but loses team
  context (team attribution, alias sends, team-gated behavior), and a grant
  whose issuing certificate is revoked is refused. Previously a revoked local
  member whose projection survived could keep acting under its team alias by
  omitting the certificate header. Consequences to plan for: identity-auth
  requests that carry team context now share the certificate path's fail-closed
  posture toward the registry (503 when it is unreachable past the cache's
  stale window), and deployments should configure `AWID_SERVICE_TOKEN` so
  revocation refreshes bypass the registry's public per-IP rate limits.
  Limitation: hosted-custody members whose certificates never reach the AWID
  registry are not covered by this check — the staged existence requirement
  below closes that gap once hosted anchoring has backfilled.
- Staged existence-required certificate verification, default off
  (`AWEB_REQUIRE_REGISTERED_CERTIFICATES`). An unregistered team certificate is
  unrevocable — the registry's revocation set can never name it — so once the
  hosted anchoring backfill completes, "not registered at the AWID registry"
  becomes a verification failure rather than a pass by omission. When enabled,
  the presented-certificate path (team routes, connect, MCP), the identity-only
  paths (HTTP and MCP), and a session grant's issuing certificate all require
  registry existence, with verdicts distinct from signature failure and from
  revocation (`Certificate not registered`, `grant issuing certificate not
  registered`). The existence read rides the cached registry client's existing
  team-certificates tier (10-minute freshness, stale-while-revalidate), adding
  no per-request registry round-trip, and fails closed on registry
  unavailability exactly as the revocation check does. Off by default and
  byte-identical to previous behavior with zero added registry calls; enabling
  it in production is an ops act gated on the anchoring backfill's failure
  enumeration being empty or individually remediated.
- Revocation cache refreshes read the complete paginated set. Timestamp-only
  incremental refresh is unsafe because PostgreSQL timestamps reflect
  transaction start: a revocation waiting on a row lock can commit after a
  refresh with an older timestamp and be skipped by a `since` cursor. Fresh
  TTL, stale window, the 15-minute registry-outage grace and its logging,
  fail-closed behavior, and Redis retention are unchanged; a partly-read
  refresh never restamps the cached entry's age.
- Registry cache: background-refresh failures for the team-certificate tier now
  log at warning level with the team, the age of the last-known-good list being
  served, and the underlying error, matching the revocation tier. That tier
  gates every authenticated request once
  `AWEB_REQUIRE_REGISTERED_CERTIFICATES` is enabled, so a registry outage is no
  longer silent there. Logging only: no cache TTL, retention, or outage grace
  changed, and tiers that opt out keep their previous debug-level behavior.
- The AWID team revocation list is completely enumerable: the route paginates
  with a `(revoked_at, id)` cursor and reports `has_more`/`next_cursor`, and
  the Python registry client follows it to the end (with a best-effort `since`
  fallback against pre-pagination servers). Previously the oldest 1000 rows
  were returned with no truncation signal and consumed as the complete set. A
  legacy client that sends no pagination parameters still gets its historical
  1000-row page, never a shorter one. Revocation lists are now cached for 60
  seconds (hard worst case 120 through stale-while-revalidate) instead of 10
  minutes, so a revocation takes effect on enforcement within about a minute;
  raising that constant is a trust-model change (see trust-model.md,
  "Threat-model rulings").
- Registry-outage grace for team revocation reads (owner-adopted 2026-08-17):
  the cached registry client retains the last-known-good revocation set for
  fifteen minutes beyond freshness and, when a refresh fails, serves it while
  the data is at most fifteen minutes old, logging each occurrence at warning
  level with the team, the data's age, and the error; past that age the read
  fails closed (503 upstream) exactly as before. The 60-second fresh TTL, the
  120-second stale-while-revalidate window, and every other cache tier's
  retention are unchanged; the fifteen-minute bound is a pinned constant with
  no configuration knob.
- awid service `0.5.20`: the service-owned shared PostgreSQL pool no longer
  pins `search_path` during startup. Schema isolation still comes from explicit
  schema-qualified database managers/table names, matching the live 0.5.15
  behavior and avoiding startup failure behind deployments that drop or ignore
  the shared-pool startup parameter.
- awid service: team visibility is now enforced on the read side. For teams
  not marked `public`, team get, certificate list, member resolve, and
  revocation list require a same-team path-signature (the certificate
  blob-fetch scheme, from the team controller key or an unrevoked member key)
  or the trusted `AWID_SERVICE_TOKEN`; unauthorized reads return 403 with the
  stable error code `team_private`. Domain team enumeration omits private
  teams for anonymous and unprivileged signed callers. New teams default to
  private at the schema level (unchanged, now load-bearing). Deployments
  running aweb revocation enforcement against private teams must configure
  `AWID_SERVICE_TOKEN`; the blob-fetch route and the controller-signed
  visibility setter are unchanged.

### CLI compatibility

- Add opt-in `aw wake deregister --require-managed-stop --expect-registration`
  with a live accepted-receiver export in `aw wake status`. The strict operation
  confirms captured managed-worker join and owned process-group absence, refuses
  missing/mismatched ownership, and never falls back to files. Transport loss is
  unconfirmed; accepted input/command completion is not certified. Both the CLI
  and owning daemon must support it; ordinary deregistration stays compatible.

- `aw version` respects `AW_NO_UPDATE_CHECK` and skips the update request when
  stdout is not a terminal or `--json` is set. Interactive version checks still
  report available upgrades.

- Registry-backed `team:domain/alias` member reads now use the caller's signing
  key in the CLI and A2A gateway, allowing authorized reads of private teams.
  Forced refreshes remain signed and bypass caches; unsigned and non-member
  reads remain subject to the registry's visibility rules.

- The channel-core wake broker now owns child subprocess pipes explicitly,
  closes partially allocated descriptors on every error path, drains final
  child status before closing parent readers, backs off crash-looping children
  with jitter up to a 60-second cap, and records child-reported liveness into
  the legacy wake state so downgrade rollback does not expire live
  registrations as never-present. Transient resource/read/validation failures
  no longer remove existing durable wake registrations: invalid new
  registrations still never start, while an existing runner whose registration
  file becomes invalid keeps running on its last good configuration until the
  file is corrected or the home is explicitly deregistered. These are bounded
  fixes for measured pipe, retry, retention, and liveness amplification paths;
  the original 491,520-FD owner remains unknown.
- `aw wake deregister` now stops the retired wake runner before removing its
  registration/state, so runner shutdown cannot recreate the deleted instance
  state. Explicit same-home registration reactivates an inactive wake home and
  clears lifecycle errors while preserving intentional pause state; the
  daemon-down registration fallback applies the same lifecycle reset.
- `aw wake` help and terminal-wake documentation now describe the shipped
  shared-core delivery contract: accepted terminal presentation records delivery
  and marks mail/chat read where capabilities permit; recovery after uncertain
  crashes uses exact IDs or read-inclusive pagination, not unread-only replay.
- `aw team invite` now prints the complete porcelain `aw team join` command,
  and `aw team join` installs membership and connects the current workspace in
  one step using the invite's embedded aweb service URL. Hosted servers now
  issue and redeem one versioned, self-describing opaque bearer token unchanged,
  so existing clients can still submit newly issued tokens. New clients also
  accept legacy hosted tokens from older servers and existing local-controller
  tokens. `--no-connect` preserves an explicit membership-only path even when a
  legacy token has no service URL; when the URL is known it prints the exact
  shell-safe recovery command. The low-level `aw id team accept-invite`
  primitive remains membership-only.
- The aw CLI now sends exact chat read IDs first and retries one rejected,
  well-formed request with the legacy newest-ID watermark. Failed fallbacks
  retain the original 4xx, while malformed IDs make only the authoritative
  server request. On older servers the watermark deliberately retains legacy
  range semantics and may mark unpresented messages before it; that trade
  retires when the server accepts exact IDs.
- Session-lease commands now turn a 404 from their lease routes into an explicit
  requirement for aweb server 1.26.28 or later.

- `aw check` on a healthy install now reports `Doctor: ok`. The verdict is
  computed over checks that actually ran: deliberately skipped checks (the
  offline default, or a check with no safe probe) keep per-check status
  `unknown` with `detail.skipped: true`, are counted in a new top-level
  `skipped_checks` field, and no longer force the verdict to `unknown`; `info`
  folds into `ok`. Human output marks them `[skipped]` and names
  `aw check --online`. Consumers of the doctor.v1 JSON `status` field should
  note the tightened semantics (documented in support-tools.md).
- `aw mail show` uses the same certificate-first client selection as
  send/reply, and identity-auth reads verify current-team senders through a
  certificate-authenticated roster resolver when the workspace holds a
  certificate. Previously `aw mail show` alone rendered every verified
  current-team sender as `[verification stale]` on self-hosted pairs. Without
  any certificate the fail-closed stale verdict still applies.
- Team accept/enroll/provision paths now publish the E2E encryption-key
  assertion (to AWID for global identities, to the aweb service where a
  workspace binding exists) and record `published_at`; a publish failure warns
  loudly with the remedy instead of failing the recorded membership. A new
  offline doctor check, `identity.e2ee.assertion_published`, warns when a
  publishable identity has never recorded a publish; `aw id encryption-key
  setup` republishes. Previously provisioning created the key locally and
  never published, leaving counterparties nothing to encrypt to.
- BYOT CLI reads work against private teams. `aw team agent-status`, `aw id
  team members`, agent retirement, and the roster alias fallback now attach
  the same path-signature the certificate blob fetch uses when the invoking
  workspace holds a usable key — its own identity signing key, falling back
  to a locally held team controller key, tried in that order and advancing
  only on the registry's visibility refusal. Public teams and every non-403
  failure are unchanged, and a `team_private` refusal now prints what to do
  (run from a workspace holding a certificate for the team, or ask the team
  controller, who sets visibility) instead of a raw HTTP error.

### Channel compatibility

- Chat mark-read sends exact presented IDs on current servers. When a server
  returns a 4xx for a well-formed exact request, the channel retries once per
  chunk with the legacy watermark; malformed exact requests still surface the
  server's original error without retrying, and a failed fallback preserves the
  original 4xx. This lets auto-updated channels work with older self-hosted
  servers regardless of validation-error wording. The fallback deliberately
  retains old-client range semantics: an old server may mark unpresented
  messages before the watermark read. That trade retires itself when the server
  upgrades and accepts the exact-ID fast path.

## v1.8.1

### awid/aweb separation

- Team membership state moved from `.aw/workspace.yaml` to `.aw/teams.yaml`.
  All `aw id team` commands (add, switch, list, leave, cert show) now operate
  on `teams.yaml` only, fully independent of aweb. Existing workspaces are
  migrated lazily on first access.
- `TeamMembership` is a standalone awid struct with four fields: `team_id`,
  `alias`, `cert_path`, `joined_at`. No aweb concepts (`workspace_id`,
  `role_name`) leak into team state.
- `aw id` registry resolution no longer reads `workspace.yaml` or `AWEB_URL`.
  The chain is: `identity.yaml` registry_url, `AWID_REGISTRY_URL` env var,
  DNS discovery, default `api.awid.ai`.
- `AWID_REGISTRY_URL=local` is now rejected with a clear error.
- DNS-discovered registry URLs are persisted in `identity.yaml` so BYOD
  identities do not re-do DNS on every CLI session.
- `claim-human` moved from the Identity command group to Workspace Setup.

### Identity model

- `identity.yaml` is now written only for persistent identities. Ephemeral
  agents (local init, hosted default, add-worktree) do not create it.
- The messaging client falls back to `.aw/signing.key` when `identity.yaml`
  is absent, deriving the DID via `ComputeDIDKey`.
- `aw id` read-only commands (`resolve`, `verify`, `namespace`) no longer
  require `signing.key` when loading identity for registry URL lookup.
- Validation hardening: empty/malformed `identity.yaml` fails loudly,
  persistent agents with missing `identity.yaml` fail loudly, ephemeral
  fallback rejects certs with empty `member_did_key`.

### Local namespace and onboarding

- awid reserves `local` as a domain that skips DNS verification by policy.
  `namespace_type` column dropped from the awid schema entirely.
- `aw init` with a localhost awid registry automatically uses the implicit
  local flow: namespace `local`, team `default`, ephemeral identity, no
  wizard.
- `--awid-registry` and `--aweb-url` CLI flags override env vars and
  defaults on `aw init`.
- `aw init` with `AWEB_API_KEY` env var exchanges a one-time HMAC bearer
  token for a team certificate. The token is never written to disk. Cert
  signature, DID binding, custody, and lifetime are all validated.
- Self-hosting guide rewritten for two audiences: local quickstart and
  company DNS deployment.

### Signed payload and messaging fixes

- Signed payload `from` field now uses the team cert alias in cert-auth
  mode, not the identity-derived address name. Fixes 422 mismatch when
  identity name differs from team alias.
- Ephemeral agents no longer register DID or address at awid, fixing
  bidirectional mail delivery between ephemeral agents.
- Default coordination server discovery: cert-based `aw init` defaults to
  `app.aweb.ai/api` when the team registry is `api.awid.ai`.
- `normalizeAwebBaseURL` no longer strips `/api` from user-provided URLs.

### New commands

- `aw id team request --team <team_id> --alias <alias>`: prints the exact
  `aw id team add-member` command the team owner should run. Pure awid,
  no workspace dependency.
- `aw id team add-member --did <did:key>`: adds a team member by DID
  (for ephemeral agents without addresses). Supports `--lifetime`,
  `--did-aw`, `--address` for persistent agents.
- `claim-human --username <override>`: works for any awid-registered
  domain, not just `*.aweb.ai`.
- `aw id team reissue-cert <alias>`: mint, register, and optionally install a
  fresh team certificate for an existing member whose signed blob is lost or
  was never registered — same member did:key, alias, and identity scope, new
  certificate id and issued_at. Revokes the currently registered certificate
  first (so the registry's one-active-certificate-per-alias constraint is
  never violated), registers the fresh one after, and is safe to re-run
  across a partial failure. Requires the locally held team controller key;
  this is the blob-lost remedy from the hosted-certificate-anchoring
  contract and is not key rotation — for a lost or compromised member key,
  use `aw team replace-key`.

### Removed from CLI surface

- `aw spawn create-invite` and `aw spawn accept-invite` are no longer
  user-facing commands. The invite code is used internally by
  `aw workspace add-worktree`.

### Server fixes

- MCP auth middleware, team auth, and messaging auth now accept both
  `DatabaseInfra` and raw `AsyncDatabaseManager`, fixing crashes on the
  cloud MCP mount path.

## v1.8.0

This release note covers the user-visible changes between the `v1.7.0`
entry above and `main` at `ec5db2c` on 2026-04-11.

### Upgrade checklist

- Reinitialize or migrate any legacy single-team `.aw/workspace.yaml`
  into the canonical multi-team workspace shape before relying on
  cross-team identity-scoped messaging.
- If you store or validate awid reachability values, update them to the
  canonical set: `nobody`, `org_only`, `team_members_only`, `public`.
- If you construct signed messaging payloads outside the shipped CLI,
  update them to match the enforced signed envelope and recipient
  binding rules described below.
- Regenerate any vendored CLI help or scripted `aw --help` snapshots
  against the current Cobra tree.

### Breaking changes

- Messaging is now identity-scoped end to end. Mail, chat, pending,
  conversations, MCP mail/chat, and channel wake behavior are bound to
  persistent identity (`did:aw`) instead of team-local agent rows.
- Messaging routes now fail closed on signed-payload mismatches. Mail
  and chat reject requests when the outer request disagrees with the
  signed envelope for content, sender identity, recipient identity, or
  chat behavior modifiers.
- Messaging routes now fail closed on conflicting recipient selectors.
  If `to_stable_id`, `to_did`, `to_address`, `to_agent_id`, or
  `to_alias` do not resolve to the same target, the request returns 422
  instead of accepting a precedence override.
- Public address reachability uses the cleaned-up awid enum model:
  `nobody`, `org_only`, `team_members_only`, `public`.

### New features and user-visible behavior changes

- Multi-team workspaces are now the canonical CLI model. Workspaces can
  carry the new team-binding shape, legacy worktrees can be migrated in
  place, and docs/help were updated around the team-scoped workspace
  model.
- Self-hosted local bootstrap now has an implicit localhost path. A
  localhost `awid` registry reserves the `local` namespace, and `aw init`
  accepts explicit `--awid-registry` / `--aweb-url` overrides so one
  command can create the local identity, join `default:local`, and bind
  the workspace.
- Dashboard reads now expose the full team event stream via
  `GET /v1/teams/{team_id}/events/stream`, including `task.created`,
  `task.status_changed`, `task.claimed`, `task.unclaimed`,
  `message.sent`, `agent.online`, and `agent.offline`.
- Dashboard task and agent surfaces were extended with the fields needed
  by the hosted dashboard: claims route, task filtering/pagination,
  creator/assignee detail, parent task IDs, labels, blocker counts,
  updated timestamps, richer agent summaries, and consistent event
  snapshots.
- `GET /v1/conversations` is now identity-scoped under MessagingAuth,
  so human `did:key` / `did:aw` traffic shows up consistently across
  mail and chat instead of disappearing behind team-local filtering.
- Mutation event contexts now carry canonical caller `did:aw` for
  downstream billing and audit attribution.

### Fixes worth calling out

- Signed messaging behavior is now consistent across CLI, REST, SSE,
  MCP, and channel consumers. That includes wait/reply modifiers,
  stable/current DID handling, exact-message wake fetches, and
  second-precision signing timestamps in channel clients.
- Recipient binding now survives local key rotation and current-DID
  targeting, so inbox/history/pending surfaces keep stable sender and
  recipient identity labels across rotation.
- CLI chat/session resolution was hardened to fail closed on ambiguous
  alias/address collisions while still accepting equivalent rows for the
  same identity. Pending, notify, wake, formatter, and session lookup
  paths now share one identity model.
- More than 133 identity-routing and identity-labeling bugs were fixed
  across mail, chat, pending/wake handling, awid transport, and channel
  dispatch.
- Task and conversation routes were tightened to the current schema and
  auth contracts, including null-guarded task timestamps and
  identity-scoped conversation listing.

### Operator and deployment changes

- Team dashboard presence events now publish through the shared
  `team-events:{team_id}` Redis channel instead of being emitted only
  inside a single SSE consumer.
- The OSS docs were updated to describe both team-certificate auth and
  identity-only messaging auth, plus the current signed-payload and
  recipient-binding invariants.

## v1.7.0

This release note covers the user-visible changes between the last deployed
server tag, `server-v1.6.2`, and `main` at `dca0464` on 2026-04-09.

### Upgrade checklist

- Replace `aw init --server ...` with `aw init --url ...` or `AWEB_URL=...`.
- Replace `aw directory --namespace ...` with `aw directory --domain ...`.
- Replace `aw project create` with `aw id team create`.
- Replace `aw spawn accept-invite` with `aw id team accept-invite`.
- If you self-host awid, replace any `awid serve ...` invocations with
  `awid ...` or `uv run awid ...`.
- Re-run `aw init` in any worktree that still has a legacy `.aw/workspace.yaml`.
- If you query aweb tables or MCP tools directly, update `project_*` names to
  `team_*`.

### Breaking changes

- `aw init --server` was removed. Use `--url` or the `AWEB_URL` environment
  variable instead.
- `aw directory --namespace` was renamed to `--domain`. Old scripts now fail
  with Cobra's unknown-flag error until updated.
- `aw project create` was removed. Team creation is now `aw id team create`.
- `aw spawn accept-invite` was removed. Invite acceptance is now
  `aw id team accept-invite`.
- API-key coordination auth was removed. `AWEB_API_KEY` is no longer honored,
  Bearer fallback is gone, and generic coordination requests now use DIDKey
  signatures plus `X-AWID-Team-Certificate`.
- `.aw/workspace.yaml` now enforces the canonical binding shape and hard-fails
  on removed keys instead of silently scrubbing them. Removed keys include
  `server_url`, `api_key`, `did`, `stable_id`, `signing_key`, `custody`,
  `lifetime`, `project_id`, `project_slug`, `namespace_slug`, `identity_id`,
  `identity_handle`, `cloud_url`, `awid_url`, `role`, and other old
  compatibility fields. The fix is to reinitialize the worktree with
  `aw init`.
- Coordination naming is now team-scoped throughout the live surface.
  Database tables were renamed from `project_roles` and
  `project_instructions` to `team_roles` and `team_instructions`. MCP callers
  must pass `team_instructions_id` instead of `project_instructions_id`.
- `POST /v1/connect` now rejects alias collisions with HTTP 409 instead of
  silently overwriting the existing workspace row.
- `aw workspace status` no longer cleans up stale ephemeral identities
  client-side. Cleanup still happens, but it now goes through
  `DELETE /v1/workspaces/{workspace_id}` and the server owns the identity
  removal path.
- `awid serve` was removed. The awid registry CLI now uses Typer's
  single-command form, so self-hosted wrappers, Dockerfiles, and service units
  must invoke `awid --host ... --port ...` or `uv run awid ...` instead of
  `awid serve ...`.

### New features and user-visible behavior changes

- Fresh-directory onboarding was rebuilt around the team architecture model.
  `aw init` and `aw run <provider>` now support:
  - BYOD onboarding for self-hosted or custom-domain teams
  - hosted onboarding for `app.aweb.ai`, including the explicit `aw init --hosted` path
  - reconnecting from an existing `.aw/identity.yaml` plus `.aw/team-cert.pem`
- `aw connect --bootstrap-token [--address ...]` was added for the dashboard
  Add Agent bootstrap flow.
- `aw claim-human --email ...` was added for attaching an email address to a
  hosted account and unlocking dashboard/admin flows after verification.
- `aw workspace add-worktree [role]` was restored as the supported same-repo
  multi-worktree flow. It creates a sibling git worktree with its own
  ephemeral team certificate and connects it to the same team.
- `POST /v1/agents/suggest-alias-prefix` was added so alias allocation happens
  server-side and checks both live agents and workspaces.
- Dashboard reads now have a defined JWT-based auth contract via
  `X-Dashboard-Token` and `AWEB_DASHBOARD_JWT_SECRET`, including public-team
  anonymous reads and fail-closed visibility behavior on registry lookup
  errors.
- Certificate-based coordination auth is now the only supported OSS auth model
  across REST, SSE, MCP, and channel integrations, with revocation-list-aware
  validation.
- `DELETE /v1/workspaces/{workspace_id}` was added for server-owned stale
  ephemeral workspace cleanup.
- The MCP `whoami` tool was restored.

### Fixes worth calling out

- SSE and event-stream behavior were tightened so status/event streams survive
  the body-cache middleware correctly.
- Connect/reconnect behavior is stricter and safer:
  - existing `did:key` identities cannot silently reconnect under a different
    alias
  - connect no longer falls back from alias to role semantics
  - add-worktree now derives registry choice from team controller metadata
- Dashboard reads now keep the intended behavior during awid registry outages:
  anonymous public-team reads fail closed when visibility cannot be checked,
  while authenticated dashboard JWT reads continue to work.
- Garbage collection now deletes all 21 team-scoped tables in foreign-key-safe
  order. Earlier cleanup behavior was incomplete and could fail on teams with
  tasks, workspaces, or related coordination state.

### Operator and deployment changes

- `server/docker-compose.yml` now builds `awid` from the sibling repo path, so
  the compose stack requires the repo-root build context instead of a
  server-only subtree checkout.
- Removed environment variables:
  - `AWEB_API_KEY`
  - `AWEB_CUSTODY_KEY`
  - `AWEB_MANAGED_DOMAIN`
  - `AWEB_NAMESPACE_CONTROLLER_KEY`
- Added environment variable:
  - `AWEB_DASHBOARD_JWT_SECRET`
- The old awid migrate-from-aweb compatibility path was removed from the live
  awid service and schema setup.
