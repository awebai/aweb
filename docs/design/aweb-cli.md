# The clean client for the standing service (B9)

The clean client is a separate binary for the standing service. During the
build it is installed as `aweb`, beside the released `aw`; `aweb` is a working
name only. At the cut the clean client becomes `aw`, and the framework binds to
the name `aw`. It speaks only the standing contract. Until the cut, the
released `aw` stays the client of the frozen aweb.ai service and is not changed
for this one. The protocol is owned by the normative text: [ordinary member
standing](../team-auth-envelope-v2.md#ordinary-member-standing) in the team-auth
v2 envelope, and the [member standing
statements](../awid-sot.md#member-standing-statements) and [registry revocation
feed](../awid-sot.md#registry-revocation-feed) in the AWID source of truth.
Fresh cohort identities in independent clients and homes is Juan's
28 November decision, recorded on aweb-adyx.10, .11, .22 and .25. This
document owns the client: its framework contract, onboarding, messaging and
team operations.

## 1. Framework contract requirements

Goal 1: let OATS move the cohort to dashboard.aweb.ai using a predictable
executable, identity selection, readiness and recovery path.

The approved baseline is framework contract v1, the text and both vectors, at
`ab3e3052c6`, on `agents/aweb-expert-aw-contract-one-org`
(`ab3e3052c6:docs/cli-integration-contract.md`,
`ab3e3052c6:docs/vectors/cli-integration-contract-v1.json`,
`ab3e3052c6:docs/vectors/cli-integration-codes-v1.json`). Pepe's side approved that text
(release-maintainer, who holds lane:setup and lane:product). It is the
immutable input: this section applies it to the clean client, and nothing here changes
its shapes, codes or meanings. The frozen `aw` contract and its vectors stay
as they are. E6.2 (`aweb-adyk.8`) also requires a JSON version answer, wake
and custody service installation, removal and status, typed release receipts,
and recovery codes. Citations of the form `contract:N–M` are line ranges of
`docs/cli-integration-contract.md` at `ab3e3052c6`.

Protocol coordination reviews authority, signing and contract semantics. The
OATS consumer proves the exact client binding, and the pilot owner reviews the
serving path.

The reason for building it, under the rule for the new version: the UX
changed. The new framework in aweb is a new caller, and contract v1 is the
interface it was promised. The release and retirement subject checks are part
of that interface.

### 1.1 The machine-readable owner

[`standing-integration-contract-v1.json`](../vectors/standing-integration-contract-v1.json)
is the machine list of the standing edition of contract v1, and
[`standing-integration-codes-v1.json`](../vectors/standing-integration-codes-v1.json)
is its code list. The list pins the code list by digest. It is a separate
adapted edition: the frozen digest rule of the approved contract
(contract:529–540) still holds for the frozen edition. Both are derived from
the approved files:

- the executable `aw` becomes `CLIENT` in every argument array, including the
  version probe. `CLIENT` is the exact executable path the probe checked:
  `aweb` during the build, `aw` after the cut. A validator never runs a bare
  `aw` during the build, because that is the frozen client. The edition and
  executable are trusted through the framework's reviewed binding record
  (section 1.2), never through the integer marker or the basename: both
  editions may report `integration_contract: 1` and both may be named `aw`;
- the identity selector rule names the standing selector (section 1.2);
- two scenarios whose frozen authority has no standing owner become typed
  unsupported refusals, and hosted member retirement gets its own typed
  refusal entry beside the exact-retirement one (section 1.3);
- two proposed codes, `standing_owner_unavailable` and
  `identity_home_not_standing`, listed under `standing_edition_additions` in
  the code list. They are a contract change, so both sides approve them before
  they are built;
- the code list is the approved edition, with the v1 additions of contract
  section 4 merged in;
- the released-`aw` appendix (contract section 7) is not carried. It is
  evidence about `aw`'s existing consumers and gives the new client no
  requirement and no legacy path to port.

The subcommand and flag spellings stay as approved: there is no authorised
rename of the command tree, and no legacy alias.

### 1.2 Executable and identity boundary

- OATS binds each seat to the exact clean-client executable, identity home and
  trusted service and issuer configuration before any effect. It probes that
  executable with `CLIENT version --json`. The probe runs before identity
  selection, update checks or network access, and emits one JSON object.
  `version`, `commit`, `commit_repo` and `built` are strings, empty for an
  unstamped field. A stamped `built` is RFC 3339, and `commit_repo` names the
  repository where the commit resolves. The marker depends on the phase.
  Before the cut, the clean client (`aweb`) reports the integer
  `integration_contract: 1`, and only after it keeps every v1 promise. Its
  pair for qualification is the framework release built in the aweb
  repository for the standing edition: that release accepts exactly 1 and is
  bound to this executable by the binding record. From the cut the clean client reports 2 (section 1.7).
  The
  framework rejects an absent, malformed, older or newer value before any
  effect, and after an upgrade re-probes or keeps the checked executable.
  The marker says which contract a binary keeps, not which binary it is.
  Which edition and executable a seat uses is established independently, by
  the framework's reviewed binding record: the exact absolute path, the
  edition, the home, and the service and issuer. Both editions may report the
  integer 1 and both may have the basename `aw`, so neither identifies the
  selected binary. Proof: a crossed executable that reports the same marker is
  refused before use. That holds only under one condition: no caller built for
  the frozen edition is ever bound to the standing executable. The standing
  edition's tests pin its own list and code-list digests, never the frozen
  edition's. At the cut the marker changes (section 1.7).
  (contract:21–48, 65–106, 529–540.)
- Identity selection: an explicit absolute `--identity-home`, then
  `AWEB_STANDING_IDENTITY_HOME`, then `./.aweb-standing`, all through one
  resolver. Keep v1's precedence, its rule that an explicit home is absolute,
  and creation into an explicitly selected fresh recipient. Two cases are kept
  apart and each is tested. An inherited `AWEB_IDENTITY_HOME`, or a `./.aw`,
  is never read as a selector. Its presence is not silent, though. When either
  is present and neither the flag nor `AWEB_STANDING_IDENTITY_HOME` selects a
  home, every command that selects a home is refused: exit 2, `error.code`
  `identity_home_not_standing`, a message that names the ignored selector,
  and no HTTP request. That includes a create into `./.aweb-standing`. A
  frozen caller then gets a refusal it can diagnose, never another identity
  or a new one. `version` selects no home and still answers. A home that one
  of the three standing selectors chose is refused if it is populated but has
  no valid standing marker (`standing-home.json`), as an `aw` home with `aw`'s
  file names has none. A valid marker still leaves the link and layout checks
  in force: a linked, mixed or partial home is refused too. Section 3.1's
  recovery cases are not refused. An absent or empty directory, or one
  holding only the exact regular staging files a kill left before the marker,
  stays a fresh home for an explicit create. A marked home holding only its
  create record or its durable key is a recognised attempt that resumes. Any
  other partial or mixed home is refused. The refusal
  is exit 2, `error.code` `identity_home_not_standing`, with no HTTP
  request. Prove the home actually resolved in each case. The clean client
  has its own config, homes, keys, receipts and trust pins, and refuses `aw`
  homes reached through defaults, flags, environment or indirect paths. A
  failure never changes binary, home, issuer, team or protocol. Service and
  registry inputs are scoped and verified, so a legacy default, a locator
  supplied in a response, or an inherited environment cannot send a standing
  identity to the frozen service. Calls use argument arrays; invite and
  registration secrets go on stdin where the contract says so; a flag's value
  may follow it or be joined to it with `=`. (contract:65–86, 140–151;
  `awid-sot.md`:1182–1183, 1212–1216 at `453771f6b1`; the 28 November
  decision on aweb-adyx.11.)
- The interface is typed stdout and exit status. Success emits one JSON
  document, except v1's exit-only wake registration commands. Exit 0 is
  success, 1 failure, 2 usage error or refusal. A nonzero exit can follow a
  partial write or a retained result. Keep the specified error envelope and the
  command-specific result instead of printing a second document. The framework
  tells apart a process that could not start, its own timeout, malformed
  stdout, a typed error and a retained result. It branches on documented
  fields and codes, with generic handling for unknown ones. Help, stderr, prose
  `next_step` and private home files are outside the interface.
  Machine calls select `--json`; without it, errors are readable messages on
  stderr, retaining the same exit status. The JSON envelope and any retained
  command result keep their exact machine form. Human admission success leads
  with one short line naming the person or agent and team, then the one next
  command to copy, with metadata after it (coordinator `01fe55cf`).
  (contract:88–151, 503–527.)

### 1.3 The v1 surface to carry

The inventory is the 42 command scenarios, the version probe and the promised
fields of the machine list, with the code list and its v1 additions. Map every
scenario to a real clean-client invocation, or to an explicit contract disposition
that the protocol owner approves. The new executable and the standing home and
authority are deliberate adaptations. A scenario not yet implemented blocks the
v1 claim. A runtime refusal fulfils a scenario only where that refusal is itself
specified. (contract:153–540.)

| Family | Requirement |
| --- | --- |
| Home facts (§3.2) | Carry recorded identity and team status, whoami, doctor and check. Recorded answers describe the selected local evidence and do not establish current standing. Keep the partial-initialization fields and check's result-plus-exit behaviour. |
| Admission (§3.3) | Carry invite mint, inspect and accept, join-from, connect and the addressed identity through their standing owners, keeping addressed registration and membership independently authorised. Keep issuer and recipient selections separate. Bind the approved creator chain, member key and exact team, and keep the original attempt where a retry is specified. The frozen setup-key global resident (`init_global_resident`) and hosted `--new-account` (`init_new_account`) are typed unsupported refusals: before any network request or file write, exit 2 with `error.code` `standing_owner_unavailable` and no success answer. Their v1 shapes are kept under `when_supported`, which applies only once the pilot supplies a reviewed standing owner and the edition is amended. Device approval is not the standing admission effect. |
| Team control (§§3.4, 3.6) | Carry controller create, the verified server record read and write, registration and invite, the member list, the display roster and the responsibility read. The roster is display data: it confers no membership and needs no role field. `who` supports the specified `no_human` outcome. |
| Grants and custody (§3.5) | Carry the scoped resident grant mint, show, list and revoke, and custody status. Keep the exact subject and team checks and the structured unavailable result, with its exit rule. A grant does not acquire its resident's authority or key. |
| Mail (§3.7) | Carry send with an explicit selected membership, exact message and conversation reads, bounded thread pages and a non-mutating unread count. Keep the verification fields, cursor semantics and recipient binding. Chat adds no v1 promise; it uses the same standing client boundary. |
| Wake delivery (§3.8) | Carry typed status and per-home readiness. A non-ready verdict is data with exit 0. Register and deregister stay idempotent and exit-only. Keep a saved registration, a live service and a usable delivery binding distinct. |
| Release (§3.9) | Carry the separate grant-revoke and exact member-retirement commands and their receipts. An unsupported authority or binding refuses with the contract's typed reason. On a hosted team, retirement is its own entry, `retire_member_hosted_refused`: refused before any effect with exit 2, `error.code` `certificate_binding_unavailable` and a `release` whose outcome is `refused`, until its exact target and receipt are proved. `retire_member`, the exact retirement, keeps its promise for a team whose controller key this machine holds. |

### 1.4 E6.2 acceptance

1. **Version.** The offline exact-executable probe of section 1.2. Check
   unstamped and stamped builds, with a negative control for JSON null. The
   full-contract advertisement has its own acceptance test.
2. **Wake and custody service lifecycle.** Explicit install, remove and status
   for both services, against the real per-user launchd and systemd managers on
   the supported platforms. They manage the selected standing user's service
   and its configuration, and are separate from registering a wake home,
   probing readiness or revoking a resident grant. Prove the selected managed
   unit, a repeated install, status after a manager restart, removal and a
   repeated removal, refusal for a wrong user or an unavailable manager, and
   that other services and identities are untouched. A saved file alone never
   shows success. Approved v1 section 5 places service installation outside
   v1, so the lifecycle is a separately versioned E6.2 surface with its own
   probe and vectors, and a framework consumer relies on it only once that
   surface is pinned. B9 owns the launchd and systemd fixtures, with the gate
   owners. (contract:336–342, 386–407, 503–527,
   755–781.)
3. **Typed release.** One `release` object: effect, team, subject, exact
   target, outcome, code and a human next step. Grant revoke binds the
   requested UUID, the team and the selected resident, with `--expect-subject`
   when supplied. A lost reply is confirmed only by an exact read-back with the
   original `revoked_at`. Member retirement binds the workspace and the
   expected certificate, and confirms only after both effects and the alias
   release are proved. Keep the receipt and home for pending or unknown;
   ordinary workspace deletion is no recovery substitute. Prove a mismatched
   subject or certificate, ambiguous and lost replies, concurrent and resumed
   cleanup, and valid neighbours. Port the grant-receipt assertions and real
   fixture of `d89f2c5e0e` to the standing runtime where they apply.
   (contract:409–465, 858–896.)
4. **Recovery codes.** Pin the v1 code edition with the additions of contract
   section 4. Keep CLI codes, service-owned open codes, invite and wake codes
   and team classifications distinct. Cover the cases OATS branches on: alias
   and username conflicts, an invitation not created or a signature pending, a
   missing controller or server record, a wrong scope or target, an unknown
   revoke or retirement, and not-found or forbidden reads. A retry keeps the
   exact arguments, identity, target and routing. A missing local certificate
   after a failed accept is unresolved remotely. A stored partial success
   resumes only under its exact recorded binding. (contract:107–151, 246–282,
   447–501.)

### 1.5 Proof and scale

Use the real built clean client and the pinned OATS release, with the matching
pilot, server and registry. Check success, typed-refusal and retained-result
shapes against every mapped v1 vector, including nested types, enumerations,
absent required fields and wrong nested values. Prove that the framework stops
before any effect for a released, missing or malformed version marker and for
an unaccepted higher version, and that the accepted executable runs the
normal cohort journey. Use isolated real service managers for the service
lifecycle. Frozen-side controls use released `aw` with its own service and
home fixtures. Advertise v1 only after every approved scenario is qualified.
(contract:529–540; the 28 November decision on aweb-adyx.11.)

Record HTTP calls and database and registry work per command. Version makes no
remote call; offline home checks touch only the selected home; manager
operations address the named per-user service. A point operation does keyed
work per request. A message page grows with its bounded page size, and member
enumeration grows with the selected team's result. The roster must not gain a
whole-organisation scan, per-member network verification or a silently
truncated result. Validate the selected-team roster cost with evidence, and
take any pagination it needs to protocol coordination as a contract decision.
The 1M harness is used only to answer a measured question.

### 1.6 Who decides what remains

Protocol coordination settled the selector, the dispositions and the
separately versioned service lifecycle (4e9b93bf). What remains before the
clean client advertises its marker (1 before the cut, 2 from the cut):

- the consumer's approval of this standing edition: oats-integration-coordinator
  takes the exact executable and these vectors to Pepe's OATS consumer;
- the serving journey, owned by the pilot;
- every mapped scenario qualified from real runs (section 1.5).
- approval of the two proposed codes by both sides;
- the agent-state input and the service lifecycle surface below. Neither is
  inferred from a version probe that is unstamped or carries no marker.

The offline version milestone goes ahead through its own review.

Open inputs from Pepe's side, recorded at approval:

- With status publishing gone, the MVP's one agent state (working, idle, needs
  you, stopped, lost, failed) has no source. It is open on Pepe's tracker; the
  spec owner decides whether the clean client supplies it.
- The framework release made for the clean client drops the health publisher, so that
  frozen health advice is not given against the new client.

### 1.7 The cut

At the cut, the clean client takes the name `aw`. A released OATS provider
(`oats-aweb` v1.49.2 and older) calls `aw` with `AWEB_IDENTITY_HOME` and
`./.aw`, so the cut has three rules:

1. **Which hosts.** A host gets the clean client under the name `aw` only once
   it runs the framework code from the aweb repository, which binds the
   standing edition. A host still running a released `oats-aweb` provider
   keeps the released `aw` until then. `oats-aweb` itself is not changed.
2. **The selectors stay.** After the cut, the clean client still selects
   through `--identity-home`, `AWEB_STANDING_IDENTITY_HOME` and
   `./.aweb-standing`. `AWEB_IDENTITY_HOME` and `./.aw` are never reused as
   selectors. A frozen caller that reaches the clean client gets section 1.2's
   typed refusal, before any request.
3. **How `aw` is replaced.** The released `aw`'s update check never offers the
   clean client. The clean client is published in its own release line, and
   the operator installs it as `aw` explicitly, as a step of the host's move
   to the framework code. Nothing replaces `aw` under a frozen caller.

**The marker at the cut.** When only the standing edition is left, the clean
client reports `integration_contract: 2`, and the framework release built for
it accepts exactly 2. At a probe of the clean `aw`:

- the framework gets 2 and proceeds;
- a released provider gets the same 2, accepts only 1, and refuses before any
  effect.

The framework's reviewed binding of the exact absolute executable still decides
which binary is probed. This change of marker is part of the standing edition's
approval by both sides.

## 2. What the cohort needs beyond v1

Goal 1: the cohort works daily on the pilot through an exact, reviewed binding
to the standing client. Work item `aweb-adyx.25` ("E6 for the cohort").

Contract v1 lists what the framework may rely on today. The cohort's daily
work also needs the wake service, resident custody and grants, the roster and
team effects, identity for spawned seats and harvesters, verified delivered
events, script-facing JSON and agent control. The framework code, the wake
broker and the channel plugin are built in the aweb repository, by our side.
The converted path depends on no `oats-aweb` change. Every command, field, shape or admission rule this
section adds beyond v1 is a contract change: protocol coordination reviews it,
and both the producer and the consumer (Pepe's side, through
oats-integration-coordinator) agree it before it is built. The wake and
custody manager lifecycle stays the separately versioned E6.2 surface of
section 1.4. The pilot owns the real server journey, and the gate owners
coordinate the platform fixtures. E6's build starts once B9 answers its first
contract commands against a real pilot server.

Sources. The provider jobs come from oats-integration-coordinator's
framework-contract-inventory.md, 260 rows (56 configuration, 48 manifest and
package, 23 environment, 92 answers and commands, 41 persisted and host
state; install read it at sha256 `f729cd5d…`, and it was revised on
2026-11-29, now `97e2be22…`). The inventory describes the framework merge as a
whole. Its command-tree rows assume `aw fleet …`, which no longer applies: the
framework's own command names are decided on the framework side. Here it is
used only for what the framework needs from the client. The OATS desktop API,
setup files, kernel feature flags, provider hooks and private home layouts
stay with their owners. A pilot seat's two-day command log (194 mail replies,
170 sends of which 88 continue a conversation and two use a global address,
four roster reads, 20 spawns of which ten are previews, and task commands
including seven JSON task lists) is an independent usage check. It records
invocations, not successes, and one local seat does not witness permanent
custody, chat, channel readiness or an app dispatch. Mail reply and
continuation, and the task commands, are B9 user journeys (`.11.2`, `.11.4`),
not framework vectors.

### 2.1 Two clients and two homes per seat

Each cohort seat has a standing binding (the clean client, a fresh
awebai.org home, exact service and issuer pins) and a frozen binding (the
released `aw`, the seat's existing frozen home and its trusted routes). The
standing binding serves the new service. The frozen binding reaches
customers, the hosted product, Pepe's side and aweb.ai identities that stay
there. The operator chooses the binding explicitly for each operation
(the 28 November decision on aweb-adyx.10 and .11).

- The framework passes every consumer that needs it the exact absolute
  executable and home, the contract family, the selected team where it
  applies, the trusted service and issuer coordinates, and the delivery
  selection, in a reviewed, versioned form. Its argument array and binding
  schema are documented before any claim about interoperability.
- The binding record, not the version marker, identifies the executable and
  its edition (section 1.2); a crossed executable with an equal marker is
  exercised and refused before use.
- Standing calls use the standing resolver (section 1.2). Legacy environment
  and home values never select the standing identity. The standing handshake
  applies only to the standing executable.
- After a failure, the opposite client, home, team or issuer is never
  substituted. A frozen read or message uses its own service, with the
  contacts that stay there, and there is no bridge between the registries.
- Proof: separate sessions on one seat, with every handoff inspected (the
  host broker, the channel plugin, the framework, the apps, and a configured
  hosted MCP). For each path, record the client or transport, the home or
  hosted principal, and the issuer it uses. A hosted connector proves its own
  reviewed service and custody lane: a CLI binding does not show that it
  moved. A crossed binding (a home, client or issuer of one lane used with the
  other) stops before any remote request, in either direction, not only before
  a write: a credential-bearing read sent to the wrong service is already the
  failure. For the released client, the refusal is proved at the framework's
  binding, before that executable is invoked; for the clean client, by
  section 1.2's no-HTTP control. The valid standing and frozen neighbours keep
  working, recovery is explicit, and the hosted MCP evidence stays
  independent (the 28 November decision on aweb-adyx.11). Subprocesses keep the
  same explicit binding, and a failure or reconnect cannot switch lanes or
  register a second delivery owner.

### 2.2 The provider's jobs: keep, move or drop

"Keep" is a typed primitive of the clean client. "Move" goes to the framework
in the aweb repository. "Drop" is not carried. The rows cover the provider's
15 jobs (inventory row b19) and the operational paths the contract never
named. Inventory row ids are given for each.

| Job (inventory rows) | Disposition |
| --- | --- |
| Setup, connect, binding normalise, bind and check (b19; a24–a26, c14–c15, c20, d33–d34, d37–d38) | **Move** orchestration, selection and presentation. **Keep** typed primitives for the exact executable, home and verified service binding, recorded facts, joining and workspace connection. Pass an argument array and an explicit standing home, scrub frozen credentials and locators, and test inherited environment in harnesses, subprocesses and installed units. c14 and c20 assume `AWEB_IDENTITY_HOME` (including bb and project environments) and are reconciled with the standing selector by oats-integration-coordinator. Frozen homes stay with their recorded client until the authorised conversion. A recorded read the framework needs gets a reviewed interface; the framework never reads private client home files. |
| Version probe (b19, b31, d37, d91) | **Keep** one offline probe of the exact executable, reporting the integer edition only once every promise holds. **Drop** the `aw` version floor, help parsing and every fallback or implicit client switch for migrated seats. The framework's start refusal (d91) is separate from the framework's own version answer (d51). |
| Roster and teams (b19; c11, d17, d21–d22, d26–d27, d45, e14–e15) | **Keep** the selected team's membership evidence, workspace presence, and bounded or explicitly incomplete roster results. **Move** labels, eligibility, joined-team presentation and the merging of source completeness. Team configuration, joined memberships and live presence are separate facts. Keep the joined identity homes that d45's consumers read, as oats-integration-coordinator confirms. Identity authority is never inferred from an alias, presence or a cached framework field. |
| Invite, join and leave (b19; a37, a46, d18–d19, d38, d46) | **Keep** typed effects with the authorised issuer or target membership, the exact recipient home and the selected team. **Move** default and eligibility policy, multi-team fan-out, action arrays and recovery orchestration. The exact standing leave effect and its receipt are confirmed; a revocation is never inferred from a local removal. Provider and kernel refusals keep separate owners where they are consumed, including d46's collisions. |
| Resident custody and grants (b19; a27–a36, d37–d38, e13–e14) | **Keep** the resident custody runtime for its own key, and per-team scoped grant mint, renewal or replacement where needed, status and readiness, and revoke with the exact release receipt. The worker seat gets only its scoped grant, never the resident key. Expired, revoked, wrong-team and unavailable custody are typed outcomes. **Move** the choice of grant for a permanent seat, renewal scheduling, and launch and retire orchestration. Manager install, remove and status stay in the E6.2 surface. |
| Wake (b19; a22–a23, d31, d37, e35) | **Keep** the wake service itself, its versioned result and readiness, and registration and deregistration under the exact home and client. Keep restart recovery, bounded stream catch-up, duplicate handling, and one delivery owner per receive binding. **Move** the installed unit's binding, the launch selection and the Claude approved and development channel modes to the framework and our channel integration, with confirmation and readiness evidence where needed. Keep the opaque `awebDevelopmentChannel` where the launch-prompt consumer decodes it. Manager placement and the foreground runtime entry point are separate contracts. |
| Joined-team polling and broker readiness (d37, d17, d45) | **Keep** an explicit receive mode per joined home, including Claude joined homes that are polled on purpose and broker receive where enabled. **Move** task-boundary polling and the briefing to the owner of deployment delivery selection. Poll only the selected joined team's home. A silent broker failure never looks like admitted native receive; incomplete or degraded evidence stays typed. |
| Mail (b19, d16, d38) | **Keep** verified delivery and the explicit message and conversation read, send and ack the cohort uses, with documented script-facing JSON and grant refusals. **Move** the framework's mail view and its `mailApi` answer to the framework adapter owner; the keys the Desktop checks stay as fixtures on that boundary. Chat belongs to the B9 mail and chat slice (`.11.2`), under the same exact binding. |
| Spawn identity for seats and harvesters (a25–a27, a37, a46, c12, d28–d29, e14–e16) | **Keep** a valid fresh chained identity, and the exact invite, creator, key, certificate and workspace result, for an ordinary spawn and a harvester spawn (B10). **Move** plan, execution, automation provenance, display attribution and the selected join source. No parent private key enters the child, and there is no fallback to a chainless spawn. Failure and cancel recovery are proved from the owners' receipts before a harness is launched. |
| Retired leftovers on the roster (b23, e11, e13, e20, and the provider's roster source) | **Keep** typed exact release and retirement, and evidence-backed cleanup status. **Move** the display of retired leftovers and their recovery routing, bound to team, certificate and authorised origin. Keep the active-workspace conflict and incomplete-source evidence. **Drop** the use of stored command text and any automatic revoke on a roster read. Old provider records are converted by the approved conversion owner, keeping their receipts. |
| Health and status publishing (b19; a38–a40, d36–d38, e36–e37) | **Drop** the frozen status publisher, its scheduled and managed launch, and the framework release's dependency on it. Its old job is converted or disabled by the framework conversion. No support shim, and an old publisher success is never readiness. Wake and custody health checks stay their own inputs. |
| Briefing, skills and tasks (b20, e24, d87–d89; b27–b28, b47, c11, d45) | **Move** the TASK.md messaging brief and the `/oats-aweb` and `/aweb-messaging` skills to the reviewed argument arrays and receive and recovery behaviour before C7. The optional Tasks capability is Juan's, outside E6's required framework handoff: the converted path carries no tasks package, slot or joined-home binding. The task and install commands are user and agent commands under `.11.4`, proved end to end with the cohort, with no new framework vector. |

Provider source checked beyond the inventory, at oats-aweb `0e1b1bb6`:
`lib/wake-service.mjs`:84–131 and 319–360 (the host unit and runtime),
`lib/binding-wire.mjs`:365–415 (native receive, intentional polling and the
Claude mode evidence), `bin/oats-aweb.mjs`:2471–2526 (exact certificate
matching, conflicts and the projection of retired leftovers). The current CLI
references, on one-organisation `e2d7b189ad`, are `cli/go/cmd/aw/wake.go`:65–90
and `custody.go`:31–59. The behaviour and the authorised scope are taken from
them, and the clean client is checked independently.

### 2.3 Delivered events and agent control

- **Delivered events.** The shipped provider reads no `trust_status`,
  `verified` or responsibility field itself; the channel plugin and the pi
  extension, separate packages that our side now owns, present them, and the
  provider reads only `verification_status` from `mail show` (appendix A.5).
  A verified wake carries the bounded event with its
  identifiers, sender and context, and the documented `trust_status`,
  `verified` and responsibility result. Unavailable responsibility evidence and
  withheld or unverified content are handled explicitly. The vector states the
  raw and displayed types: channel-core emits string metadata and JSON-encodes
  the responsibility result for its transport, and other adapters may project
  it into typed event JSON. No success path parses prose, and unverified
  content is never silently promoted. Proof: a host wake and a channel
  consumer, each with a real signed message, a wrong sender and unavailable
  evidence, and no duplicate dispatch. Mail is marked read only as the approved
  delivery and grant authority allow. (`channel-core/src/message_presentation.ts`:28–73,
  `cli/go/cmd/aw/wake.go`:65–82, `docs/receiving-events.md` at `e2d7b189ad`.)
- **Agent control.** Pause, resume and interrupt stay server actions (the
  E1.2 page keeps them). The shipped provider sends none of them: it only
  marks, with `controls: true` in the wake registration document, which
  identity receives control events (appendix A.1). The requirement is new for
  the cohort, not a port. The caller is authorised for the exact target team
  and agent. The scoped signal's accepted and result fields are kept, and a
  queued signal is distinct from its delivery and effect. Standing
  authorisation, retry scope and event handling are reviewed as one journey.
  Proof: each action permitted with an observable result, and a wrong team or
  invalid target refused with no signal sent. These are separate from the
  framework's local process and session commands. (`cli/go/awid/control.go`:9–49,
  `server/src/aweb/routes/agents.py`:1266–1303, `server/src/aweb/routes/events.py`:493
  and 622 at `e2d7b189ad`.)
- **Script-facing JSON.** The clean client owns a versioned machine list for
  every answer a script consumes. Each consumer read maps to a field, type,
  exit and executable fixture. The framework's own envelope (d50) and its
  version and reader protocols (d51, d53, d57) stay separate producer and
  consumer contracts, with their exact-key decoders. Their envelopes are not
  imported into the client, and no field is added without review. Unknown or
  unavailable is never the same as an empty result.

### 2.4 Command spellings against the released `aw`

This is the list Pepe's side reads: where the clean client differs from the
released `aw` during the build. The framework binds to the name `aw` after the
cut.

| Surface | Released `aw` | Clean client | Status |
| --- | --- | --- | --- |
| Executable | `aw` | `aweb` during the build; `aw` after the cut | decided (aweb 152f0afe) |
| The 42 approved v1 scenarios (43 entries in the standing list, with the hosted-retirement refusal) | as approved at `ab3e3052c6` | the same subcommands and flags | decided: no rename and no alias |
| Identity selector | `--identity-home`, `AWEB_IDENTITY_HOME`, `./.aw` | `--identity-home`, `AWEB_STANDING_IDENTITY_HOME`, `./.aweb-standing`; an ignored frozen selector is refused with `identity_home_not_standing` | reviewed (4e9b93bf); refusal proposed (section 1.2) |
| Agent instruction files | `init` and `workspace connect` may write `AGENTS.md` and `CLAUDE.md`; `--do-not-touch-agents-md` turns that off | write neither file; the flag is not carried; the framework writes agent instructions | accepted (release-maintainer 8fd7b582) |
| Global resident by setup key, hosted new account | `init --global`, `init --new-account` | typed refusal `standing_owner_unavailable` | reviewed; code proposed |
| Foreground wake service | `aw wake run` | `wake run`, with `--max-streams` and `--oats-bin`; `--coalesce` and `--rate-limit` dropped | implemented (`5c9e19814d`, install ACK `de05b415`); its unit is proposed (section 2.8) |
| Wake pause, resume, register flags, guarded deregister, store selection | `aw wake pause\|resume`, register's flag form, `deregister --require-managed-stop --expect-registration`, `AW_WAKE_STATE_DIR` | the same spellings; `AWEB_STANDING_WAKE_STATE_DIR`, default `~/.config/aweb-standing/wake` | proposed (section 2.7) |
| Resident custody service | `aw custody serve` | pending | needs review |
| Wake and custody manager lifecycle | provider-installed units | separately versioned E6.2 surface | reviewed as a separate surface; spellings pending |
| Agent control | `aw control pause\|resume\|interrupt --agent A` (the provider sends none) | pending | needs review |
| Roster, team and receive calls beyond v1 (the registration document, the extra wake status keys, `heartbeat`, frozen `team list` and `team invite`) | the provider's current calls (appendix A) | pending | needs review |
| Key-on-machine team admission: `id team add-member`, `install-cert`, `fetch-cert` (.11.3) | `install-cert --registry` and `fetch-cert --registry`, falling back to `AWID_REGISTRY_URL` and discovery; `add-member --lifetime`; after an install, the E2E key is ensured and its assertion published; installs also take `team-certificate-install.lock` | the same subcommands, and `fetch-cert --force` with the same checks on the replacement. Differences: install and fetch use the home's recorded pin only (section 1.2: no inherited or discovered locator selects a standing registry); `--lifetime`, `aw`'s deprecated scope alias, is not carried; the E2E key is set up and published by its owner (section 3.1, `encryption.yaml`); installs write under the standing home's lock, which serializes every writer (section 3.1), so `aw`'s install lock file is not created | decided |
| Own retirement: `workspace delete` (.11.3) | `aw workspace delete ALIAS_OR_ID` retires a local member that holds its team key, and otherwise deletes the workspace only, or refuses through an external home | `workspace delete WORKSPACE_ID --retire-member --expect-certificate CERT` only. Differences: no plain delete or leave, since only the exact retirement is in v1 (section 1.3, appendix A.3); the member, workspace and certificate are checked on the same reading that signs the delete; without the team's current key it refuses `controller_key_missing` rather than falling back to a plain delete; a hosted team refuses `certificate_binding_unavailable` before any effect; refusals and an unconfirmed cleanup report `{error, release}` | decided |
| Namespace controller and addressed create: `id namespace prepare-controller`, `id create --name --domain` | the controller key under `~/.awid/controllers/`; the registry from `--registry`, `AWID_REGISTRY_URL` or the default; `id create` makes a controller when there is none, prompts for DNS only when it just made one, and takes `--skip-dns-verify`, `--human-parent`, `--root-parent` and `--org` | the controller in the home's `controllers/`. Differences: the pin comes from the home's identity, else from the controller's recorded metadata, else from `--registry`, which is then required and never from the environment (section 1.2); `id create` uses only a controller already set up, as the contract's authority text says ("namespace D's controller, already set up on this machine"); the namespace's `_awid` record is always checked to name the controller and the pin before any registry request. Flags not carried, each with its reason: `--human-parent` and `--root-parent`, because the ID-tree chain is B10's import; `--org`, because hosted creation is the pilot's, not the client's; `--skip-dns-verify`, because the client always proves the pin by DNS (section 1.2) | decided |
| Namespace registration alone: `id namespace register --domain D` (.11.1.1) | none as its own command: `aw` registers a namespace only inside `id create` and `id team create` | registers D at the pin of the controller this home already holds, through the same namespace registration `id create` and `id team create` perform first, after the same checks: the controller in the home's `controllers/`, its pin (with `--registry` accepted only for that origin), and the `_awid` record naming both, before any registry request. It creates no identity, address or team, and writes nothing in the home, so the namespace root can enrol the organisation's first person before any team exists. It needs an explicit `--identity-home`. Answer: `{status, domain, controller_did, registry_url}`, `status` `registered`, or `existing` when the registry already records this controller; a namespace the registry records for another controller is refused, and a missing controller is refused `controller_key_missing` | needs review |
| Team create: `id team create --name N --namespace D` (.11.3) | `aw id team create --namespace D`, with the controller key under `~/.awid/controllers/` and the team key written to `~/.awid/team-keys/`; the registry from `--registry`, `AWID_REGISTRY_URL` or the default; `--display-name`, `--hosted`, `--team`, `--org`, `--request-id` and `--show-token` select hosted or sibling creation | the namespace controller in the selected home's `controllers/`, refused `controller_key_missing` when absent; the pin as for `id create` (identity, else controller metadata, else a required `--registry`); the namespace's `_awid` record checked to name the controller and the pin before any registry request; the namespace registered through `id create`'s owner when absent; the team key saved exclusively in the home's `team-keys/` before the registry pins it, so the same command completes an interrupted create, and a key an earlier run set aside is restored only when the registry pins exactly that key; the controller and pin rechecked under the home lock at each local write after a registry request; the team created through the standing registry's `create_team`, which signs `{name, team_did_key}`. Answer: `{status: "created", team_id, team_did_key, team_key_path, registry_url}`. A 409 is success only when the read-back shows this run's key; otherwise the refusal keeps its code and adds the classification `team_name_taken` (the key this run saved is removed) or `team_name_unconfirmed` (it is set aside). Flags not carried, each with its reason: `--display-name`, since the contract's argv has none; `--hosted`, `--team`, `--org`, `--request-id` and `--show-token`, because hosted and sibling creation are the pilot's, not the client's | needs review |
| Team service binding: `id team register`, `set-server`, `show-server` (.11.3) | `aw id team register --service URL --team T`, which discovers the registration endpoint from the service and signs the URL it finds, with `--registry`, `--dry-run` and `--timestamp`; `aw id team set-server --team N --namespace D --url URL` and `show-server --team N --namespace D`, with `--registry`; the team key from `~/.awid/team-keys/`; the registry from `--registry`, `AWID_REGISTRY_URL`, discovery or the default | the contract's argv (team_register, team_set_server, team_show_server): `id team register --service BASE --team T`, T the canonical team id; `id team set-server --team N --namespace D --url BASE`; `id team show-server --team N --namespace D`. `--team` is the root selector. Register and set-server run in the team controller's home, the one whose `id team create` holds the team key and the namespace controller's pin, chosen as for team create and checked against the namespace's `_awid` record before any registry request. They sign only with the team key this home holds, refused `team_key_missing` when it holds none and refused unless the registry pins exactly that key; a private team's refusal of the read that key signs is that refusal. `--service` is the service's API base with its mount, as set-server's `--url` and `workspace connect --service` name it: `https://host/api` for a service mounted under `/api`, `https://host` for one served at its origin's root as `aweb serve` serves it. Register signs aw's canonical `team_service_register` payload `{operation, awid_team_id, service_url, dry_run: false, timestamp}` with `service_url` that base's origin (no path), as the service compares it to its own origin, and posts it to the base's `/v1/teams/service-register`. Answer: `{status, awid_team_id, service_url, dry_run, timestamp, controller_did}` and the service's `next_steps` when it gives them: `status` is the service's outcome, every other field is the signed request's, and `controller_did` is the registry-pinned key that signed, never a key the service names. A refusal keeps the service's open code in `error.code` and `error.reason`, such as `service_url_mismatch`. Set-server publishes the `aweb.team-server/1` record naming BASE, the service's API base with its mount, which is the one base `workspace connect --service` accepts; it then reads the record back and verifies it as connect does. Answer: `{status: "published", team_id, server_url, audience, issued_at, team_did_key, registry_url}`; a record that is not newer is refused, naming `not_newer`. Show-server needs no selector or authority: it reads the registry the home records for the team (its membership's pin, else the pin of the namespace controller it holds), checked against the `_awid` record as connect checks it, and with no recorded pin the registry that record names, refused when it names none. It verifies the record as connect does, reading the team's current key with the home's own keys, so a private team's record is verified only from a home holding a member or team key. Answer as set-server's, `status: "verified"`; no record is classified `team_server_record_missing`. Not carried, each with its reason: register's service discovery, since a discovered locator never selects what the home signs (section 1.2); `--registry`, `--dry-run` and `--timestamp`, since the contract's argv has none; `AWID_REGISTRY_URL`, discovery and the default registry (section 1.2) | needs review |
| Typed delivered-event read | none | none: the existing presentation vector is adopted | proposed (section 2.7) |
| Channel on stdio, for an integration that is not an MCP host (the Hermes platform) | none: the Hermes platform drives `aw events stream`, `mail show`, `chat history`, `mail ack` and `chat read` itself | hidden `channel stdio`: channel-core's channel loop, embedded and run with node as `aw` embeds its wake runner, for the selected standing home; each awakening is one JSON line on stdout, and its stores are under `~/.config/aweb-standing`. The integration acks mail itself with `mail ack` once it has handled the message; chat is marked read on presentation | decided (coordinator 13c446bc; ack 6767d6aa) |
| Mail send to an alias the selected team lacks | without an explicit `--team`, after the alias is confirmed absent from the selected team, may search the home's other workspace memberships, and switches team only for a unique match (`cli/go/cmd/aw/helpers.go`:504–593) | resolves a bare alias within the selected team. A failed lookup never switches teams (section 1.2): an alias miss that fell through to another team would change the team on failure, and a failure never changes binary, home, issuer, team or protocol (:131–132) | accepted (Antares 2e235508) |
| Hidden mail flags `--legacy-plaintext` and `--new-conversation` | hidden: `--legacy-plaintext` is a deprecated alias for `--plaintext` on send and reply, and `--new-conversation` is accepted for compatibility with released OATS providers (`cli/go/cmd/aw/mail.go`:1056–1059, 1073–1074) | not carried. Released providers keep calling the frozen `aw` (:260–277); the framework on aweb is new, and the framework's argument array passes neither (`docs/vectors/standing-integration-contract-v1.json`:1978–1993) | accepted (Antares 2e235508) |
| Identity-only send from a home with no team | signs as the identity alone, at the configured service (`cli/go/cmd/aw/mail_sender_selection.go`:19–58; `cli/go/cmd/aw/mail.go`:73–85 and `cli/go/cmd/aw/helpers.go`:401–415) | Identity-only send from a home with no team: not carried. A standing home's service is its team's signed server record (awid-sot.md:993-1011; section 1.2); a home with no team has none. | decided (Antares 9d214c32) |
| Grant mint's apps | binds the app installations the resident approved for the team, or those `--app-tool` names, and takes `--bundle` (`cli/go/cmd/aw/id_grant.go`:341–493; `cli/go/cmd/aw/app_approvals.go`:194) | `--scope` only, as the contract's argv names it. Mint binds every signed agent tool of each app the resident approved for the team's current installation, as `aw`'s default selection does (`cli/go/cmd/aw/app_approvals.go`:194–265). The approvals are read under the home's lock. Each app is then checked against the team's live installation with no lock held. The grant's snapshot, `grants/<grant-id>/app-tools.json` (section 3.1), is written after the mint and before the seat, under the lock and only while the approvals it records are unchanged. A failed write revokes the grant. An app left out is in `skipped_apps` with its code and recovery command. `--app-tool` and `--bundle` are not carried: no caller (oats-aweb `bin/oats-aweb.mjs`:612), and either is refused as an unknown flag. `--custody-socket auto` arrives with the custody service | decided (Antares 03852ba1, a5514eeb); the binding proposed (aweb-adyx.11.4 head 1) |
| Manifest app install and list (.11.4) | `aw plugin install <source> [--grant-scope S]` fetches the manifest from the app's served origin, registers the team's installation and records the resident's approval of it; `aw plugin list` reads them back (`cli/go/cmd/aw/plugin.go`:175–209, 606–773; `cli/go/cmd/aw/app_events.go`:20–131) | `aweb plugin install <origin> [--grant-scope S]` and `aweb plugin list`, the same subcommands, flags and JSON, from a resident standing home. The manifest, provenance and approval live in that home (section 3.1). A grant seat is refused with `app_management_denied`, and a damaged catalog is refused before any fetch. The update, remove, approval and reserved-name subcommands arrive in heads 2 and 3 | proposed (aweb-adyx.11.4 head 1) |
| `plugin install --dev-origin` | rewrites the manifest's origin to a self-hosted or development base and skips the origin self-consistency check; refused for a resident install with `origin_verification_required` (`cli/go/cmd/aw/plugin.go`:150, 739) | not carried. Every standing install is a resident install, which `aw` already refuses it for | decided (Antares d796a5ab) |
| Executable plugins | `aw plugin install <path or URL>` of a non-manifest source installs an executable `aw-<name>`, with the provenance flags `--app-id`, `--manifest-version`, `--app-version` and `--origin`; remove and update act on it too (`cli/go/cmd/aw/plugin.go`:146–149, 203–251, 269, 327) | not carried: a non-manifest source is refused with `executable_plugin_refused`, and the provenance flags are not carried. No caller. aweb counted on 2026-11-30 (aweb 70468109, the five points of 04e14d7d): (1) no executable plugin in any plugin directory on antares, altair, merak or the coordinator's machine, which hold manifest apps only (folio, library); (2) appendix A has no `plugin` call; (3) the pilot's install path (aweb-adyx.23) installs Tasks by manifest from a resident; (4) every documented install is a manifest install from a resident home (`docs/naapp-access.md`:7, :20; `docs/app-events.md`:62; `docs/app-installation-api.md`:94, :106, :254), and the provenance flags appear in no doc but the command reference; (5) see the host-only row | decided: no caller (aweb 70468109) |
| Host-only install | `aw plugin install` with no resident identity installs into the per-machine plugin directory and warns that app events were not registered (`cli/go/cmd/aw/plugin.go`:759) | not carried. Every `aweb` command resolves a standing home (section 1.2), and each home holds its own manifests (section 3.1), so an install with no home has nowhere to write. Its one caller is `aw`'s own check of that warning in the folio-wakes e2e (`scripts/e2e/folio_wakes.py`:182), the old-client half this work replaces | decided: no caller (aweb 70468109) |
| Grant home | a directory holding `grant.yaml` and `grant-signing.key` (`cli/go/awconfig/grant_home.go`:51–73) | a grant seat: the same two files in aw's formats under the standing marker, and nothing else. A seat holding any resident file is refused as mixed, and every command refuses a seat until the seat's own messaging lands. Mint verifies the resident's binding as workspace connect does (the pinned registry, the team server record under the team's current key) and writes `aweb_url` and `team_did_key` from that reading; the seat uses it as its binding and never reconfirms it. A changed team key or server record is refused, and the seat is minted again | decided (Antares a5514eeb) |
| Encryption key setup, rotation, renewal and inspection | `aw id encryption-key setup\|rotate\|show`, and the same setup, re-signing, renewal and publication before an encrypted send and before a networked command, holding the keyring's own lock across the publication (`cli/go/cmd/aw/id_encryption_key.go`:100–330, `cli/go/cmd/aw/encryption_renewal.go`, `cli/go/cmd/aw/mail.go`:675–690) | `aweb id encryption-key setup\|rotate\|show`, with aw's JSON (`status`, `key_id`, `public_key`, `private_key_path`, `state_path`, `assertion_path`, `published`, `publish_skipped`, `warning`), and the same steps before an encrypted send and before a mail or chat command. Each write holds `standing-home.json` exclusively (section 3.1) but never across a publication, which readers would otherwise wait out: the key is prepared under the lock, published without it, and recorded under it again only while the published assertion is still the active one. Publication goes only to the home's pinned registry and its checked service | proposed |

The framework's own top-level workflow names are decided on the framework
side. There is no call-site compatibility bridge to the released `aw`.

### 2.5 The two v1 follow-ups

- **No health publisher.** The framework release made for the clean client
  drops the publisher, its launch and its dependency (section 2.2, health
  row). Its old job is converted or disabled, never shimmed.
- **A source for the one agent state** (working, idle, needs you, stopped,
  lost, failed). Open, with its spec owner. Whatever supplies it needs a
  written authority, enumeration, units, freshness and precedence, and an
  explicit unavailable state. Presence, wake connectivity, grant state and
  agent state are separate facts, and none of them is inferred from the others.

### 2.6 Proof and cost

The cohort acceptance run uses the pinned clean client, the framework code
built in the aweb repository, qualified wake and custody service fixtures,
and the real matched pilot, server and AWID. It runs a permanent resident seat
with a grant and an ephemeral seat. Each receives a verified mail wake, has
the approved scoped grant and its read-back, appears on the right roster, and
spawns a harvester with the approved chained identity. The run proves join and
leave with independent homes, the intended polled or native wake behaviour, a
real channel consumer, control delivery, and the negative, partial and
recovery cases above. Release and fixture runs read the approved machine-list
edition and meet typed boundaries, and a malformed or unsupported executable
version is refused before any effect. Needed commands are recorded with their
exact argument arrays and result schemas as observed, never by wrapping `aw`
calls.

Record per command the HTTP, registry and database work and the local process
count. The probe makes no network call. Per-home status and control use
targeted lookups. A bounded roster page costs its result size, not all
enrolled agents. Wake stream work grows with active receive bindings and
delivered events, not with a per-process sweep of all teams. Polling grows
with the joined homes deliberately polled, at an explicit cadence with keyed
reads. The 1M harness is used only for an open measured question. No E6
implementation begins before the coordinator's real-pilot entry condition.

### 2.7 The wake surface (aweb-adyx.25 step 0)

The machine-readable form is
[`standing-wake-delta-v1.json`](../vectors/standing-wake-delta-v1.json), a
proposed delta beside the standing edition, which it never edits. Its keys are
typed from the released wake structs at `2f1637fdd1`. Once both sides approve
it, the derive tool folds it into the edition. The proposal it records is
aweb-expert-wake-fixes' revision 4, reviewed by install (7dbb3f29, 806399bd)
and protocol coordination (d9d5d856).

- **Unchanged from v1:** `wake_status`, `wake_status_home`, `wake_register`
  and `wake_deregister`.
- **One proposed erratum to v1.** In `wake_register`'s document,
  `receive_identities[].controls` is a bool, not an array of strings. That is
  `aw`'s own type, and what the released provider sends. Protocol coordination
  ACKed it (15d7c4c8). The derive tool asserts the old type before replacing
  it.
- **Added:**
  - `wake pause` and `wake resume`;
  - the flag form of `wake register`;
  - `wake deregister --home H --require-managed-stop --expect-registration FILE --json`,
    with its receipt and five typed refusals. The receipt's receiver must
    equal the expected registration, generation and owner exactly. A lost response is
    `E_WAKE_STOP_UNKNOWN`. After an unconfirmed stop the caller never falls
    back to the ordinary deregister.
- **Status keys.** The `instances` keys the provider reads are promoted from
  `diagnostic` to the answer, with `managed_receiver` and
  `registration_pending`.
  - Times are RFC 3339 UTC. The zero instant means "not yet".
  - `stream_error_detail.reason` is a member of the `stream_refusal` set,
    whose one fixed member so far is `unknown`. The set is enumerated from the
    qualified server consumer. Both sides approve the enumerated list as a
    contract change before the edition is advertised.
  - Prose is never parsed for a code.
- **Standing rules:**
  - every identity-home field goes through the section 1.2 resolver, on its
    unmodified value, and again when a stored registration is loaded;
  - the broker store is a marked standing store, selected by `--state-dir`,
    then `AWEB_STANDING_WAKE_STATE_DIR`, then the fixed
    `~/.config/aweb-standing/wake`. Only `wake register` creates it. Each
    attempt builds its own fresh private stage, then publishes it with an
    atomic no-replace rename. A plain rename is never used, because it
    replaces an empty directory. A platform without a no-replace rename
    refuses with `wake_store_init_unsupported`. On failure, an attempt
    removes only its own stage, and a stage left behind stays inert. A
    stage is never a store, even with a valid marker: a resolved store path
    that is a stage, including through a symlink, refuses.
    The frozen default `~/.config/aw/wake` is refused
    even before it exists, with `wake_store_not_standing`.
    `AW_WAKE_STATE_DIR` is never read, so the operator gives the two clients
    disjoint custom paths;
  - receive bindings are confirmed from the home's verified facts, both
    before they are stored and when they are loaded. A claim those facts
    don't back is refused with `wake_binding_unverified`. A binding's team is
    confirmed with `aw`'s own team-certificate check, from `teams.yaml` and
    `team-certs/`. A stored binding whose claim stops holding is not streamed.
    Status reports it as readiness `registration_mismatch`, with
    `ready: false` and a `wake_binding_unverified: …` detail;
  - one identity is never delivered by both brokers on a host. The standing
    broker refuses an `aw` home, which has no standing marker. The frozen
    `aw` broker doesn't check the marker, and a standing home has `aw`'s file
    names. So the other direction is the new framework's to keep: a standing
    home is registered only with the native broker. Its verified binding of
    each seat to the standing client refuses to register a standing home with
    the frozen broker, before registration (section 2.1). No check is assumed
    in the frozen broker, and none is added to `oats-aweb`. The proof runs
    a real frozen `aw` broker beside the standing one, each with a valid seat
    of its own. A message to each seat is delivered exactly once, through its
    own broker. Each crossed registration is refused at its boundary, and
    nothing is delivered through the crossed broker;
  - presence bindings are not admitted. The released provider declares none.
    A document that carries `presence_identities` is refused with
    `wake_registration_unsupported` before anything is stored. Admitting them later is a separate, reviewed input delta;
  - an exit-only command refuses with exit 2 and one error envelope on stdout.
- **The delivered event** is the existing
  `test-vectors/message-presentation-v1.json`, with each adapter's decision kept
  exactly. The only standing difference is that the notice's read command names
  the bound executable.
- **Not in this delta:** `wake run` and the manager lifecycle (E6.2), agent
  control, custody and grants, roster and teams.

### 2.8 The standing wake unit (aweb-adyx.25, proposed)

This is section 1.4 item 2's lifecycle for the wake service: the per-user unit
that keeps `aweb wake run` running. It is a separately versioned E6.2 surface,
and a framework consumer relies on it only once it is pinned. It replaces, as
behaviour, the frozen provider's `oats aweb wake install | status | uninstall`
(oats-aweb `0e1b1bb6`, `oats-aweb:docs/wake-service.md` and `lib/wake-service.mjs`),
which keeps serving frozen seats unchanged. The custody unit is not in this
proposal.

**The foreground entry (implemented, `5c9e19814d`).** `aweb wake run
[--state-dir DIR] [--max-streams N] [--oats-bin PATH]`. `--coalesce` and
`--rate-limit` are dropped. Run on a missing standing store, it refuses with
`wake_store_not_standing` before any lock, directory or socket is written. A
second start exits 0, naming the running broker's pid. The daemon reports its
own build's version and commit. It serves only standing bindings.

**Commands.** `aweb wake service install | status | remove [--json]`, run by
the operator in their own shell, as the user who runs the seats.

- `install` and `remove` refuse inside an OATS instance: when
  `OATS_INSTANCE_HOME` or `OATS_HOME` is set and not empty, they exit 2 with
  `wake_service_inside_instance`. This check comes first, before any path is
  captured, any file is written or the manager is called. An agent's shell
  carries a session's `PATH`, which the unit would record. The frozen provider
  has the same rule (oats-aweb `0e1b1bb6`, `oats-aweb:docs/wake-service.md`:23–28,
  `lib/wake-service.mjs`:317–319). `status` stays read-only and answers
  anywhere.

- They act only on this user's per-user manager: launchd's `gui/<uid>` domain
  on macOS, `systemctl --user` on Linux.
- They are separate from `wake register`, readiness and grant revocation.
- Success emits one JSON document with `--json`. A refusal is exit 2 with one
  error envelope; a manager or verification failure is exit 1 with one error
  envelope. `status` exits 0 whatever it finds: its findings are data.

**The unit.**

- **Label** `ai.aweb.standing-wake`: the systemd unit
  `$XDG_CONFIG_HOME/systemd/user/ai.aweb.standing-wake.service` (else
  `~/.config/systemd/user/`), and the launchd agent
  `~/Library/LaunchAgents/ai.aweb.standing-wake.plist`. Its log is
  `~/Library/Logs/ai.aweb.standing-wake.log`. It is distinct from the frozen
  `ai.aweb.wake`, so the two units coexist on one host.
- **Marker.** The first line, an XML comment in the plist, is `Written by aweb
  wake service install`. A file at the label's path with the marker is ours;
  without it, it is foreign.
- **Program.** `[ABS_AWEB, wake, run, --oats-bin, ABS_OATS]`:
  - `ABS_AWEB` is the exact executable running `install` (its own absolute
    path, as `wake run` names itself for its workers). It is never a PATH
    lookup.
  - The unit runs the default standing store: no `--state-dir`.
  - `ABS_AWEB`'s basename, and its link target's basename, must both be
    `aweb`. That is the name the standing unit is recognised by (below), so
    every executable `install` admits is one a later scan recognises. It also
    keeps the unit apart from the frozen provider, which recognises its own
    broker by the basename `aw` (`lib/wake-service.mjs`:252–256). The final
    rename follows the host migration as its own amendment.
  - **The framework's names.** This surface also fixes the framework's
    current names: the `--oats-bin` flag, `oats` on `PATH`, and
    `OATS_INSTANCE_HOME` and `OATS_HOME`. They are today's framework's names.
    Renaming them is an amendment of this surface, a new surface version,
    approved by both sides.
- **Environment.** Stated in full and built from nothing: `PATH` only. It holds
  the directories of `ABS_AWEB` and its link target, of `ABS_OATS` and its link
  target, of `node` and of `tmux`, then the frozen provider's fallback
  `/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`, with
  duplicates dropped. The worker finds `node` on `PATH`, and `oats` session
  calls exec `tmux` and `ps` from it.
  - The unit never carries `AW_WAKE_STATE_DIR`, `AWEB_STANDING_WAKE_STATE_DIR`,
    `AW_WAKE_OATS_BIN`, `AWEB_IDENTITY_HOME`, `AWEB_STANDING_IDENTITY_HOME`,
    `AWEB_URL` or `AWID_REGISTRY_URL`.
  - Each binding's service and registry come from its home's checked binding
    (section 2.7), so no registry pin is needed.
- **Quoting and lifecycle.** Values are quoted as the frozen unit's are, and
  restarts work as the frozen unit's do:
  - systemd: `Type=simple`, `Restart=always`, `RestartSec=10`,
    `WantedBy=default.target`;
  - launchd: `RunAtLoad` and `KeepAlive` true.
  - A restart on macOS is `bootout` then `bootstrap`, never `kickstart -k`.

**Which unit is ours, and which is foreign.**

- A unit runs the standing broker when its program is followed by `wake run`
  and either:
  - the program's basename, or its link target's basename, is `aweb`; or
  - the program resolves to the same file as the executable running the
    command.
- Recognition reads the unit files in the user unit directory, in both plist
  forms launchd accepts, as the frozen provider does. It does not depend on
  whether the unit is loaded or running, so a stopped foreign unit is found
  too. A unit's program is only read and resolved with `realpath`, never run.
- Every such unit other than ours is foreign, and so is a file at our path
  without the marker. `install` and `remove` never change, adopt or remove a
  foreign unit.
- The manager can also know our label from a file elsewhere: a systemd unit in
  another search path, or a launchd job loaded from another plist. When its
  recorded path (systemd `FragmentPath`, launchd `path`) is neither our path
  nor empty, it is foreign too.

**Ownership without the file.** While the file is present, its marker decides
ownership. A manager entry for our label with no file at our path has no
marker to check. Its label, recorded path, pid or version alone prove nothing,
so ownership then needs a receipt.

- **The receipt.** `install` writes it before it writes the unit file:
  `~/.config/aweb-standing/wake-service/ai.aweb.standing-wake.json`, a regular
  file owned by the user with mode 0600, written atomically. It sits outside
  the wake store, whose layout this surface leaves unchanged. It records:
  - the uid and the manager;
  - the label and the unit path;
  - the unit's exact program argument array;
  - the SHA-256 of the unit text being written.
  Every write of the unit file is preceded by a receipt for that text. The
  receipt is the client's private evidence (section 1.2). A consumer reads
  `status` and the typed results, never the receipt.
- **When it proves ownership.** A manager entry with no file is ours only when
  all of these hold:
  - a receipt exists, and is accepted only as a regular file (not a link),
    owned by the user, with mode 0600. A receipt that fails these checks
    proves nothing;
  - it names this uid, manager, label and path;
  - the manager's own definition of the entry matches the receipt. systemd
    `show -p FragmentPath,ExecStart`, or launchd `print`'s path, program and
    arguments, must give our path, or an empty path, and exactly the
    receipt's argument array.

  A stale receipt, one whose argument array or path differs from the entry,
  authorises nothing.
- **Without that evidence.** `install` and `remove` refuse with
  `wake_service_conflict` before any destructive step, whether the entry's
  path is our path or empty. The entry is left in place for the operator.
- **When the receipt goes.** `remove` deletes it as its last step: only after
  the manager confirms the label gone and the file is removed. A removal
  interrupted after the file went therefore still holds its witness for the
  rerun.
- **A replacement never spends the only witness.** While our manager entry
  has no file and is owned only through the receipt, `install` goes ahead
  only when its unit text is exactly the receipt's (the same argument array
  and digest). Its receipt write then rewrites identical content, and the
  entry's proof survives any later failure.
  - An `install` with a changed unit, a different `--oats-bin` for example,
    refuses with `wake_service_conflict` before any write or mutating
    manager action, keeping the receipt and the manager entry. Only the
    read-only manager queries that check the entry run before it. The message directs the
    operator to finish the interrupted removal first.
  - The recovery is `remove`, which completes by the receipt, then the
    changed `install`.
  - While the file is present its marker proves ownership, so there a
    receipt rewrite for a changed unit loses nothing.
- A frozen `aw wake run` unit is not foreign here, and a standing unit is not
  foreign to the frozen provider. Each broker serves its own store, and one
  identity is never delivered by both (section 2.7).

**`install`.** Every check runs before anything is written, in this order:

| Check | Refusal |
| --- | --- |
| Not inside an OATS instance (`OATS_INSTANCE_HOME`, `OATS_HOME`) | `wake_service_inside_instance` |
| A supported per-user manager is present: macOS launchd or Linux systemd `--user`, with its command on `PATH` | `wake_service_unsupported` |
| The user's manager is usable: `launchctl print gui/<uid>` answers (an ssh session on macOS has no such domain), or `systemctl --user show-environment` reaches the user bus | `wake_service_manager_unavailable` |
| Not run as root, and the user owns the standing store | `wake_service_wrong_user` |
| A marked standing store exists at the default selection, since only `wake register` creates one; `AWEB_STANDING_WAKE_STATE_DIR` unset, because the unit would not carry it | `wake_store_not_standing` (message: register a home first); `wake_service_state_dir` |
| The executable's basename and its link target's are both `aweb` | `wake_service_executable_name` |
| `oats` (`--oats-bin`, else on `PATH`) and `node` are found | `wake_service_path`, naming each missing command |
| No foreign standing unit, and no manager entry for our label without a file unless the receipt proves it ours | `wake_service_conflict`, naming each unit's path and its retire steps |
| No standing broker running outside our unit: the store's lock owner is our unit's process or its child | `wake_service_unsupervised`, naming the pid |

- Then the effects, in order. A failed step stops there. Nothing already done
  is rolled back, and no compensating action is taken:
  1. **Write.** When the text differs, or there is no file, the unit is
     written to a private temporary file beside it and renamed into place. So
     the file is always either the old text or the new one.
  2. **systemd.** `daemon-reload`, `enable <path>`, then `restart`. All three
     run on every install, whether or not the text changed. So a retry after
     a failed reload still makes the manager read the file on disk.
  3. **launchd.** When the job is loaded, `bootout`, then a wait of up to
     about 30 seconds for `launchctl print` to answer that it cannot find the
     job. Any other failed print is no answer. Only then `bootstrap`. If the
     wait runs out, it does not bootstrap. When the job is not loaded,
     `bootstrap` alone. A restart is never `kickstart -k`.
  4. **Verify.** For up to about 10 seconds, it reads the default store's
     status in process, as `status` does. It passes when:
     - the daemon runs;
     - its pid is the manager's process for the label (systemd `MainPID`,
       launchd `pid`) or a child of it;
     - its version and commit equal the running executable's own build
       (section 1.2).
- A failure after the first effect is exit 1, with one envelope:
  - `wake_service_manager` names the failed step and the manager's output;
  - `wake_service_not_running` names the log.

  The envelope always carries what is known as required fields, so an
  error-only envelope after an effect is malformed:
  - `unit.receipt_written` and `unit.written` say what this call wrote;
  - `unit.loaded` is the manager's last answer, null only when the manager
    could not be asked;
  - `daemon` is the last observation, null when none was acquired.

  The written unit is kept. A launchd job left
  stopped by a `bootout` whose unload was confirmed, or that was never
  confirmed, stays as it is. The recovery is to rerun `install`; there is no
  other repair verb:
  - the rerun finds its own unit (unchanged text, so `written: false`);
  - systemd reloads, enables and restarts it;
  - launchd bootstraps it if it is unloaded, or else boots it out and waits
    again.
- `wake-linger-off` (Linux) and `wake-tmux-missing` are warnings, not
  refusals.
- The answer is `{unit: {manager, label, path, written, loaded}, daemon:
  {running, pid, version, commit}, warnings: [...]}`. Every rerun restarts the
  broker, which is how an upgraded executable is picked up.

**Which store the service commands read.** The unit serves the default
standing store, `~/.config/aweb-standing/wake`. `install`, `status` and
`remove` read that store in process, as `wake status` reads a store, and start
no child for it. They take no `--state-dir`, and never read
`AWEB_STANDING_WAKE_STATE_DIR` or `AW_WAKE_STATE_DIR`. What they observe is
therefore the store the unit runs, whatever the caller's selectors.
- `install` refuses while `AWEB_STANDING_WAKE_STATE_DIR` is set
  (`wake_service_state_dir`): the operator's registrations would then be in a
  store the unit never serves.
- `install` with `AW_WAKE_STATE_DIR` set succeeds and carries a
  `wake-state-dir-ignored` warning. It is a warning, not a refusal, because
  the frozen broker on the same host may need that variable. Its presence is
  stated, never silent.
- `status` answers anyway, with a `wake-state-dir-ignored` warning, when
  either variable is set.

**`status`.** Read-only:

- `store: {present, path}`, so "no store yet" stays distinct from "unit
  down";
- `unit: {manager, label, present, loaded, path, executable,
  executable_current, others}`:
  - `present` is the file and `loaded` is the manager's view, so a partial
    install or removal shows;
  - `executable` is the program the unit names, and `executable_current` says
    whether it is the executable answering;
  - `others` lists the foreign standing units;
- `daemon: {running, pid, supervised, version, commit}`. `supervised` says
  whether the daemon is the unit's process.
- An unusable manager is the finding `unit.loaded: null` with a
  `wake-manager-unavailable` warning, not an error.

**`remove`.**

- It refuses before any effect, as `install` does:
  - inside an OATS instance, `wake_service_inside_instance`;
  - run as root, `wake_service_wrong_user`. Root's manager is not the seats'
    user's, so it holds no unit of theirs. The store's owner is not checked,
    because `remove` leaves the store untouched;
  - an unsupported manager is `wake_service_unsupported`, and an unusable one
    `wake_service_manager_unavailable`;
  - `wake_service_conflict` for any of: a foreign file at our path; a manager
    entry for our label recorded from another path; a manager entry with no
    file that the receipt does not prove ours.
- Removal is complete only when both are true: the manager no longer knows
  the label, and the file is gone. The manager's answer is the evidence:
  - systemd: `show` gives `LoadState=not-found`;
  - launchd: `print` answers that it cannot find the job.
- Its effects, in order, each run only when still needed. A failed step stops
  there, keeps what remains and rolls nothing back:
  - systemd: `disable --now`, remove the file, `daemon-reload`;
  - launchd: `bootout`, the same confirmed-unload wait as `install` (with no
    removal if it runs out), then remove the file;
  - both: once the manager confirms the label gone and the file is gone,
    delete the receipt.
- The answer is `{unit: {..., removed}}`:
  - `removed` is true when this call did any step;
  - with no file, no manager entry and no receipt, it is `removed: false`,
    exit 0, so a repeated removal is a no-op.
- A removal whose reload failed after the file went still has a manager
  entry and its receipt. Its rerun proves the entry ours by the receipt, runs
  `daemon-reload`, confirms and deletes the receipt, rather than answering the
  no-op.
- A failure is exit 1 with `wake_service_manager` and the failed step. Its
  removal progress is required, so an error-only envelope after an effect is
  malformed:
  - `unit.stopped` is whether the disable, or the bootout and its confirmed
    unload, completed; null when not reached;
  - `unit.file_removed` and `unit.receipt_deleted` say what this call removed;
  - `unit.manager_entry` is the manager's last answer for the label, null
    when it could not be asked.

  The recovery is to rerun `remove`. Registrations and the store are
  untouched.

**Compatibility.** There is no `aw` version floor; the provider's frozen
floor does not apply. Two pins:

- The executable is pinned by the exact executable's edition probe (section
  1.2). `status` reports the running daemon's actual native version and
  commit.
- This lifecycle is its own surface, `standing-wake-service`, version 1. That
  is what section 1.4 item 2 means by separately versioned. The v1 marker and
  the `wake run` ACK do not qualify it.
- **Advertisement (proposed).** The surface advertises itself in its own
  answer, and the `version --json` answer is unchanged:
  - every `wake service status --json` answer carries
    `"surface": {"name": "standing-wake-service", "version": 1}`;
  - `status` is the read-only verb that answers anywhere (inside an instance
    too) and makes no manager change, so it is the probe;
  - the consumer probes the exact bound executable with `wake service status
    --json` before any `install` or `remove`. It accepts the probe only when
    both hold:
    - the process exits 0;
    - stdout is exactly one JSON object matching the status answer, with
      `surface.name` exactly `standing-wake-service` and `surface.version`
      exactly the integer 1.

    Anything else is no surface, and no mutation follows:
    - absent, empty or malformed output;
    - help text printed with exit 0;
    - a well-shaped status object with exit 1 or 2;
    - an absent surface, or another name or version;
    - a start failure, a timeout or an incomplete result.

    This follows section 1.2's typed interface, stdout and exit together.
    Nothing is assumed about how an executable without the surface exits or
    what it prints;
  - an unusable manager still gives a valid answer at exit 0: `unit.loaded`
    is null and a `wake-manager-unavailable` warning is added. So the surface
    is accepted, and the manager finding is kept and reported apart from it.

  It costs no new command and no new field outside the surface.
- **Vector (proposed).**
  [`standing-wake-service-v1.json`](../vectors/standing-wake-service-v1.json),
  beside the section 2.7 delta. It holds:
  - the argv of each verb;
  - the advertisement;
  - each answer's keys and types: `store`, `unit`, `daemon`, `warnings` and
    the install and remove answers;
  - the code list, each code with its exit status: the
    `wake_service_*` codes, `wake_store_not_standing` and the usage error;
  - the warnings;
  - the receipt's fields;
  - the consumer probe's acceptance rule and its controls.
- Protocol coordination and this proposal settle the advertisement and the
  vector together, in this same docs review, before any implementation. Until
  both are pinned, no consumer relies on the surface, and no consumer binding
  ships.

**Proof (section 1.4 item 2).** Run against the real per-user managers in
isolated fixtures that B9 owns with the gate owners:

- the selected managed unit;
- a repeated install;
- status after a manager restart;
- removal and a repeated removal;
- `wake_service_wrong_user` (for `install`, and root for `remove`),
  `wake_service_unsupported` and `wake_service_manager_unavailable`;
- each manager failure stage: a failed reload, enable or restart; an
  unconfirmed unload; a failed bootstrap; and a removal whose reload failed.
  Each shows the retained state in the envelope and in `status`, and a rerun
  that completes;
- a stopped foreign unit, including one that runs the installing executable
  under another name, refused before any write;
- ownership without the file:
  - the positive control: a removal interrupted after the file went (a
    failed `daemon-reload`) completes on rerun by its receipt;
  - refused before any destructive step, by both `install` and `remove`: a
    manager entry for our label with no file and no receipt, with our path
    recorded and with an empty path;
  - refused likewise: the same entry with a stale receipt whose argument
    array differs, or with a receipt that is a link, owned by another user
    or not mode 0600;
  - the replacement transition:
    - an `install` with a changed `--oats-bin` against an owned fileless
      entry refuses before any write or mutating manager action, and its
      receipt and manager entry are unchanged;
    - then `remove` completes by that receipt, and the changed `install`
      succeeds;
    - an `install` in that state whose rendered unit has both the receipt's
      argument array and its digest completes;
- the retained result:
  - an exit 1 envelope after a known unit-file write, or a known file
    removal, that carries only `error` is malformed;
  - a failed step's envelope gives coherent retained state, and its rerun
    completes from it;
- the consumer probe: help with exit 0 and a well-shaped body with exit 1 or
  2 are refused; an exit 0 answer under an unusable manager is accepted with
  its finding kept;
- `wake_service_inside_instance` for `install` and `remove` under
  `OATS_INSTANCE_HOME` and under `OATS_HOME`, before any write or manager
  call, while `status` still answers;
- `status` under a set `AWEB_STANDING_WAKE_STATE_DIR` and a set
  `AW_WAKE_STATE_DIR` still reporting the default store, and a service
  command given `--state-dir` refused as a usage error (exit 2), never
  answered;
- `install` under a set `AW_WAKE_STATE_DIR` succeeding with a
  `wake-state-dir-ignored` warning, never without it;
- the frozen `ai.aweb.wake` unit, other services and every identity
  untouched;
- a written file whose daemon never reports running is
  `wake_service_not_running`, never success.

A frozen broker unit beside the standing one keeps section 2.7's exactly-once
proof.

**Open for decision.** This surface is a contract the framework consumes, so
each decision is settled by both sides: install and protocol review on ours,
and release-maintainer on the framework's:

- the label `ai.aweb.standing-wake`;
- the verb group `wake service` (install, status, remove);
- whether a custom store is served (here, the default store only);
- the wrong-user rule (here, root, or a store owned by another uid);
- the refusal spellings above;
- the receipt's path and fields (Ownership without the file);
- the advertisement and the vector's contents (Compatibility).

There is no `--plan` dry run: section 1.4's lifecycle proof does not need one,
and the consumer's packet (OATS Integration `0acfca1b-1ef4-4be3-a7bc-40e40f5fc347`)
does not ask for one.

### 2.8.1 Version 2 of the standing wake unit: the framework launcher (proposed amendment)

This is the amendment section 2.8 reserves ("Renaming them is an amendment of
this surface, a new surface version, approved by both sides"). It is a draft
for review by install, protocol coordination and OATS Integration, at one
exact head. Version 1 stays exactly as written above, and its vector stays
byte-exact, while version 2 is reviewed. Nothing is implemented from this
draft. Sources: coordinator `dcb9fa9c`, `cd2a97c1` and `58a07f66`;
release-maintainer `41dfd87d` (three inputs agreed, and the hook environment
left out), its three clarifications relayed in `58a07f66` (the host
interpreter, the cost and safety of the proof, and upgrades), and its return
`93b7d24b` on `036b476a`, relayed with its controls in `8376a92c`.

From the first implementation of version 2, or the first consumer that pins
it, any change to this surface is version 3.

**What changes.**

| Version 1 | Version 2 |
| --- | --- |
| `--oats-bin PATH` | `--framework-bin PATH`, an absolute path that may relocate only the same complete bundle, under the same proof |
| `AW_WAKE_OATS_BIN` | `AWEB_WAKE_FRAMEWORK_BIN`, foreground and test scope only: never in the unit, and never a trust input |
| `oats` from `PATH` | none: the launcher is the release's own bundle, never looked up on `PATH` |
| `node` found on the unit's `PATH` | `--framework-node ABS_NODE`: the host interpreter `install` selected, pinned in the program |
| program `[ABS_AWEB, wake, run, --oats-bin, ABS_OATS]` | program `[ABS_AWEB, wake, run, --framework-bin, ABS_FRAMEWORK, --framework-node, ABS_NODE]` |
| advertisement `{name: standing-wake-service, version: 1}` | `{name: standing-wake-service, version: 2}` |
| no launch finding in `status` | optional `daemon.launch_failure` (`code`, `phase`, `message`) |

**What does not change.** `OATS_INSTANCE_HOME` and its historical alias
`OATS_HOME` keep their version 1 role exactly. `install` and `remove` refuse
when either is set and not empty (`wake_service_inside_instance`), before
anything else, and neither is ever carried into the unit. The hooks and their
readers are not part of this amendment; a wider hook environment change needs
its own contract review. The label, marker, unit paths, recognition,
ownership, receipt, manager lifecycle, verification, codes and warnings are
version 1's, except for the rows below.

**The release layout.** `ABS_AWEB` is the real path of the executable running
`install`, so the unit names the physical release, never a public link to it.
Its basename must be `aweb`, as in version 1. In that
directory, the release's private bundle is `framework/`, and its launcher is
the regular executable `framework/aweb-framework`. `ABS_FRAMEWORK` is that
launcher's absolute canonical path. No manifest field selects the path, and no
`PATH` search finds a launcher. An explicit absolute `--framework-bin` names
the launcher of a relocated copy of the same complete bundle, and goes through
exactly the same proof.

**The release binding.** The release build, through the existing build and
release owner, binds the expected framework identity into the release
metadata of the exact native executable, as it already binds that
executable's own version and commit. The four fields:

- `framework.source_revision`: the full integrated aweb source commit;
- `framework.source_tree`: that commit's exact `framework/` Git tree;
- `framework.component_version`: the `version` of
  `framework/oats-package/oats-package.json`, independent of the product
  version;
- `framework.bundle_sha256`: the digest of the exact packaged, runnable
  private bundle for that platform: `aweb-framework` and every byte of the
  runtime closure it loads.

The expected digest comes only from the executable's own release metadata. An
adjacent manifest, which could be replaced, cannot supply it, and neither can a
caller-supplied path or `AWEB_WAKE_FRAMEWORK_BIN`. The packager and the
verifier compute the digest over the same staged runnable bytes. An outer
installer or archive checksum stays separate from it.

**The proof.** `install`, and each managed broker start, prove the launcher
before they invoke it:

1. the executable carries a release binding; without one, the proof fails;
2. the bundle exists at the layout (or under the absolute `--framework-bin`),
   and the launcher is a regular executable file;
3. the digest of the bundle's bytes, computed without running any of them,
   equals `framework.bundle_sha256`.

Only after the bytes are verified may the launcher be run. A version or commit
it then reports is an additional check, never the binding. `install` refuses
a failed proof with the existing `wake_service_path` envelope, naming the
failed step, before any manager call or unit or receipt write. A managed
broker refuses to start a worker from a launcher that fails the proof.

**The host interpreter.** The framework runs on host Node, as it does today.
It is outside the private bundle and outside `framework.bundle_sha256`.

- `install`, right after the operator-shell refusal, selects Node once: the
  `node` on the operator's `PATH`, resolved to its real path. It verifies that
  this is a regular executable file that passes the ownership and permission
  rule below. It then checks its version against the framework's range
  `^22.13.0 || >=23.4.0`.
- An unsupported version is refused with `wake_service_path`, carrying the
  framework's `E_NODE_UNSUPPORTED` reason with the version found and the
  range. A missing or unusable interpreter is also `wake_service_path`.
- The selected absolute path is pinned in the program as `--framework-node
  ABS_NODE`, beside `--framework-bin ABS_FRAMEWORK`. The argument binds the
  managed `wake run`. `install` takes no override for it, and no environment
  variable feeds it. Pinning it in the program means the existing exact-argv
  receipt and the fileless manager readback cover it, with no new receipt or
  environment field.
- The pinned identity of the interpreter is its canonical absolute path, as
  a trusted host dependency. The managed broker rechecks that path before
  each managed start and each worker start (real path, regular executable,
  ownership and permissions, version in the range). A retargeted path, or a
  missing, unsafe or unsupported interpreter, is refused before it is used
  for the launcher. An admissible replacement at the same canonical path by
  its trusted host owner, a supported operating-system upgrade included, is
  accepted. No content pin or receipt field binds host Node; the private
  bundle's byte binding and its replacement refusals are unchanged. It runs its JavaScript
  worker and the framework launcher by executing `ABS_NODE` explicitly, never
  through a shebang or a `PATH` lookup.
- The unit's environment is still `PATH` only, built as in version 1, and the
  operator-shell refusal still comes first.

**When the proof runs, and what it costs.** The full resolved private payload
is verified:
- once by `install`;
- once before each managed broker start;
- once before each new or restarted framework worker within a running
  broker.

Each runs before any worker, store lock, or manager or unit effect it would
precede. Each is one full read of the staged closure, with work proportional
to the staged bytes. No numeric budget is set: the real cold-start and
worker-start times are recorded in the platform proof. A worker uses the
bound, protected tree for its lifetime, and no notification an existing
worker serves is rehashed.

**The bundle's shape.** The bundle is link-free: it holds only directories
and regular files. Each of these is refused, before use, with
`wake_service_path`:
- any symbolic link, whether its target stays inside the tree or leaves it;
- any other special entry;
- an entry named `.git` at any depth;
- an empty directory.

The same rule applies to a relocated copy under `--framework-bin`. Because
nothing is resolved, the bytes node later reads are the bytes that were
verified.

**The bundle digest.** `framework.bundle_sha256` is computed by one form, the
same in the packager and the verifier:
- **Paths.** Each path is relative to the bundle root and separated by `/`.
  It has no empty, `.` or `..` segment, and it is valid UTF-8 with no NUL.
  It is hashed as its exact bytes: never rewritten, normalized or case
  folded.
- **Order.** Files are sorted by the bytes of the full relative path. That
  is neither one directory at a time nor UTF-16 code-unit order.
- **Mode.** The mode is `755` when the owner execute bit is set, and `644`
  otherwise.
- **Framing.** For each file, in order, the stream holds `F`, the path, the
  mode, the decimal byte count and the content, each followed by one NUL
  byte. The digest is `sha256-` followed by the lowercase hex SHA-256 of
  that stream.
- **Reading.** Each file is opened without following a link. The opened
  handle must be the entry the walk saw (same device, inode, size and mode),
  and it is read to exactly that size. A changed or replaced entry is
  refused, not hashed. The same walk applies the ownership rule below to
  every file and controlling directory.
- **Excluded.** Host Node, the archive container and any outer checksum are
  outside the digest.

The release stages the bundle once per target. Those same staged bytes give
three things: the packager's digest, that target's stamp, and that target's
archive `framework/`. The packager refuses a duplicate archive path.
Extraction creates each entry exclusively and refuses a name that already
exists on the target filesystem, so a case or normalization collision is
refused and never merged. On each supported target filesystem, the extracted
`framework/` must digest to the stamped value. Each of the four binding
fields is a private Go string set with `-X`. An empty or malformed field is
no release binding, so the proof fails at step 1. `version --json` is
unchanged.

**Ownership and permissions.** The launcher, every runtime file, and every
directory that controls them must be owned by the operator or by root. None may
be writable by another user, including a directory permission that would let
another user replace an entry. That covers the bundle's directories and the
directories above them, and the same rule applies to `ABS_NODE`. Unsafe
ownership or permissions are refused, before use, with `wake_service_path`.
On each bundle file and directory, a setuid bit, a setgid bit, group write
and other write are unsafe permissions, and are refused the same way. The
digest hashes only the owner execute bit, so this check does not rely on a
digest change to catch them.
The package installation and upgrade path keeps the verified closure at its
bound path for the broker's lifetime. This rule does not protect against the
installation's owner or root deliberately changing a running release.

**Upgrades: the bound pair.** The unit keeps its exact old pair, `ABS_AWEB`
and its bundle at `ABS_FRAMEWORK`, for as long as both bound paths and the
complete payload are still present. Moving a public `aw` or `aweb` link to a
new release does not retarget the unit. A supported upgrade does one of two
things:
- it stages the next release's pair at a different physical path, and reruns
  the existing owned `wake service install` from it; or
- it stops and removes the owned old unit before replacing files in place,
  then installs a fresh unit.

An updater never overwrites an active payload in place. On a restart, any of
these refuses with `wake_service_path`, telling the operator to reinstall the
owned service from the matching release:
- a missing pair;
- a mixed pair (an executable whose binding does not match the bundle at its
  bound path);
- a bound interpreter that fails its recheck;
- a digest mismatch.

No worker runs after a failed proof, and the existing receipt and recovery
rules still apply.

**A failed proof in `status`.** `install` reports a failed proof in its
`wake_service_path` envelope. A managed broker that refuses at a start has no
envelope, so the version 2 `wake service status` answer carries the finding,
at exit 0, even when the broker never became live. It is the optional
`daemon.launch_failure`:

- `code`: `wake_service_path`;
- `phase`: `managed_start` or `worker_start`;
- `message`: a diagnostic naming the failed step and telling the operator to
  reinstall the owned service from the matching release.

A status with no current failure has no such field. The existing owned-service
status and readback owner binds the finding to the exact unit activation that
produced it. So an earlier failure never describes a replacement: a
successful start or reinstall clears it, and a foreign unit or one of unknown
ownership authorizes no action and receives no stale attribution. How the
broker hands the finding to `status` is for the implementation review. It is
neither a new ownership receipt nor a source of the executable.

**The receipt** keeps its version 1 purpose and fields: the exact absolute
program argument array, now with `--framework-bin ABS_FRAMEWORK`, and the
digest of the unit text. The program array now carries `--framework-bin
ABS_FRAMEWORK` and `--framework-node ABS_NODE`. It is the client's ownership
evidence, never a source of release trust.

**Proof of the amendment.** Beside version 1's proof:

- the valid bundled launcher is accepted, and the unit carries its absolute
  canonical path;
- refused before it is run, and before any manager call or write:
  - a substituted executable that reports the same version and commit;
  - the same bundle with altered runtime bytes (a file the launcher loads,
    not only the launcher);
  - a `--framework-bin` aimed at a bundle other than the bound one;
  - a missing `framework/`, a launcher that is not a regular executable,
    and an executable without a release binding;
- `AWEB_WAKE_FRAMEWORK_BIN` set during `install` changes neither the
  launcher nor the unit, and the unit never carries it;
- the host interpreter:
  - the `node` on the operator's `PATH` is selected once, by real path, and
    pinned as `--framework-node`;
  - the pinned supported interpreter is the one used, even when the
    manager's `PATH` finds another `node` first;
  - refused with `wake_service_path`: an interpreter outside
    `^22.13.0 || >=23.4.0` (with the `E_NODE_UNSUPPORTED` reason), a missing
    or unusable one, and one with unsafe ownership or permissions;
  - at a managed start or a worker start, a bound interpreter that fails
    its recheck refuses before it is used for the launcher;
  - a `--framework-node` that is relative, and one whose canonical path at
    broker start no longer resolves to the pinned path (retargeted), are
    refused before use;
  - the accepted neighbour: an admissible replacement at the same canonical
    path by its trusted host owner (a supported operating-system upgrade of
    Node) passes the recheck and is used;
  - the worker and the launcher run by executing `ABS_NODE`, with no
    shebang or `PATH` lookup;
- the bundle's shape: a symbolic link leaving the tree, and one resolving
  inside it, are both refused before use, and so are a special entry, `.git`
  below the root and an empty directory;
- the bundle digest: the controls of
  [`framework-bundle-digest-v1.json`](../vectors/framework-bundle-digest-v1.json),
  each digest and refusal in both packager and verifier, including the case
  and normalization pairs refused at extraction where the target cannot hold
  both names;
- ownership and permissions: a launcher, runtime file or controlling
  directory (the bundle's or one above it) that is owned by another user, or
  writable by one (a directory that lets another user replace an entry
  included), is refused before use;
- unsafe modes: a bundle file or directory with a setuid bit, a setgid bit,
  group write or other write is refused before use, including when its owner
  execute bit, and so the digest, is unchanged;
- the verification lifetime:
  - an unchanged bundle restarts: a managed start and a worker restart both
    pass;
  - a dependency altered after install is refused at the next worker start
    or managed start, before it runs;
- cost: the proof reads the payload once per `install`, managed start and
  worker start, and never per notification. The cold-start and worker-start
  times are recorded on each platform, with no budget set;
- upgrades:
  - the old pair keeps running while its bound paths and payload are
    present, even after the public link moves;
  - a mixed pair at restart refuses with `wake_service_path` and the
    reinstall message, and no worker runs, in both directions: a new
    executable with the old bundle, and the old executable with a new
    bundle;
  - `status` after each refusal carries `daemon.launch_failure` with
    `wake_service_path` and its phase, at exit 0, even when the broker never
    became live;
  - the valid neighbour: `status` with no current failure has no
    `launch_failure`;
  - cleared: after a successful start or an owned reinstall, `status` no
    longer carries the earlier failure, and a replacement unit never
    inherits it;
  - the new pair succeeds through the exact owned reinstall;
- the `OATS_INSTANCE_HOME` and `OATS_HOME` refusals exactly as version 1.

**For the reviewers: the interpreter check.** The framework's
`E_NODE_UNSUPPORTED` today refuses only below major 22
(`framework/lib/node-version.mjs`, with details `found` and `minimum: "22"`),
while its `engines` range is `^22.13.0 || >=23.4.0`. As asked, `install`
checks the range and carries `E_NODE_UNSUPPORTED` as the reason, naming the
range. The two disagree for 22.0 to 22.12 and 23.0 to 23.3.

**Packaging constraints found while drafting.** None of them prevents this
layout, but each needs its owner's answer before a release consumes the
binding:

- The existing release owner (`cli/go/.goreleaser.yaml`) builds `aw` from
  the frozen `cmd/aw` and `aweb-a2a-gw`. It builds no `aweb`, and its
  archives carry only `LICENSE*` and `README*`. Version 1 admits only an
  executable named `aweb`, until the host migration's own amendment. The
  binding goes into the release metadata of the executable that runs the
  unit, by the same `-X` mechanism that sets its version and commit.
- The framework's runtime closure is more than a wrapper. Its files come
  from its npm file set and its two runtime dependencies (`croner`, `yaml`),
  and `framework.bundle_sha256` covers all of those bytes. Host Node is
  outside it, pinned as described above.
- The stage is built from the locked package files themselves, as regular
  files and directories. npm's `node_modules/.bin` links and the source
  tree's alias links are not staged, so the whole closure is link-free. The
  packager and its archive checks refuse a setuid, setgid, group-writable or
  other-writable entry, as the ownership rule does.
- The canonical form is **The bundle digest** above. It uses
  `contentDigest`'s framing (`framework/lib/remote.mjs`). The resolver's
  checkout behaviour stays where it is: the root `.git` skip and alias mode
  are not part of the bundle form. The packager is JavaScript, in the
  release staging tooling, and the verifier is Go, in the native wake proof.
  They agree on
  [`framework-bundle-digest-v1.json`](../vectors/framework-bundle-digest-v1.json).

**Vector (proposed).**
[`standing-wake-service-v2.json`](../vectors/standing-wake-service-v2.json),
beside version 1's, and its digest form
[`framework-bundle-digest-v1.json`](../vectors/framework-bundle-digest-v1.json).

### 2.8.2 Private framework entries and the host interpreter (proposed amendment)

This draft amends section 2.8.1 for both-side review: the release coordination
owner, and the framework maintainer through OATS Integration, with Install
reviewing independently. Nothing is implemented from it, and it brings no
release dependency, tag or payload. Sources: coordinator `85742a3f`,
`142b093a` and `c88287ab`; framework maintainer `5bcea3f6`; AW Tests' reader
contract v3 (`7821dc97`, and its §8 agreement `8cbfce07`) and v4
(`80770d23`); Egress's packaging source fit at `0a1018f7` (decisions D1–D9)
and its same-release packaging proposal at `788f0895` (choices B1–B6);
framework maintainer `9c539c2c`, `f4b179ba` and `c84fcf00`; Install
`eb3d2aec` and `67f1b60b`. The release
coordination owner owns the release, and Wake owns the native launcher
design handoff.

**What a private entry is.** A private entry is a framework program that the
native executable runs to answer one of its own commands, and never offers
to an operator. The first is `org-source-read`, the write-free source reader
of `org check` (aweb-adyx.31). The amendment adds no public flag, no
environment selector and no launch route. The managed wake program of
section 2.8.1 is unchanged.

- **No fallback.** A private entry runs only from the verified bundle. There
  is no standby legacy runtime: no `oats` on `PATH`, no `@awebai/oats`
  package and no other framework copy. A failed preflight refuses.
- **What it leaves alone.** The embedded wake worker and the `channelstdio`
  bundle keep their own snapshot integrity: a private copy staged per run
  (`docs/wake-runner-integrity.md`). The no-temporary-file rule below binds
  private entries only.

**1. The same bundle, one preflight.** A private entry runs only from the
bundle at section 2.8.1's sibling layout, `<dir of ABS_AWEB>/framework/`.
The expected digest comes only from the executable's own release binding.
Private entries have no `--framework-bin` relocation, and they never read
`AWEB_WAKE_FRAMEWORK_BIN`. Before every launch, the executable runs one
preflight in this order. Each step completes before the next begins, and a
failed step refuses before anything after it.

1. The executable carries a release binding.
2. The bundle has section 2.8.1's layout and shape, and passes its
   ownership and permission rule.
3. The bundle's digest equals `framework.bundle_sha256`.
4. The supported range is read from the verified bundle (part 3).
5. The host-Node selection is read (part 3).
6. The selected interpreter is admissible (part 3). Nothing is executed
   before this step passes.
7. The version probe runs (part 3).
8. The probed version is checked against the range.
9. For a selector that runs host tools, each tool is admitted (part 3,
   host tools). No tool is executed by the preflight.

**What a refusal reports.** A refusal reports only what its completed steps
established, and names the step that failed (`details.step`).
- The bundle digest is reported only once step 3 has passed. Before that,
  the answer can carry only the expected value from the binding.
- The failing step's own observation is reported as observed, never as
  verified: the digest it computed, the version it found.
- The interpreter's facts appear only from the step that read them: the
  path from step 5, the version from step 7.

The managed starts and worker starts of section 2.8.1 run the same steps,
in the same order, with the pinned interpreter in step 5. Their receipt and
error semantics do not change (part 4). As in section 2.8.1, the cost is one
full read of the staged closure per launch. No proof is cached, because a
cached proof would be a trust input. The real foreground cost is recorded
on each platform, with no budget set.

**2. The launch.**

- **Argument vector:** exactly `[ABS_NODE, ABS_FRAMEWORK, SELECTOR]`.
  `SELECTOR` comes from a closed list compiled into the executable, and the
  launcher refuses any other. No request data, path, identity or secret is
  ever in argv. The selectors are disjoint from every argument the managed
  worker passes.
- **Working directory:** `/`. No entry depends on its working directory.
- **Streams:** stdin carries the request, stdout the answer, stderr
  diagnostics only (part 4).
- **Process group:** the entry runs in a process group of its own, so a
  timeout ends the whole group.
- **Environment.** It is built from nothing, as section 2.8's unit
  environment is. It holds exactly these variables:
  - `PATH`: for a selector that runs host tools, exactly the real
    directories of the tools admitted at step 9. For one that runs none,
    `PATH` is empty. Node and framework code are never looked up on it.
  - `HOME`: the caller's, because the reader's default cache root is under
    it (`~/.cache/oats/remotes`). This is data, not code.
  - `OATS_REMOTE_CACHE`: the caller's, verbatim, only when it is set. It is
    path data, not code. The rule is set out under "The cache root",
    below.
  - `TMPDIR=/dev/null/aweb-no-temp`: a path that can neither exist nor be
    created, so any temporary file fails at once instead of being written.
  - `NODE_DISABLE_COMPILE_CACHE=1`: the framework enables Node's compile
    cache under `~/.oats` (`framework/lib/compile-cache.mjs`). That cache is
    a write, and Node honours this variable before any framework code runs.

  Nothing else is passed. In particular there is no `NODE_OPTIONS`,
  `NODE_PATH`, `NODE_COMPILE_CACHE`, `NODE_EXTRA_CA_CERTS`, `NODE_ICU_DATA`,
  `NODE_REPL_EXTERNAL_MODULE`, `NODE_PRESERVE_SYMLINKS`, `NODE_V8_COVERAGE`,
  `OATS_*`, `AWEB_*` or `GIT_*`. Node is given no option flags.
- **Module search.** For each selector, the packager computes the static
  closure from that selector's entry module. It refuses the closure when a
  specifier resolves outside the bundle or to anything but a regular file
  inside it, or when the closure holds a non-literal dynamic `import()` or a
  `require`. Because step 3 proves the bundle unchanged at launch, Node never
  consults a `node_modules` above the bundle.
- **The fit at the anchor.** Measured on the framework at `59dd0776`. The
  read-only session of PR #393 at `b149b34a` adds no import. At `baee0187`
  it adds one direct import, `remote.mjs` → `instance-git.mjs`
  (`readOnlyGitEnv`), which was already in the closure through
  `worktree-hooks.mjs`, so the closure below is unchanged. It is remeasured
  at the entry's real head, not assumed.
  - **The reader's parsers** are `remote.mjs`, `packages.mjs`,
    `workspace.mjs` and `resolve.mjs`. Their static closure is 26 modules.
    It holds one bare specifier, `yaml` (2.9.1 in `package-lock.json`,
    imported by `config-data.mjs` and `workspace.mjs`), which the bundle's
    own `node_modules/yaml` resolves. It holds no dynamic import and no
    `require`.
  - **The whole CLI** adds `croner` (10.0.1, `lib/schedule.mjs:31`). It
    also has four non-literal dynamic imports, all outside the reader's
    closure:
    - `lib/host-run-child.mjs:31`, which imports a path taken from its
      argv. It can never be in a private entry's closure.
    - `bin/oats.mjs:3841`, `:4514` and `:4532`, which are
      `import.meta.url`-relative. The last one is the experimental tools,
      absent from the published file set.
  - These are why the rule is per selector, not per bundle. The kernel's
    literal lazy imports (`lib/hot-reads.mjs:41-65`, `bin/oats.mjs:56-75`)
    resolve inside the bundle.
- **Bounded reads, without deadlock or a second run.** The caller writes the
  request to stdin from its own goroutine, then closes stdin, so a child that
  never reads cannot block it. stdout and stderr are drained concurrently by
  separate goroutines from the moment of start. stderr past its 64 KiB is
  discarded and counted, and never ends the entry.
- **Ending an entry: one order for every reason.** The time limit, the first
  stdout byte past the limit, and a broken stream (a failed write of the
  request, or a read error on stdout or stderr) each end the entry in the
  same order. No reason needs different handling: in every case the entry is
  write-free, and the caller keeps draining while it waits.
  1. The reason is fixed at the moment it is decided. Nothing that happens
     during cleanup changes it. What cleanup finds is reported beside it
     (`details.cleanup`).
  2. The entry's process group is sent `SIGTERM`.
  3. The caller keeps draining both streams and discards what it reads.
  4. It waits for the entry to exit for at most `TERM_GRACE_MS +
     EXIT_GRACE_MS + 300 ms`: 2 500 ms with the framework's values
     (`TERM_GRACE_MS` = 2 000 ms in `lib/process-group.mjs`, `EXIT_GRACE_MS`
     = 200 ms in `lib/remote.mjs` at `b149b34a`). This is the entry's own
     cleanup, below, plus 300 ms.
  5. If the entry is still there, its group is sent `SIGKILL`.
  6. The caller drains to EOF for at most 1 s more. If it reaches EOF, it
     closes its ends; if it does not, it closes them and reports
     `cleanup: "undrained"`. It then reaps the entry.
  - The version probe has the same order, with its own 10 s limit and 64
    bytes, and stdin `/dev/null`.
  - Whatever the outcome, an entry is started at most once per command.
- **The entry's half: the existing owner, no new killing mechanism.** The
  kernel starts every git detached, as the leader of its own process group
  (`runGit`, `lib/remote.mjs:427`; the `cat-file --batch` readers, `:2452`,
  at `59dd0776`). So the git groups are not in the entry's group, and the
  launcher's group signals alone never reach them.
  - Their owner is the read session. On `SIGTERM`, or an error on stdin or
    stdout, the entry's handler calls `session.close()`. That stops the
    queue, aborts every running git (each git group gets `SIGTERM`, then
    `SIGKILL` after `TERM_GRACE_MS`) and ends every batch reader.
  - The entry then exits nonzero, with no envelope. Node's exit path runs
    `reapOnExit`: every git still live gets `SIGTERM`, a synchronous
    `EXIT_GRACE_MS`, then `SIGKILL`.
  - This is AW Tests' v4 §5, the entry's half. The framework's ordinary git
    cancellation is not changed.
- **When that cleanup cannot run.** If the entry dies before its handler
  completes (it reaches step 5's `SIGKILL`, or crashes), neither
  `session.close()` nor `reapOnExit` runs. Its detached git groups are then
  outside every owner, and they outlive it.
  - No bound on their lifetime is claimed. Neither EOF nor the group kill
    contains them. What is expected to end them is their own pipes to the
    dead entry:
    - a `cat-file --batch` reader reaches EOF on stdin;
    - a git that writes gets `SIGPIPE`;
    - otherwise, a read-only local command ends when its read completes.

    That expectation is stated, not proven, and no containment rests on it.
  - The evidence owed is the forced-kill control (Proof). The entry is
    killed with `SIGKILL` while git is mid-read. For every git pid recorded
    by ancestry, the control records whether it survived the kill, when it
    ended, and what it wrote, against the write snapshots. That record is
    reported as found, whatever it shows. It changes no claim here.
  - The maintainer accepts this, with no containment promised, until those
    survivor measurements exist (`79d0dfde`). Any further group mechanism is
    a separate decision.
  - Containing it would mean keeping the read-only mode's git in the entry's
    group, or a subreaper. Either is a new mechanism, and so a separate
    maintainer decision, not proposed here.
- **The launcher's guard.** `framework/aweb-framework` is an extensionless
  ES module in the bundle's `"type": "module"` scope. It imports, statically,
  only `node:` built-ins and `lib/node-version.mjs`, the same check
  `bin/oats.mjs` runs first (aweb-adyk.2.1). After that check passes, it
  imports the selector's entry module dynamically.
  - It never enables the compile cache: that is `bin/oats.mjs`'s own step,
    which a private entry never runs, and `NODE_DISABLE_COMPILE_CACHE=1` is
    set as well.
  - Node loads an extensionless file in the framework's `"type": "module"`
    scope as ESM. A CI probe shows it, with no dependencies installed:
    Framework launcher probe run 47460646335, ref
    `agents/aweb-expert-wake-fixes-launcher-probe` at `6ee95a9f`, Linux,
    Node 22.13.0, 22.23.5, 23.4.0, 23.11.1, 24.22.3 and 25.9.0. Section
    2.8.1's name `aweb-framework` stands. That probe ran the launcher's
    shape, the guard and then a dynamic import, not its final bytes. The
    control in Proof stays for those bytes.

**3. One host-Node selection.** One rule selects the host interpreter, for
every framework entry: foreground private entries, `wake service install`,
managed starts and worker starts.

- **The selection** is one canonical absolute path. The normal install of a
  release chooses it once and records it. No entry looks Node up for
  itself.
- **Where it is chosen.** The placer of Egress's proposal chooses it at
  placement (`788f0895` §3.1–3.2), as one of its steps. The rule is the real
  path of the Node the installing operator's environment runs:
  - `install.sh` resolves `node` on its `PATH`;
  - `install.js` uses its own `process.execPath`, the Node running the npm
    postinstall.

  The placer only selects. The native executable checks the selection at
  every use (admissibility, the probe and the range, below), so there is
  one checking implementation. Running the placer again chooses again.
- **The record:** `<root>/framework-node.json`, at the root of the placed
  releases (`<root>/releases/<id>/…`), outside every sealed `<id>`. It is
  shared by the releases under that root, and each use checks it against
  its own release's range. Its content is
  `{"schemaVersion": 1, "path": ABS_NODE, "version": "vX.Y.Z"}`, a closed
  object decoded strictly, with no duplicate members.
  - It falls under section 2.8.1's ownership and permission rule.
  - It is outside the digest, because it is written on the host at
    placement.
  - It names a selection and is never a trust input: every use rechecks the
    path as below.
  - `version` is readback of what was observed when the record was written,
    never compared for equality.
- **Foreground** entries read the record of the root their placed release
  is in. A missing or malformed record refuses, naming the reinstall, and
  never falls back to `PATH`.
- **When Node moves.** A Node whose real path changes, as a Homebrew upgrade
  moves its versioned cellar path, is retargeted. Foreground entries and the
  managed recheck both refuse it, as section 2.8.1 refuses a retargeted
  path. The remedy is to run the placer again, and for a unit, to reinstall
  it. That is the cost of pinning the canonical path. It is named here, not
  hidden.
- **Wake.** This replaces one sentence of section 2.8.1. `install` no longer
  takes `node` from the operator's `PATH`: it takes the record's path. It
  runs the same checks and pins the path as `--framework-node ABS_NODE`,
  exactly as version 2 does. The program, the receipt, `wake_service_path`
  with the `E_NODE_UNSUPPORTED` reason, `daemon.launch_failure` and the
  managed recheck of the pinned path are unchanged. A later reinstall of the
  release changes a running unit only when the unit is reinstalled.
- **Admissibility, before anything is executed:**
  - the path is absolute, and its real path equals it;
  - it is a regular file with the owner execute bit;
  - it, and every directory above it, is owned by the operator or by root;
  - none of them is writable by group or others, or has setuid or setgid.

  An admissible replacement at the same canonical path by its trusted owner
  is accepted, as section 2.8.1 accepts one. A path whose real path no
  longer equals the recorded or pinned one is refused.
- **The probe:** `[ABS_NODE, "--version"]`, with an empty environment,
  working directory `/`, stdin closed and a 10 s limit.
  - stdout is read to at most 64 bytes, and must match
    `^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\n$`, so a
    pre-release is refused.
  - stderr is discarded and counted.
  - Any other result is an unusable interpreter.
- **The range** has one source of truth: `engines.node` in the framework
  package's own `package.json` inside the verified bundle, today
  `^22.13.0 || >=23.4.0`. `lib/node-version.mjs`'s `SUPPORTED_NODE` is the
  same string, held equal by a unit test (aweb-adyk.2.1, candidate
  `e8e63bce`).
  - The accepted grammar is alternatives joined by ` || `, each
    `^MAJOR.MINOR.PATCH` or `>=MAJOR.MINOR.PATCH`, with npm's meaning
    (`^X.Y.Z`, X > 0, is `>=X.Y.Z <X+1.0.0`).
  - The packager refuses any other value, and so does preflight step 4.
  - The native preflight and the in-bundle guard parse the same file with
    the same grammar, against one shared vector (proposed:
    `framework-node-range-v1.json`).
  - The guard compares `process.versions.node`. aweb-adyk.2.1 replaces the
    major-only check, which admitted 22.0–22.12 and 23.0–23.3. It also
    moves `bin/oats.mjs`'s framework imports after the check.
- **The refusal** is `E_NODE_UNSUPPORTED`. The native preflight gives
  `details: {found, range, path}`. The guard gives `{found, range}`, the
  shape aweb-adyk.2.1 gives every CLI path. Its wrapping is set out in
  part 4.
- **Readback.** On success, the calling command's JSON answer carries the
  `framework` facts it verified: `{bundle_sha256, node: {path, version}}`.
  On failure, its error details carry only the facts that the steps before
  the failure established (part 1). `version --json` and the managed
  wrappers stay unchanged, as section 2.8.1 says.
- **Host tools, and the boundary this launch does not establish.**
  - A selector that runs host tools declares them. `org-source-read`
    declares `git`.
  - **Admission.** Step 9 resolves each declared tool once on the caller's
    `PATH`, to its real path. It applies the interpreter's admissibility
    rule (canonical path, regular executable, owner the operator or root, no
    group or other write on it or any directory above it). The entry's
    `PATH` is then only that tool's real directory. This establishes which
    binary the entry can run, under which ownership, and nothing more.
  - **The name the entry runs.** The framework runs git by name (`git`),
    found on `PATH`. A tool is therefore admitted only when its real path's
    basename is the declared name, and `<real directory>/<name>` is that
    same file (device and inode).
    - A `git` whose real target has another basename is not eligible for
      this private entry. It is refused at step 9, naming its path. Examples
      are a multi-call binary, or a versioned file such as `git-2.47`.
    - This is a named prerequisite of the offline check, not a change to
      what the framework supports. A start, and every other framework
      command, keep running `git` from `PATH` as they do today.
    - There is no fallback to another `git`, and no rename or wrapper is
      made: that would be a temporary file.
    - If such hosts turn out to matter, the one route is a private option
      on the read-only session that takes the admitted path, as its own
      reviewed framework change (the maintainer, `79d0dfde`).
  - **What the launch does not prove.** The launch does not prove that the
    reader makes no network call or write. That rests on three things that
    exist today:
    - the reader's own offline, read-only session;
    - the framework's git environment (`gitEnv`, `GIT_NO_LAZY_FETCH=1`), and
      `--no-optional-locks`, `gc.auto=0` and `maintenance.auto=false` on
      every cache-repository call;
    - a qualification that the entry still owes: the reader run in CI, in
      a child with no network (`unshare -rn`), checked against content-and-
      mode snapshots, and enforced. It is required evidence for the entry,
      and does not exist yet. A local skip is a skip, not a proof.
  - **The supported prerequisite: git 2.45 or later.** `GIT_NO_LAZY_FETCH`
    arrived in 2.45 (`PARTIAL_FETCH_GIT`, `remote.mjs:211`). An older git
    reading a partial cache could fetch a missing object on its own. The
    read-only mode refuses a partial cache that its git cannot read,
    `E_REMOTE_UNREADABLE {reason: "old-git", version}`, using the framework's
    existing version probe as the one source. That refusal is specific to a
    partial cache: an older git reading a whole cache is not refused. The
    native side does not duplicate the constant.
  - **git's configuration is isolated by the reader's read-only mode,** not
    trusted. In that mode the framework runs git with its own short
    environment: system and global configuration off, and no lookup of an
    SSH command (`core.sshCommand`). That mode also refuses, with a typed
    error, a partial cache that a git older than 2.45 cannot read.
    These are framework changes, owned by AW Tests in PR #393 under the
    maintainer's review (`f4b179ba`). `HOME` and `OATS_REMOTE_CACHE` are
    passed for the cache root only. The write snapshots still cover it.
- **The cache root: one selection, shared with startup.** The framework's
  startup selects the remote cache as `OATS_REMOTE_CACHE`, resolved, when it
  is set and not empty, and otherwise `~/.cache/oats/remotes`
  (`remoteCacheDir`, `bin/oats.mjs`; `defaultCacheRoot`,
  `lib/remote.mjs:625`; at `b149b34a`; AW Tests' finding `e1450a76`).
  The private entry must read the cache the operator's own framework uses,
  so it takes the same selection. It takes it from the same code, never
  from a copy of the rule.
  The maintainer decided this (`79d0dfde`):
  - **The native side does not select.** It passes `HOME`, and
    `OATS_REMOTE_CACHE` verbatim, only when it is set in its own
    environment, as the selector's one named data variable. No other
    `OATS_*` variable is passed. The native side never interprets, derives
    or opens the path. There is no Go fallback.
  - **One selector.** One shared framework function, `remoteCacheDirOf`,
    selects the cache root (aweb-adyx.31.3, PR #395 at `0aa18b81`). It
    replaces both copies of the rule, startup's (`bin/oats.mjs`) and the
    read server's (`lib/reader.mjs`), and changes neither one's selection.
    The entry applies it to its own environment.
  - **The entry interprets the value.** The entry, not the shared selector,
    refuses a relative `OATS_REMOTE_CACHE`, with a typed refusal whose
    details name the value's fault. The reason is that the entry's working directory is
    `/`, so a relative value would resolve elsewhere than in the caller's
    shell. There is no fallback to the default or to anything ambient.
  - **Trusted path data.** The launcher checks nothing about the path, and
    the framework checks no ownership of the cache root, at startup or in
    the read-only mode (the maintainer's decision). Startup reads the cache
    with no such check, and a check in the read-only mode alone would make
    `org check` refuse a cache that startup still reads and runs from.
  - **The deployment's two files.** The deployment is trusted path data,
    as the cache root is, and is used exactly as given (v3 §7.5). The entry
    opens `<deployment>/oats-lock.json` (`readLockIfPresent`) and
    `<deployment>/oats-local.yaml` (v10 §2.1), each once and by that path.
    It also checks whether `<deployment>/oats-config.yaml` exists, startup's
    legacy marker.
    - A link at either file is followed, as startup and `readLockIfPresent`
      follow it. The confinement is in the paths the entry names: it never
      names a parent, sibling or default deployment, and never walks. A link
      the operator placed in their own deployment is the operator's
      declaration, not a read the entry chose.
    - The control proves it by trace, not by permissions. With a readable
      parent `oats-local.yaml`, an absent or removed selected file, and the
      filesystem calls recorded, no call names any path but those three, and
      no repository is observed.
  - **Readback.** The entry's result reports the cache root it read, and
    its basis, in a required top-level member `"cache": {"root", "basis"}`.
    `root` is an absolute path within the path bound. `basis` is
    `"OATS_REMOTE_CACHE"` or `"default"`. An empty `OATS_REMOTE_CACHE` is
    `default`, as startup treats it. The default's root comes from the
    framework's own `defaultCacheRoot`, not a copy. The decoder admits
    exactly these two members. Anything else in `cache`, or `cache`
    missing, is `result-shape`.
  - **A relative value** is refused by the entry with its own code,
    `E_CACHE_ROOT_INVALID`, `details: {v, variable: "OATS_REMOTE_CACHE",
    fault: "relative"}`. A cache root is part of the environment, not of
    the request, so it is not `E_REQUEST_INVALID`.
  - **macOS.** `/usr/bin/git` is the system trampoline to the
    root-administered developer tools that `xcode-select` chose.
    `DEVELOPER_DIR` is not passed.
- **The interpreter of the embedded runners.** The wake channel-core runner
  (`cli/go/aweb/internal/wake/channel_core_runner.go:352`) and
  `channelstdio` (`cli/go/aweb/internal/channelstdio/runner.go:49`) each
  call `exec.LookPath("node")`. The frozen `cli/go/internal/wake` copy is not
  touched. Under this rule they take the one selection
  instead: the pin when managed, the record in the foreground. That is the
  shared interpreter owner. Their snapshot staging, its temporary copy and
  their integrity checks do not change.

**Platforms, the executable and the component version.** This part answers
the concerns in Egress's packaging fit.

This part fits Egress's same-release packaging proposal (`788f0895`). None
of it is a shipping decision.

- **The placed pair.** A release is placed as `<root>/releases/<id>/aweb`
  with `framework/` beside it, sealed read-only. An upgrade places a new
  `<id>` and moves the public link; an old unit keeps its old pair.
  - A private entry finds its bundle from the real path of the running
    executable (`os.Executable`, resolved). It runs from the release that
    executable belongs to, with no basename rule of its own.
  - The physical `aweb`, behind a public `aw` link at the cut, satisfies
    version 2's basename rule as written.
- **The added placed-install precondition.** Private entries run only from a
  **placed** executable, by Egress's detector (`788f0895` §5): its directory
  is the `<id>` its own stamps derive, `framework/` is present, and the
  ownership rule holds. An unplaced one refuses as `framework_entry_failed`,
  phase `preflight`, step `placement`, naming installation through the
  archive or npm path. Unplaced executables are the npm shim fallback, a bare
  binary and a `go install`. This precondition is B3, open for review; the
  wake unit's own version of it is the same choice.
- **Retention.** A release a unit names is never removed (B6). The Node
  record is outside every `<id>`, so retention never touches it.
- **What Egress checks against both installers and retained pairs.** The
  root Node record and the placed-install line are packaging proposals.
  - **Each root has its own record.** Each root is written by the placer
    that owns it: `install.sh` for its user or system root, `install.js`
    for `<npm prefix>/lib/aweb`. A record is replaced with a write to a new
    file and a rename, at placement, which is outside any entry.
  - **A retained older pair keeps its unit's pin.** A managed unit's program
    pins its interpreter, so a later record changes no running unit.
  - **Foreground use of a retained older release.** It reads the current
    record and checks that Node against its own release's range. When a
    re-placement selected a Node outside that range, foreground use of the
    older release refuses, with no fallback.
  - These are to be checked against both installers' real behaviour before
    any of it is relied on.
- **The runtime version, and the capability pin.**
  - `component_version` means the bundled runtime: `framework/package.json`
    `version` (`@awebai/oats` 0.70.8 at `59dd0776`), advanced at release
    preparation. That is the maintainer's reading, and Egress's B4.
  - The `oats.framework` capability package stays an external pin. Its
    catalog entry (`package-catalog.json`, url, ref and path) is inside the
    bundle, so `bundle_sha256` binds it. Its content is verified by the
    framework's own Git resolution, as it is today, and needs no binding
    field. No check in this amendment reads either version: the executable
    and the bundle are paired by the digest alone.
- **The closure.** The staged closure holds the lock-pinned bytes of `yaml`
  2.9.1 and `croner` 10.0.1, and the digest covers them. Equality across
  targets is measured by Egress's per-target receipts (`788f0895` §4.3),
  not assumed.
- **Package scope.** The bundle is never published as a package of its own:
  there is no publication to `@awebai/oats`. It ships only inside the
  release's own archive and platform package, under names B1 sets.
- **Windows (D5, B5).** As written, this amendment is POSIX: owners, modes,
  process groups and `/dev/null`. Windows is not silently dropped. Until a
  Windows rule is agreed, a private entry on Windows refuses by name
  (`framework_entry_failed`, phase `preflight`, step `platform`). Whether
  Windows gets a bundle, or the refusal stands, is D5 and B5.

**4. One request, one envelope, bounded streams.**

- **stdin:** one JSON document, the selector's own versioned request. Its
  limit is the selector's. The executable builds the request and never sends
  one over the limit. The entry reads at most limit + 1 bytes and refuses
  anything over.
- **stdout:** exactly one JSON object in the framework's existing envelope,
  `{"schemaVersion": 1, "ok": true, "result": …}` or
  `{"schemaVersion": 1, "ok": false, "error": {"code", "message", "details"?}}`,
  followed by at most one `\n`. The caller decodes strictly:
  - UTF-8, with no BOM;
  - no duplicate member at any depth;
  - the envelope's members closed;
  - `ok` agrees with the exit status (0 with `true`, 1 with `false`);
  - the whole of stdout within the selector's answer limit, read to at most
    limit + 1 bytes.
- **stderr** is diagnostics only. It is drained continuously into a
  64 KiB buffer, never parsed and never carried into an answer. Its byte
  count and whether it overflowed are kept.
- **Time:** each selector has a limit. At the limit, the entry is ended in
  part 2's order.
- **Outcomes.** The caller tells apart the outcomes of section 1.2: preflight
  refused (the entry was never started), could not start, timed out or
  signalled, malformed, a typed error, and a result.
  - Malformed has a closed reason: `empty`, `over-limit`, `extra-output`
    (any byte after the one document and its newline), `not-json`,
    `duplicate-member`, `envelope-shape`, `result-shape` (the selector's
    payload is outside its closed form or its field bounds, part 5), or
    `exit-mismatch`.
- **Signals.** How the entry ended decides the outcome before its output is
  read.
  - **Ended by the caller's own order** (part 2) after a decided timeout,
    over-limit or broken stream: the decided reason, whatever the exit
    status or signal.
  - **Ended by a signal the caller did not send** (`SIGSEGV`, an
    out-of-memory `SIGKILL`, a signal from outside): phase `signalled`,
    reason the signal's name.
    - Its stdout is never used, even when it holds a whole envelope.
    - When the signal is `SIGTERM` and the entry's handler ran its cleanup,
      that changes nothing.
  - **Exited nonzero** with an envelope whose `ok` is `false`: the typed
    error. Exited nonzero any other way: `malformed`.
  - In every case there is no retry, no second run and no fallback.
  - For a malformed answer the caller keeps the stdout byte count, the
    sha256 of the bytes read and the stderr count, never the content.
  - There is no retry, no second run and no fallback.
- **The wrapper.** In the foreground, every outcome other than a result is
  one error of the calling command: `framework_entry_failed`, exit 1, with
  `details: {selector, phase, reason, …}`. `phase` is one of `preflight`,
  `start`, `timeout`, `stream` (a broken stream), `signalled`, `malformed`
  or `error`. Over-limit is `malformed` with reason `over-limit`.
  - Phase `error` means the entry ran and refused the request. The entry's
    own codes are private, between the executable and the bundle. The
    public answer carries the phase and a reason from one closed map, keyed
    by the envelope error's `code` alone, never by its text:

    | The entry's refusal `code` | Phase | Public `reason` |
    | --- | --- | --- |
    | `E_REQUEST_INVALID` | `error` | `request-refused` |
    | `E_DEPLOYMENT_INVALID` | `error` | `deployment-refused` |
    | `E_CACHE_ROOT_INVALID` | `error` | `cache-root-refused` |
    | `E_NODE_UNSUPPORTED` (the guard) | `error` | `E_NODE_UNSUPPORTED`, with `{found, range, path}` |
    | any other code, in a well-formed refusal | `error` | `unmapped-refusal` |

    - No private code and no message is passed through. A code the map does
      not know is never guessed at, so a new framework code cannot reach a
      public answer unreviewed.
    - An `ok: false` envelope that is not a well-formed refusal (no code, or
      an error that is not the kernel-code shape) is phase `malformed`,
      reason `result-shape`. So are `E_NODE_UNSUPPORTED` details that are not
      `{found: string, range: string, path: absolute string}`.
    - "The entry refused this request" stays distinct from "the entry did
      not run" and from "the answer was malformed".
  - An unsupported interpreter found at preflight is phase `preflight`, with
    reason `E_NODE_UNSUPPORTED` and its `{found, range, path}`.
  - The managed wrapper stays `wake_service_path` and
    `daemon.launch_failure`, unchanged.

**5. `org-source-read`, with AW Tests and the framework maintainer.** This
part is proposed, pending AW Tests' agreement and the maintainer's.

- stdin is AW Tests' request exactly (v3, as v4 to v8 amend it), with
  `v: 8`. Any other `v` is refused, `E_REQUEST_INVALID`, `details.v`.
- `result` is that contract's result object exactly. The caller checks that its `v`
  equals the request's.
- A request refusal (v3 §7.4) is the envelope's own error, exit 1, code
  `E_REQUEST_INVALID` or `E_DEPLOYMENT_INVALID` (the kernel-code shape), with
  `details.v`.
- The envelope versions only itself; the payload versions itself.
- Every `message`, in result rows, resolutions, problems and the envelope's
  error, is untrusted diagnostic text (v4 §3). It is shown escaped, and it
  never decides anything. Only typed codes, keys and closed fields decide.
- The limits are 64 KiB for the request and 64 MiB for the whole stdout. The
  reader's aggregate bound is counted on the whole envelope.
- **Accounting at the source, and outside it.** An item or a row over its
  own bound becomes a typed `incomplete` row (`over-budget`, with `limit`),
  and the reader marks rows incomplete before the encoded envelope would
  pass 64 MiB. A result made only of incomplete rows always fits, because
  the request allows at most 64 + 64 rows. Each such row is bounded field
  by field, below, so the worst case is under 4 MiB. Only an outer answer over the limit is `malformed`
  (`over-limit`), and it is never parsed.
- **Every field of a failure row is bounded,** so the worst case is
  computed, not assumed. These are the fields of v3 §7.1's `incomplete` and
  `not-verified` rows, repository and package. The caller checks each bound,
  and a field over its bound is `malformed`, reason `result-shape`.
  - Agreed with AW Tests (v4 §3, v3 §7.1 and `9a89a6b2`, to be recorded
    in their next paper), and carried by the maintainer (`79d0dfde`).
  - **At the source: an oversized pin.** v3 §7.1's `incomplete` package
    row carries the full pin, and this table forbids an oversized one. So a
    lock entry whose `pin.source` or `pin.path` is over 1 024 bytes is one
    closed variant of that row, the only package row without a `pin`:

    ```
    { "id": <as sent>, "version": <as sent>, "lock": "<the request's deployment>/oats-lock.json",
      "status": "incomplete", "reason": "over-budget",
      "limit": { "name": "field-bytes", "field": "pin.source" | "pin.path", "value": 1024 },
      "message"?: <at most 300 bytes, untrusted> }
    ```

    - It has no `pin`, `corrupt`, `souls`, `capabilities`, `problems` or
      `why`. `lock` is required, and the caller checks that it equals the
      request's deployment plus `/oats-lock.json` (v3 §7.5).
    - The producer emits it when the entry's source or path is over 1 024
      bytes, naming the first of `pin.source`, then `pin.path`.
    - Nothing is truncated or substituted: half a source is a wrong source.
    - `field-bytes` is a third closed `limit.name`. It is not an item count,
      and `pin.source` is not a path, so neither existing name fits.
    - Only source and path can be valid and still over their bound. The
      lock's validation bounds a commit and an integrity to their digest
      forms (`lib/packages.mjs`), so an oversized or malformed commit or
      integrity is an invalid lock: every package row is `not-verified`,
      `why: "lock-invalid"`, the existing outcome.
    - **A lock path over 1 024 bytes is a request refusal, not a row** (AW
      Tests' ruling). The lock path is fixed by the request before anything
      is read, and every package row carries it. So when the deployment plus
      `/oats-lock.json` is over 1 024 UTF-8 bytes, the entry refuses the whole
      request, `E_REQUEST_INVALID` (public: `request-refused`), with no rows.
      At 1 024 bytes exactly it is accepted. v3 §7.4's request row gains this
      bound.
    - **A requested entry whose `path` is not a wire path** (absolute, or
      with an empty, `.` or `..` segment, by the segment rule the producer
      returns paths in) is that row's own `not-verified`, `why:
      "path-invalid"`. The other rows of the same lock keep their outcomes.
      - `path-invalid` is its own member of the closed `why` set, because
        `lock-invalid` means the framework's validator refused the whole
        lock, and every package row then carries it. One bad entry must not
        read as a broken lock.
      - The raw path is never in the envelope. The row has no `pin`.
      - Its choice fails the gate (v9 §1.2): `unresolved`, `E_PACKAGE_MISSING`,
        `not-verified`. No manifest and no package path is read.
      - It is checked by segments over the lock's bytes as read. Provenance
        is not rewritten, and startup's lock validator is unchanged.
      - A lock that `validateLock` refuses stays the separate, whole-lock
        case: every package row is `lock-invalid`.
    - **Precedence, by phase:**
      1. the request bound first (no rows);
      2. the lock's validity, per lock: an invalid commit or integrity
         anywhere makes every package row `lock-invalid`, even with a source
         over 1 024;
      3. each requested entry's path shape: `path-invalid` for that row
         alone, even when its pin is also over a byte bound;
      4. the per-entry `field-bytes` check, source before path;
      5. verification, and any read of a package path;
      6. the row's enumeration bounds.

      One row reports one limit.
    - The caller's decoder accepts a package row without a `pin` only in
      this shape. It refuses as `result-shape`: `field-bytes` with a `pin`;
      `field-bytes` without `lock`; a `field` outside the two; a `value`
      other than 1 024; `field-bytes` on a repository row; and a pinless
      package row with any other reason or limit.
    - An oversized field in an otherwise ordinary returned row is
      `result-shape`: that check is for a row the reader did not bound.
    - v3 §7.1's "the full pin on an incomplete row" gets this one exception,
      and v3 §7.4 the lock-path bound, both written by AW Tests in v5.
  - **The diagnostic reasons** (AW Tests' reader contract v8 §4, sha256
    `29e5512c…`, and the release maintainer's two producer rules,
    `293b2c46`). These apply on repository rows and on package `incomplete`
    rows, which keep their `pin`. The decoder admits, beside the existing
    reasons:
    - `git-failed`, with `status_code` (an integer 2..255, or null), `signal`
      (`^SIG[A-Z0-9]{1,12}$`, or null) and `start` (`^E[A-Z0-9_]{1,62}$`, or
      null). All three keys are present, and at most one is non-null. All
      null means nothing usable was reported.
    - `timeout`.
    - `unknown`, only with `cancelled: true`. The normal cancellation aborts
      the entry with no rows.
    - `old-git`, with `git_version` (`^[0-9]{1,4}\.[0-9]{1,4}[0-9A-Za-z.+_-]{0,56}$`,
      or null), the key present. aw names the needed version from the reason,
      so the row carries no `git_needed`, and the framework's constant is not
      frozen into the wire.
  - **`workspace-unread`** (AW Tests' reader contract v10 §2.1), on
    repository rows only. With a deployment supplied, each requested
    repository is observed under the ref that the deployment's declaration
    gives it. When that declaration cannot be used, every repository row is
    `incomplete`, `workspace-unread`, with `fault`:
    - `local-missing`, `local-invalid` or `host-invalid`, with no `host`;
    - or `host-unread`, with a required `host`: the workspace host's own
      typed diagnostic. `host` is decoded by exactly the closed rules above:
      one of `not-cached` (with `corrupt: true` or without it), `old-git`
      (with `git_version`), `timeout`, `git-failed` (with its three keys),
      `damaged`, `cache` or `unreadable`. Defensively, it may also be
      `unknown` with `cancelled: true`. It carries no `message`.
    - **A `workspace:` ref that names a member, not a host,** is
      `host-invalid`, in the existing shape. A start follows such a member's
      membership to its real host (`discoverOrStandalone`). The reader does
      not: there is no redirect, no enumeration of the member, no second
      host and no retry under a default. This is a stated difference from a
      start, for a supported kind of deployment, so it is visible: the
      control asserts the rows and the fault, and the docs of `org check`
      say it. Package rows keep their lock path.
    - **`host-invalid` covers both cases,** a host whose
      `oats-workspace.yaml` is missing or invalid, and a `workspace:` that
      names a member. One fault was chosen (aweb), so aw cannot tell them
      apart, and its remedy must be true in both.
    - If such deployments later need the check, the route is one shared
      function extracted from `discoverOrStandalone`, in its own commit,
      with the extra reads admitted into §2.1 by both sides. It is not part
      of this entry.
    - aw renders the remedy from `fault` and `host.reason` alone:
      - the deployment's local file, for the two `local-` faults;
      - for `host-invalid`: the workspace could not be read from the
        repository `workspace:` names, so these repositories were not
        checked (the offline check's "not checked" outcome, with its own exit
        code). It names both causes: that repository's
        `oats-workspace.yaml` is missing or invalid, or `workspace:` names a
        member, which a start follows to its host and `org check` does not.
        It never tells the operator to change `workspace:`, since a
        deployment points at a member when its operator cannot read the
        host;
      - bring the host into this host's cache, for `not-cached`;
      - upgrade git, for `old-git`;
      - retry, for `timeout`;
      - this host's cache of the workspace host, for the rest.
  - **A resolution's `unresolved`** is `{code, reason, message?}`, plus
    `repoKey` in one case (AW Tests' reader contract v16 §1 item 5).
    - `code` matches `^E_[A-Z0-9_]{1,62}$`.
    - `reason` is closed **per code**. Each pair has a defined remedy, which
      aw renders from `code` and `reason` alone:

      | `code` | `reason` | Remedy |
      | --- | --- | --- |
      | `E_NOT_A_MEMBER` | `not-listed` | the repository was outside the sources supplied to this check; it says nothing about the workspace's membership |
      | `E_NOT_A_MEMBER` | `not-read` | the requested source was not available: source-unavailable, never a pass |
      | `E_PACKAGE_MISSING` | `not-verified` | the selected package was not verified, so no manifest was read |
      | `E_PACKAGE_MISSING` | `undeclared` | declare the package |
      | `E_PACKAGE_MISSING` | `no-lock` | run with a deployment that has a lock |
      | `E_PACKAGE_MISSING` | `no-catalog` | record the package's URL in the lock with `oats sync`; the reader takes no catalogue input |
      | `E_PACKAGE_MISSING` | `ambiguous` | keep one of the packages that provide it |
      | `E_WORKSPACE_SCHEMA` | `manifest-contract` | the capability's manifest |
      | `E_REMOTE_UNREADABLE` | a row reason of the §4.2 projection | that reason's remedy |
      | any code | null | the capability was not resolved, with no guess |

    - `ambiguous` is a typed projection, the smallest one: the reason
      value alone, never the candidates. It is sent when the framework's
      `details.ambiguous` is a list of at least two ids. The list is never
      sent, and the message is never parsed.
    - `E_REMOTE_UNREADABLE` takes its reason through §4.2's total map, so an
      unmapped reason there is `unreadable`. Its set is `not-cached`,
      `old-git`, `timeout`, `git-failed`, `damaged`, `cache` and
      `unreadable`. A cancellation aborts the entry, as everywhere, so
      `unknown` never reaches a resolution. A resolution carries only
      `reason`: none of
      a row's diagnostic fields (`status_code`, `signal`, `start`,
      `git_version`, `corrupt`, `cancelled`) is available on it.
    - **The producer's fallback:** any other reason that is not in its
      code's set, or no reason, is sent as null, never verbatim. A non-null
      reason outside the table breaks the closed schema.
    - **`repoKey`** is required with `E_NOT_A_MEMBER` and a non-null
      reason, and refused everywhere else, including on `E_NOT_A_MEMBER`
      with reason null. It is at most 1 024 bytes.
      - With `not-read`, the producer takes it from the request's own row
        that the resolver matched, byte for byte, never from the error's
        details. So it can't be missing or mismatched, and it is inside the
        1 024 bytes the request bound already enforces.
      - With `not-listed`, it is the key that was looked up, which is not a
        request row. It comes from soul text, so it is the one case where a
        key can be missing, not a string or over 1 024 bytes, and the
        fallback below is for it.
      - Go compares it by bytes with its typed source mapping, and never
        parses it as a ref, a URL or an authority.
      - When the producer cannot send a valid one (missing, not a string,
        over the bound, or a `not-read` it cannot match to a requested row),
        it sends `{code: "E_NOT_A_MEMBER", reason: null, message?}`. So a
        bad key costs that resolution its typed reason, never the whole
        result.
  - **The reason set is closed.** A reason outside it, a diagnostic key on any
    other reason, a value out of its pattern, or two non-null diagnostics
    break the closed schema. So do `fault` on any other reason or outside
    its four values, `host` without `host-unread`, `host-unread` without
    `host`, and a `host` that breaks these rules. The whole result is then
    `malformed`,
    `result-shape`, and no row of it is consumed. A well-formed `incomplete`
    row costs only that row.
  - **A correct producer cannot break it.** It sends an out-of-pattern
    diagnostic as null, keeping only the first non-null of `status_code`,
    `signal`, `start`. It maps every framework reason by code and reason, never
    by text. Any reason the map does not name, now or later, becomes
    `unreadable`, never `not-cached` (v8 §4.2). So a new framework reason
    sent verbatim is told apart, by the decoder, from the `unreadable`
    fallback.

  | Field | Bound |
  | --- | --- |
  | `source` (repository; byte-equal to the request) | 1 024 bytes |
  | `id`, `version` (package; byte-equal to the request) | 256 bytes each |
  | `pin.source` | 1 024 bytes |
  | `pin.commit` | 40 or 64 lower-case hex |
  | `pin.path` | a path: 1 024 bytes |
  | `pin.integrity` | 256 bytes |
  | `pin.lock`, `lock` | a path: 1 024 bytes |
  | `message` | 300 bytes |
  | `reason`, `why` | their closed sets |
  | `corrupt` | a boolean |
  | `limit` | the closed object `{"name": "items" \| "path-bytes", "value": integer}`, or the `field-bytes` object above |

  - `limit.name` names the row-level limits: `field-bytes`, above, and the
    two of v4 §3:
    - `items` means a row's souls, capabilities, resolutions, problems and
      skipped entries together exceed 4 096;
    - `path-bytes` means a returned path exceeds 1 024 bytes.
  - The request's limits refuse the request, and the envelope's limit makes
    the whole result malformed, so neither appears in a row. A file over
    `FILE_BUDGET` stays an `E_REMOTE_FILE_OVERSIZE` entry in that row's
    `problems`.

  - **The worst case.** Bounds count the decoded UTF-8 value. The largest
    failure row, a package `incomplete`, holds under 5 KiB of string values.
    Even if every byte were escaped as `\uXXXX`, six times its size, the row
    is under 30 KiB. The request allows at most 64 + 64 rows, so a result
    made only of failure rows is under 4 MiB, inside 64 MiB. That is why the reader can always answer within the limit by
    marking rows incomplete.
  - The bounds of a `read` or `verified` row's catalogue items stay v3
    §7.4's and v4 §3's.
- These limits and statuses are written in both drafts: here, and in v3 §7.4
  and §8. They are agreed together, by AW Tests and the maintainer, before
  either is frozen.
- The time limit is 120 s (proposed). The entry gives its read session a
  deadline of 110 s from its start, so each remote step past it becomes a
  typed `timeout` row, and the entry still encodes and flushes its answer
  before the launcher's ending.
- **The internal callable**, agreed with AW Tests:
  `framework/lib/org-source-read.mjs` exports
  `entry({stdin, stdout, env})`, which resolves to 0 or 1.
  - The guard dispatches the closed selector map, passes `process.env`, sets
    the exit code from the result, and never writes stdout after the
    import. A throw or a rejection becomes exit 70 with stderr only.
  - The entry writes exactly one envelope and resolves after it is flushed.
    It reads `OATS_REMOTE_CACHE` from `env` and never calls `process.exit`.
    HOME and PATH reach git and the default root through the framework's
    own process-environment reads, so in the launch both are the one
    environment the launcher built.
  - On SIGTERM, or a broken stdin or stdout, the entry closes its read
    session, removes its handlers, writes nothing and rejects.

**Proof of the amendment.**

- **Patch boundaries,** at both the native preflight and the in-bundle
  guard: 22.12.x and 23.3.x are refused, 22.13.0 and 23.4.0 are accepted,
  and a major below 22 is refused. Each refusal carries `found`, `range` and
  `path`.
- **The range source:** the native side and the guard agree on every case of
  the shared vector. A bundle whose `engines.node` is outside the grammar is
  refused by the packager and at step 4.
- **PATH shadow:** another `node` first on the foreground `PATH`, or on the
  manager's, changes nothing. The recorded or pinned interpreter runs,
  proven by a sentinel. A missing record refuses with no `PATH` fallback.
- **Admissibility before execution:** an interpreter that is owned by
  another user or writable by one, or whose real path has been retargeted,
  is refused, and a sentinel shows it was never executed, not even for the
  probe. A same-path admissible replacement is accepted. A malformed probe
  answer, a pre-release and a probe timeout are each refused.
- **Nothing loaded before the refusal:** under an unsupported version, a
  sentinel module of the framework is never loaded. Under the native
  refusal, the launcher is never executed.
- **Ending, one order:** for each of the time limit, the first byte past
  stdout's limit, and a broken stream, the order is `SIGTERM`, a wait of
  `TERM_GRACE_MS + EXIT_GRACE_MS + 300 ms` while draining, `SIGKILL`, a
  final drain of at most 1 s, then the reap.
  - The reason decided first is the reason answered.
  - A child that never reads stdin, and one that floods stderr, neither
    blocks the caller nor is started a second time.
  - A probe with 65 bytes of output is refused.
- **Detached git, graceful:** a read is held mid-flight in a git that the
  test admits, and the timeout comes. Every git pid descended from that
  entry, found by recorded ancestry rather than by name, is gone within the
  wait. The write snapshots are unchanged.
- **Detached git, when cleanup cannot run:** the forced-kill control, the one
  that tells the cases apart. The entry is sent `SIGKILL` while git is
  mid-read, so its handler never runs. For each git pid recorded by ancestry,
  the control records whether it survived, when it ended, and any write,
  against the snapshots. The result is reported as found. Until that control
  exists, no launch or runtime evidence is claimed.
- **Signals:** an entry killed by a signal the caller did not send is
  `signalled`, even after printing a whole envelope. One ended by the
  caller's own order keeps the decided reason.
- **Git's name:** a `git` whose real target has another basename is refused
  at step 9, naming its path, with no fallback. A start on the same host
  still runs `git` from `PATH`.
- **The cache root:** for one value of `OATS_REMOTE_CACHE`, startup and the
  entry select the same root, and report it with its basis; unset, both
  select the default. A relative value is refused by the entry, with its
  typed detail and no fallback; startup's selection of it is unchanged. The native side passes the value
  byte-for-byte and never opens it.
- **At the source** (AW Tests' producer controls): source and path at
  1 024 bytes give the ordinary pin; source at 1 025 gives `pin.source`; path
  at 1 025 gives `pin.path`; both at 1 025 give `pin.source`; an invalid
  integrity together with a source at 1 025 gives `lock-invalid`; a lock
  path of 1 024 bytes is accepted and one of 1 025 is a request refusal.
  The decoder accepts each `field-bytes` row as `incomplete` and refuses
  each shape listed under "At the source: an oversized pin" as
  `result-shape`.
- **Lock paths:** in one lock, one entry with a valid path and one with an
  absolute or dot-segment path, also over the byte bound. The valid row
  keeps its result. The other is `not-verified`, `path-invalid`, with no pin
  and no raw path, and its choice is `unresolved`, `not-verified`, with no
  manifest read. A lock that `validateLock` refuses stays the whole-lock
  case, `lock-invalid` on every row. The decoder accepts `path-invalid` only
  as a `not-verified` `why`, and refuses any `why` outside the closed set.
- **A member named as the workspace:** a fixture where a start follows a
  real member's backlink to a readable, cached host. The reader answers
  `host-invalid` on every repository row, and by its trace never reads the
  member's membership or tree and never observes the second host. Package
  rows keep their lock path.
- **Workspace rows:** the decoder accepts each `fault`, and `host-unread`
  with each `host` reason. It refuses as `result-shape`: `fault` on another
  reason; a fifth `fault`; `host` with another fault; `host-unread` without
  `host`; a `host` with two non-null diagnostics, an out-of-pattern value or
  a `message`.
- **Resolutions:** the decoder accepts each pair of the table, null on any
  code, `repoKey` with `E_NOT_A_MEMBER` and each non-null reason, and
  `E_NOT_A_MEMBER` with reason null and no `repoKey`. It refuses as
  `result-shape`:
  - a non-null reason outside its code's set, including a cross-code one
    (`undeclared` on `E_NOT_A_MEMBER`, `not-listed` on `E_PACKAGE_MISSING`)
    and any reason on `E_CAPABILITY_MISSING`;
  - `E_NOT_A_MEMBER` with a reason and no `repoKey`;
  - `repoKey` with reason null, on another code, or over 1 024 bytes;
  - a row diagnostic field on a resolution, and `unknown` on
    `E_REMOTE_UNREADABLE`;
  - a `code` out of its pattern.

  On the producer side (AW Tests, v16):
  - the real `undeclared` neighbour;
  - a missing provider, which is null;
  - `ambiguous` from a two-id list;
  - `not-read` against `not-listed`, with their keys;
  - an unmapped reason, which is null, and one on `E_REMOTE_UNREADABLE`,
    which is `unreadable`;
  - a missing, wrong or over-bound `repoKey`, which gives reason null and
    no key.
- **Diagnostic rows:** the decoder accepts each of `git-failed` (one non-null
  diagnostic, and all null), `timeout`, `unknown` with `cancelled: true`, and
  `old-git` (with a version, and null). It refuses as `result-shape`: two
  non-null diagnostics; a `start` or `signal` out of its pattern;
  `status_code` 0, 1 or 256; `cancelled` without `unknown`; `unknown` without
  `cancelled: true`; `git_version` on another reason; and an unknown reason.
  On the producer side (AW Tests, v8 §6): an out-of-pattern `start` becomes an
  all-null `git-failed`; `killed`, `unknown` and `abandoned` become
  `unreadable`; and a new framework reason becomes `unreadable`.
- **Refusal projection:** each row of the closed map; the same message
  under each of the three known codes giving three distinct answers; a
  well-formed refusal with an unknown code giving `unmapped-refusal`;
  an envelope with no code, and ill-typed `E_NODE_UNSUPPORTED` details,
  giving `result-shape`.
- **Row bounds:** each bounded field one byte over its bound, in an
  otherwise ordinary row, is `result-shape`.
- **The launcher:** the extensionless `aweb-framework` loads as ESM on Node
  22.13.0, 23.4.0 and the latest of each supported line.
- **Placement:** an unplaced executable is refused at step `placement`. A
  placed one with no Node record is refused, naming the reinstall. After
  placement, the record names the installing operator's Node.
- **Host tools:** a `git` shadowed earlier on the caller's `PATH` by an
  inadmissible one (writable by another user) is refused before execution.
  The entry's `PATH` holds only the admitted tool's directory. A partial
  cache with a git older than 2.45 is refused by the read-only mode
  (`old-git`); a whole cache is read. The no-network and write-snapshot
  qualification of v3 §5, run in CI and enforced, is evidence the entry
  still owes.
- **Refusal facts:** at each failing step, the answer carries only the facts
  of the steps before it, and never a digest or version as verified before
  its step.
- **Module closure:** the packager refuses a reader closure that is given a
  non-literal dynamic import, and one that is given a specifier resolving
  outside the bundle.
- **The environment:** a `NODE_OPTIONS=--import` sentinel, `NODE_PATH`, a
  planted `node_modules` above the bundle and `NODE_COMPILE_CACHE` set by
  the caller each have no effect. No compile cache is written, and an
  attempt at a temporary file fails.
- **Write-freedom:** `HOME`, the bundle, the deployment and `/` are
  snapshotted by content and mode, and are unchanged after an entry runs.
- **Malformed answers:** one case per malformed reason (a second document,
  trailing bytes, a BOM, a duplicate member, `ok` against the exit status,
  stdout over the limit), plus a stderr flood that neither blocks nor
  enters the answer, and a timeout that ends the group.
- **Wake unchanged:** version 1's and version 2's vectors stay byte-exact,
  and their receipt and error cases still pass.

**Open, with owners.**

- **Packaging (adzb.11, through Egress):** B1 (the clean line's names), B2
  (roots and the `<id>` form), B3 (the placed-install precondition), B5
  (Windows) and B6 (retention). The placer's Node selection step.
- **Release coordination:** the `framework_entry_failed` code.
- **Framework maintainer:** the shared range vector; the module-closure
  check in the packager; whether the read-only mode's git should ever be
  contained when cleanup cannot run (a new mechanism, not proposed here).
- **AW Tests, PR #393:** the read-only mode's own git environment and its
  typed refusal of a partial cache an older git cannot read; the entry's
  signal handler.
- **AW Tests, aweb-adyx.31.3 (PR #395):** the one shared cache-root
  selector. The entry's typed refusal of a relative value, and the root and
  basis in its result.
- **AW Tests, v5:** the `field-bytes` variant and v3 §7.1's exception, and
  v3 §7.4's lock-path bound, as agreed here.
- **aweb-adyk.2.1:** the full-range check and the imports after it, under
  its own review.

## 3. Identity commands for B10

B9 owns the command surface. The B10 implementer builds it for the machine
and seat journeys in
`ef2443698d1b453b75fc2f7f474aa31f8f15a452:docs/design/oats-machine-identity.md`,
on `agents/aweb-protocol-expert-e2ee-rotation-b10-machine-identity` (§3 and §4). Protocol coordination
reviews the identity authority. These invocations use the existing identity
certificate and registration contracts. Team admission remains O4.

All commands use the resolver in §1.2. In the examples, `H` is an absolute
standing home, `D` is the invitation's exact domain, and `R` must agree
with the selected registry authority. Each create requires an explicit fresh
`--identity-home H` and resumes only its original bound attempt. The local
create does no registry write. Machine genesis registers the machine's key
without claiming an address or a team. Keep the existing create result fields,
including `did_key`, `did_aw` and `registry_status`.

The B10 invocations below carry none of `aw`'s hosted creation, API keys,
`--org`, `--root-parent`, `--human-parent`, `--resign` or `--as-root`. A
namespace root or person key held in pilot custody is never acted as by the
clean client. That scope is B10's alone. An organisation's first person, on
its own domain, makes a subject-side request whose parent is the namespace
(`{kind: namespace, id: D}`, `id-certificates.md`:1091–1095), and imports the
response with their own key. The organisation does that key work itself. Its
namespace root issues the person's certificate and response with the same client, from the separate home
that holds the namespace's controller (`id child --as-root`, below), never
with a key held in pilot custody. `--registry R` sets a fresh home's issuer pin; on a home that
already has one, another origin is refused before any request. A domain whose
`_awid` record names `api.awid.ai` is frozen, and the clean client refuses it
rather than treating it as naming no registry.

| Invocation | Result or effect |
| --- | --- |
| `aweb --identity-home H id create --no-address --registry R --json` | Create and register a machine DID with its own key and read back that binding. |
| `aweb --identity-home H id create --local --json` | Create the local seat key and return its `did_key`. |
| `aweb id child invite --kind agent --recipient NOTE [--subject-id DID] [--expires TTL] --json` | Return `invitation_id`, `parent`, `domain`, `kind` and `expires_at`. A person's invitation for a B10 machine requires `--subject-id`, the machine's registered DID; without it, that lane is refused. Before any file is exchanged, the issuer resolves the DID's current key at the selected registry, and retains the exact DID and key in the private invitation. A request for another ID or key is refused with nothing signed. `--recipient` is required, as in `aw`, and keeps `aw`'s meaning: a private note that grants nothing and is never exported. On the local-seat path, the first valid request binds under the machine's exact private invitation, as in `aw`. |
| `aweb id parent request --invitation-id ID --parent DID --domain D --out FILE --json` | Write the signed request to a named file. Stdout is one JSON summary with `request_id`, `invitation_id`, `id`, `kind` and `fingerprint`. Keep the terminal fingerprint available for the independent comparison. |
| `aweb id child receive FILE --json`, `aweb id child pending --json`, `aweb id child show ID --json` | Use the retained request state with the released command's JSON fields. The receive and show views include `request_id`, `state` and `fingerprint`. |
| `aweb id child refuse ID` | Record the refusal and return the existing exit status. |
| `aweb id child approve ID --out FILE` | Issue the bound child certificate and write the existing signed response to the file. For a person approving a B10 machine, the person's own ID must already be registered and valid (`id-certificates.md`:1127–1129). The person then confirms, at an interactive terminal, the exact retained request and the fingerprint obtained independently from the machine's terminal. This is B10's scoped machine confirmation, not a general rule for agent issuance (B10 §3 step 4 and §3.1; `id-certificates.md`:1238–1242, 1248–1255). A machine signs its local seat under its own current verified chain (:1331–1348). |
| `aweb --identity-home H id child --as-root --domain D [--registry R] invite --kind human\|agent --recipient NOTE [--expires TTL] --json`, and `receive`, `pending`, `show`, `refuse` and `approve` with the same selector | `aw`'s `id child --as-root` (`cli/go/cmd/aw/id_child.go`:163–188, `id_create_parent.go`:117–165 at `584ca030e6`), from the home that holds D's controller (§3.1 `controllers/`), refused `controller_key_missing` when it holds none. The pin is found as for team create. For `invite`, `receive` and `approve`, D's `_awid` record must name the controller and the pin before anything is written, and `approve` checks it again just before it signs, after any wait. `pending`, `show` and `refuse` read and change only the home's stored invitations, and check no DNS. The parent is `{kind: namespace, id: D}`. Only the root invites a person (`--kind human`), and never with `--subject-id`. Approving a person needs the root at an interactive terminal, confirming the retained request's fingerprint that the person told it (`aw` :640–656); a no signs nothing. An agent child needs no confirmation. Status is read for the child, since the namespace's open epoch decides the issuing key. The controller and pin are rechecked under the home lock before each write and signature. `--as-root` excludes `--human`; `--domain` and `--registry` need `--as-root`. |
| `aweb id parent import FILE --domain D [--registry R] --json` | Verify the response against the retained request. For a registered subject, register the byte-identical leaf with its own key (`awid-sot.md`:1300–1305). Report registered success only when the current head is registered and valid for the exact subject, key and person parent, and the registry's current certificate ID equals the ID of the exact issued leaf. A valid head with a different leaf does not settle this attempt (B10 §3 steps 5–6). For a local seat, install its carried chain. Keep `request_id`, `id`, `registration` and the existing optional registration and installation fields. |
| `aweb id seat-binding preflight --expected-binding-file F --json` | The read-only per-seat binding check proposed in B9's seat-binding proposal (r4 §3). It takes no lock and writes nothing, and it never selects a home from the environment or `--identity-home`. Keys are read only by their existing owners: the machine's signing key, to check that it is the key the machine's record names, and, for a private team, the reader home's own key, which signs the read of the team's server record. F must be an absolute, clean path to a regular file the operator owns. A special file is refused before any open, and the open cannot block. F is opened without following a link, not group- or other-writable, at most 16384 bytes. It holds one strict JSON object: no duplicate members, depth at most 16, closed shapes. This client answers `resolve` and the `before_create` check; every other stage is refused as input before any read. Both read the machine at its record's pin, checked against its domain's `_awid` record. The machine must be a valid registered agent whose actual key, record and current registered leaf agree, and whose immediate parent and nearest human are both the bound person. They also read the team's signed server record from the bound reader home, at the bound registry and API base. `resolve` answers the expected binding with the machine's actual key. `before_create` also requires a fresh seat home, the machine's registry to be the team's (a fresh seat is first admitted at its issuer's registry, so the known split is a `seat_binding_mismatch`, though `resolve` reports both facts), and the G5 membership proof. That proof is a five-member artifact (`registry_url`, `team_id`, `certificate_id`, `certificate_sha256`, `certificate`, in that order, then one LF), read by its `membership` reference under F's file policy and digest. Its certificate must name the bound person globally, at the key the person's ID status holds current, and must be current at the team's checked pin. Results are bounded at 32768 bytes. Refusals use the existing error envelope: `seat_binding_input` and `seat_binding_mismatch` exit 2, and `seat_binding_unavailable` exits 1, with the message cut to 2048 bytes. The native read does not check `client` or the enrollment's contents. |
| `aweb id team fetch-cert --human DID --human-domain D --team N --namespace DT --cert-id C --export FILE [--json]` | The self-held person's export of their own membership, the artifact the preflight's `membership` reference names. Both person selectors and a file are required. Either person selector given, even empty, selects the export. These are refused as usage before anything is read: person selectors without `--export`, `--export` with an explicit `--identity-home` or `--force`, and `--export -` or an empty path. No ambient or default home is consulted. The file is checked by the strict checked-output policy, as attachment output is, before anything is read and again just before the write: its path may have no `..` segment, no existing component of its path may be a link, with no exception for system or temporary-directory links, and the file must be absent or a regular file; otherwise `export_path`. On macOS, name the physical path (`/private/tmp`, not `/tmp`). As for the issuer commands, the person must be at a terminal; their record and installed chain are read without the person's lock, and must verify as a current human at the record's pin under their own domain's `_awid` record. The team namespace's `_awid` record must allow that same pin. The member read is signed through the person's signing session as the record's key, and the record and chain are read again after the passphrase prompt, before the signature is used. The certificate must name the person, at that key, globally, in the team, and be current. Nothing is installed. The artifact must be one the preflight reads. The certificate field is kept as the registry returned it, and must be at most 8192 bytes. The whole artifact must be at most 16384 bytes, with its LF. Either bound exceeded is `export_too_large`, and an artifact the preflight's reader otherwise refuses is `export_invalid`; neither writes a file. The file is created exclusively with mode 0644 and its exact form. Output is `status: exported`, with `team_id`, `certificate_id`, `certificate_sha256` and `export_path`, the absolute path that was checked and written. An existing file is refused `export_exists`. If the write fails after the file was linked into place, that is `export_unconfirmed` with exit 1, and the file is kept. Without `--export` and the person selectors, fetch-cert installs into the selected home as before. |
| `aweb who --json [--registry R]` | Verify the selected identity's own chain. Keep `id`, `domain`, `outcome`, `human_id`, `identity_valid`, `kind`, `reason` and the optional verified `chain` of `{id, kind}` links. |

The self-held person selects their own standing person record with the
persistent flags `--human DID --human-domain D` before the subcommand. Signing
uses that person's keychain and an interactive terminal. The person issuer
checks that the retained recipient DID and key match the request and its
current registry mapping before signing. A machine issuer requires its recorded
chain to be present and valid before issuing a local seat certificate.

These are B10's identity commands, with the namespace root's. Received-sender
`who` belongs with mail and chat. Hosted setup is outside this slice.
A registered B10 import always completes the registration and read-back path.
Neither the request file nor the response file adds fields to the existing
certificate exchange in [`id-certificates.md` §6](../id-certificates.md#self-custodial-child-requests-and-re-sign-transport).
This section adds no framework v1 promise. The `who` invocation above is
already in v1, and it matches v1's `who` entry. The separately addressed
`id create --name N --domain D` also stays v1
(`ab3e3052c6:docs/cli-integration-contract.md`:289–299). The local and
no-address forms add no v1 promise. The calls the framework makes for the seat path (B10 §7) are a
proposed standing-edition delta. They need protocol review and the consumer's
approval before the framework relies on them, but that does not stop the client
commands from being built.

### 3.1 The standing home's private layout

These file names and formats are private to the clean client: no other program
reads them, and none of them is wire. Each effect has one owner, and the
existing `awconfig` and `awid` record types are reused where they fit.

| Name in `H` | Holds | Owner |
| --- | --- | --- |
| `standing-home.json` | `{"type":"aweb-standing-home","version":1}`, written first by a create. It is the one difference from an `aw` home, and the resolver tells the two clients' homes apart by it | the §1.2 resolver (`internal/standinghome`) |
| `unaddressed-identity-create.json` | `aw`'s record of a create in progress: `version` and `registry_url`. `signing.key` supplies the DID again on retry | create, as `aw` writes it |
| `unaddressed-identity-create.json.lock` | `aw`'s lock beside that record, which serializes create attempts | create, as `aw` takes it |
| `signing.key` | The home's private key, in `aw`'s format, mode 0600 | create |
| `identity.yaml` | The completed identity, in `aw`'s format | create |
| `id-chain.json` | The installed chain | import (`awconfig.SaveInstalledIDChain`) |
| `requests/` | One `awconfig.IDOutgoingRequest` per request this home sent | parent request and import |
| `invitations/` | One `awid.IDInvitation` per invitation this home issued, holding its one bound request and response | child invite, receive, approve, refuse |
| `id-issuance/` | The issuance log | approve (`awconfig.IDIssuanceFileStore`) |
| `teams.yaml` | The active team and memberships, each with its `cert_path`. An optional `standing` evidence member keeps the registry-signed statement and the verification key read from that membership's selected registry | team admission and connect; the ordinary request client renews only its selected membership's evidence |
| `team-certs/` | `aw`'s team certificates, one per team, at the paths `teams.yaml` names | the same |
| `team-keys/` | The team keys this home controls, in `aw`'s format and layout, `<domain>/<team>.key` (mode 0600). `aw` keeps them at `~/.awid/team-keys/` (`trust-model.md`:101, :241); here they live in the home. A key set aside as `<team>.key.unconfirmed` is never read as the team key, as in `aw`. They are read only through the link-safe record reader | the team controller, as `aw` writes them |
| `workspace.yaml` | `aw`'s workspace binding, whose `aweb_url` is the home's service. The exact base, mount included, is checked before any request, and an inherited `AWEB_URL` never replaces it | workspace connect (.11.1), as `aw` writes it |
| `credential-generation.json` | `aw`'s published credential generation: the generation and the projection of `teams.yaml` and `workspace.yaml` it covers. `LoadService` reads no binding while an update is incomplete | aw's, written through `awconfig.UpdateCredentials` by workspace connect and by `id team install-cert` and `fetch-cert`, each under the standing home's lock |
| `credential-update.json` | `aw`'s marker of the credential update in progress, naming the operation that may complete it | the same |
| `credential-update.lock` | `aw`'s credential update lock | the same |
| `credential-reader.lock` | `aw`'s credential reader lease | the same |
| `retirements/` | `aw`'s retirement receipts, one per retired workspace, `<workspace UUID>.json`, each beside its `.json.lock`, in `aw`'s format: the team, certificate, member key, registry pin, whether revoked, and the delete's result | `workspace delete --retire-member`, as `aw` writes them, under each receipt's own lock and not the home's |
| `controllers/` | The namespace controller keys this home holds, in `aw`'s format and layout: `<domain>.key` (mode 0600) and its metadata `<domain>.yaml`, whose `registry_url` is the pin the controller was prepared with. `aw` keeps them at `~/.awid/controllers/`; here they live in the home. The key is written exclusively and both are read only through the link-safe record reader. The namespace root's invitations and issuance log are beside the key, as `aw` keeps them: `<domain>.invitations/` and `<domain>.id-issuance/`, whose records are read only through the link-safe record reader | `id namespace prepare-controller`; the stores, `id child --as-root` |
| `id-create.json` | `aw`'s retained plan of an addressed create in progress, in its format: the plan, the operator's `--registry`, and how far the registry writes got. It is removed when the create completes | `id create --name --domain`, as `aw` writes it |
| `id-create.lock` | `aw`'s lock that serializes addressed creates in one home | the same |
| `encryption.yaml` | `aw`'s X25519 keyring state, `awconfig.EncryptionKeyState`: the active key and the archived ones | `aweb id encryption-key setup` and `rotate`, and the key setup, re-signing and renewal before an encrypted send or a mail or chat command, as `aw` writes them (section 2.4) |
| `encryption-keys/` | `aw`'s private X25519 key and signed assertion per key ID. They are read only through the link-safe record reader, and a linked directory is refused (install 625e7bb4) | the same writer |
| `app-approvals.json` | `aw`'s app catalog, `{version, apps, installations}`: each installed app's origin, and the resident's approval of a team's installation, `installations[team][app] = {origin, installation_id}`. Only that exact team, app and installation binding is authority for a grant; an origin alone is not. A file not exactly in `aw`'s format refuses with `app_approval_invalid` | `aweb plugin install`, as `aw` writes it (`cli/go/cmd/aw/app_approvals.go`), under the standing home's lock and never across a network call; `aw`'s separate approval lock is not created |
| `plugins/` | One directory per installed manifest app, `plugins/<app>/manifest.json` and `provenance.json`, in `aw`'s formats. `aw` keeps these in one per-machine directory (`~/.aw/plugins`, or `$AW_HOME/plugins`). Here each standing home holds its own manifests, so two standing homes on one machine never share an installed app | the same |
| `grants/` | `aw`'s immutable per-grant snapshot, `grants/<grant-id>/app-tools.json`: the apps and tools a grant may call, each with its installation, manifest digest and origin. It is created exclusively, never rewritten, and read strictly, so a later manifest edit cannot widen a minted grant (`cli/go/cmd/aw/grant_app_tools.go`:22–29) | `aweb id grant mint`, after the mint and before the seat; a failed write revokes the grant (section 2.4) |

The ordinary client verifies cached standing against the selected registry,
the exact certificate digest and member key, its registry signature and its
original expiry on each use. It renews within one minute of expiry or once
after an explicit standing refusal. A missing or unusable statement refuses;
it never falls back to a statement-free ordinary request. Acquisition uses
the existing member-signed certificate fetch, outside the home lock. Before
publishing the evidence under the exclusive home lock, the writer rechecks
the same service, team, issuer, certificate and signing key. Evidence does
not alter the credential projection or start a new lifetime. Connect and
other live authority acts retain their separate contracts: this team evidence
is selected by the concrete HTTP method and operation, relative to the
configured service base, in the shared signer. Live authority operations do
not acquire or attach it, and their responses do not renew that ordinary
source. The separately configured cross-issuer connect source carries only
the ID statement through the same v2 signer.

- **The home type is known before any network use.** The resolver accepts a
  home only when its marker is valid and every entry is in this table. Any
  other entry, any symbolic link, or a missing marker refuses with
  `identity_home_not_standing`. The files have `aw`'s names and formats, so the
  marker alone tells a standing home from an `aw` home.
- **A pending create follows `aw`'s released resumable create**
  (`cli/go/cmd/aw/id_create_unaddressed.go`:28–36, 54–106 at `8a93651be7`).
  - The marker is created exclusively first. A valid marker already there
    converges, and an invalid one refuses.
  - The private key is installed as `signing.key` before anything is sent.
  - `unaddressed-identity-create.json` records `version` and `registry_url`,
    and `unaddressed-identity-create.json.lock` serializes attempts.
  - A retry of the same operation, with the same registry, reuses the
    durable `signing.key`, from which the DID comes again. Another operation
    or registry is refused before any request.
  - The local locks are released before each registry call. After the call,
    the lock is taken again and the local facts are rechecked before any
    write, as the writer rule below says.
  - The registration is idempotent (`awid-sot.md`:525–526) and is read back
    before `identity.yaml` is written. The key is never replaced.
  - B10's bound-domain retry is proved in create's own review.
- **A kill inside a write leaves only a recognised staging name.**
  - Every top-level record is written by the shared atomic writer
    (`internal/atomicfile`): the key, `unaddressed-identity-create.json`,
    `identity.yaml` and
    `id-chain.json`. The writer stages each one in a same-directory temporary
    file named `.tmp.` followed by decimal digits (`os.CreateTemp`'s
    `.tmp.*`). It then links or renames that file into place, and removes it
    when done.
  - A kill before that step, or between the link and the removal, leaves one
    such file. The resolver accepts a top-level regular file whose whole name
    matches `^\.tmp\.[0-9]+$`. It accepts nothing looser, and never a link
    or a directory. Nothing reads these files.
  - **One writer at a time, and never across the network.** Every command
    that writes in a home takes an exclusive advisory lock on
    `standing-home.json` (`awconfig.TryLockExistingExclusive`) for each
    local read-modify-write phase.
    - Create first writes the marker exclusively if it is absent, so
      concurrent creates converge on one marker. The marker is never
      rewritten, so the lock always names the same file.
    - A busy lock refuses instead of waiting. No new entry is needed.
    - The home lock is a local record lock, and so is the invitation lock.
      No network request is made under either (`id-certificates.md`:1337-1340).
      A command releases the home lock before each registry call: create's
      registration, import's registration and read-back, and approve's
      mapping fetch. It then re-takes the lock and rechecks the local facts
      it relies on before writing.
    - A concurrent exact retry during that gap repeats the same idempotent
      registration, and finds the same records.
  - **A kill inside the very first write, the marker's.** It leaves only
    staging files and no marker. The resolver treats a home holding nothing
    but such regular files as fresh, and anything beside them still refuses.
    The marker is created with the exclusive writer. A valid existing marker
    converges, and an invalid one refuses. Create's retry writes the marker,
    takes its lock, and only then removes the leftovers.
  - `create` removes these leftovers as its first step under that lock,
    before it reads or writes anything else. A leftover from the exclusive
    key write can be a second name for the key, and this removes it. A
    leftover from a later record stays until then. It is harmless, because
    nothing reads it.
  - The kill test takes the leftover's name from the real writer, not from a
    literal. A change to the toolchain's temporary-name suffix then fails
    that test rather than a user's retry.
  - A kill inside the key write is tested with a real process kill, beside
    the between-step controls.
- **Which check runs where.**
  - **The resolver** checks the selection and the home's own entries,
    before any network use:
    - the path is used exactly as given;
    - no path component is a symbolic link;
    - the marker is valid;
    - every top-level name is in this table;
    - no top-level entry is a symbolic link.

    That covers a linked home and a linked credential (`signing.key`,
    `id-chain.json`, or a linked record directory). It never reads inside
    `requests/`, `invitations/` or `id-issuance/`, which grow with every
    issuance.
  - **Each record reader** refuses a symbolic link, or a non-regular file,
    at the record it opens, with the existing `pathpreflight` checks.
- **The retained invitation fixes the machine's DID and key.**
  - `awid.IDInvitation` gains one optional field, `subject: {id, key}`.
    `child invite --subject-id` sets it from the registry's current mapping.
  - `awid.ReceiveIDChildRequest` refuses a request whose `id` or
    `subject_key` differs from a set `subject`, and binds nothing.
  - `approve` fetches the selected registry's current mapping for that DID
    before it takes the invitation lock. Under the lock, it rechecks the exact
    retained `{id, key}` tuple against the bound request and against that
    fetched evidence. It refuses with nothing signed if either differs. No
    network request is made while the lock is held (`id-certificates.md`:1334-1343).
  - The field is absent on every invitation `aw` writes, so the released
    behaviour is unchanged. This is the one change to a shared type, and it
    is not wire.
  - An absent or malformed required pin refuses only the person→machine
    lane, where `--subject-id` is required. The released path and the local
    seat path keep their existing record rules (`id-certificates.md`:1238-1242,
    1252-1255, 1275-1276, 1334-1343).
- **The receipt and chain survive interruption.**
  - On the issuer's side, `approve` already records the response in the
    invitation before the issuance log, and both before any output. A retry
    returns the same bytes without signing again.
  - On the subject's side, `import` follows a fixed order:
    1. It records the verified response in its `requests/` record.
    2. For a did:aw, it registers the byte-identical leaf and records
       `registration: registered` only after the current-head read-back.
    3. It installs `id-chain.json`.
    4. It marks the request `imported`.

    A retry resumes from the recorded response, never from a new file, and
    AWID answers a byte-identical retry of the registration with its original
    digest and registration time (`id-certificates.md`:541).

## Appendix A. The released provider's calls into `aw`

The calls shipped oats-aweb v1.49.2 (commit `1c5c972382`) makes, with the
keys it reads, from its source (`oats-package/capabilities/oats-aweb/bin/oats-aweb.mjs`,
`lib/`, and the tasks capability). It records the released provider's
evidence; any standing addition it suggests goes through both-side review. It is the current reference for section 2.4 and the
starting point for each pending surface. A call marked v1 is already in
section 1; every other row is a surface the clean client has to settle under
section 2's contract-change rule.

Environment. Every call starts from the provider's environment with the
ambient selectors removed (`AWEB_IDENTITY_HOME`, `AWEB_URL`, `AWEB_API_KEY`,
`AWEB_ROLE`, `AWEB_ROLE_NAME`, `AWID_REGISTRY_URL`) and `AW_NO_UPDATE_CHECK=1`
set, then applies the inputs that call supplies on purpose
(`lib/aw-child-env.mjs`:1–13, `bin/oats-aweb.mjs`:109–112):
`AWID_REGISTRY_URL` for registry calls; `AWEB_IDENTITY_HOME` set to the grant
home for the custody attachment check (`bin/oats-aweb.mjs`:1083); `AWEB_URL`
and `AWEB_API_KEY` for the API-key bootstrap `aw init` (:4411–4413). The wake
unit's status read also removes `AW_WAKE_STATE_DIR`, to read the unit's
default state (`lib/wake-service.mjs`:296–302). The identity is usually chosen
by the working directory, not by a flag.

### A.1 Wake

- `aw wake register --home H --identity-home IH --delivery session [--backend tmux]`,
  and `aw wake register --registration-json -` with a document on stdin:
  `{home, delivery, runtime_delivery, identity_home | primary_identity_home,
  receive_identities: [{identity_home, label, controls, event_classes}], backend?}`,
  where `delivery` is `session`, `native-channel` or `native-pi`. Exit status
  only. v1 lists the first form; the document form is beyond v1.
- `aw wake deregister --home H`. Exit status only. v1.
- `aw wake status --json`. v1 lists it; the provider reads more than v1
  promises: `daemon_running`, `daemon_version_state`, `daemon_version`,
  `daemon_pid`, `updated_at`; per instance `home`, `paused`, `phase`,
  `stream_admitted`, `primary_identity_home`, `identity_home`,
  `runtime_delivery`, `delivery`, `last_error`, `conflict_home`, `last_state`,
  `last_inspect_at`, `registered_at`; per receive identity `identity_home`,
  `stream_phase`, `stream_admitted`, `stream_error` (parsed for an HTTP status
  and a listed `detail`), `stream_cause`, `stream_next_attempt_at`, `team_id`,
  `label`, `controls`, `event_classes`, `delivery_owner`; and `channel_core`
  with `running`, `last_error`, `readiness_error`, `paused`,
  `readiness_paused`, `binding_errors`, `readiness_state`, `last_state`,
  `readiness_waiting`, `last_input_at`, `last_success_at`. Released `aw`
  writes no `channel_core.last_state`
  (`cli/go/internal/wake/channel_core_runner.go`:24–51 at `2f1637fdd1`), so
  that read always finds it absent.
- `aw wake run` runs only from the installed unit (A.7).

### A.2 Custody and grants

- `aw custody status --json`, from the custody root, and with
  `AWEB_IDENTITY_HOME` set to a grant home to prove attachment: `status`,
  `errors`, `teams[]` (`team_id`, `ready`, `certificate_present`,
  `grant_status_endpoint_ready`), `keys.signing_ready`,
  `keys.encryption_ready`, `ops[]` (it requires `sign_plain_message.v1`, the
  three E2EE operations when E2EE is on, and `grant_never_ttl.v1` for a grant
  that never expires), `socket_path`, `resident.alias`. v1 lists custody
  status with fewer keys.
- `aw id grant mint --team=T --scope=… --ttl=… --label=oats:INSTANCE:SEAT
  --out=GRANT_HOME --custody-socket=SOCK --json`: `grant_id`, `expires_at`,
  `team_id`, `out`, `alias`, `address`, `apps[]` (`app_id`, `origin`,
  `manifest_sha256`, `tools[]`), `skipped_apps[]` (`app_id`, `code`). It then
  reads `grant.yaml` itself (`grant_id`, `team_id`, `expires_at`,
  `subject.alias`, `custody.socket_path`), which a standing interface has to
  replace.
- `aw id grant show ID --team=T --json`, `aw id grant list --team=T --json`
  and `aw id grant revoke ID --team=T --json`. v1, with the typed receipt.
- `aw init --global --name N --do-not-touch-agents-md --json` (now a typed
  unsupported refusal, section 1.3), `aw whoami --json`, and `aw doctor
  identity --offline --json` and `aw doctor registry --online --json` for a
  resident.
- `aw custody serve` runs only from the installed unit (A.7).

### A.3 Roster and teams

- `aw team list --json` (frozen spelling) and `aw --identity-home IH id team
  list --json`: memberships with fallback keys for the team id, the
  certificate id and the registry origin. v1 has `id team list` without the
  fallbacks.
- `aw id team members --team-id=T --json`: `members[]` (`alias`,
  `revoked_at`, `team_id`, `member_did_key`, `certificate_id`,
  `identity_scope`, `member_address`). v1.
- `aw workspace status [--limit=200] --json`: `selected_team`, `team[]`
  (`alias`, `status`, `last_seen`, `hostname`, `role`, `workspace_path`,
  `context_kind`, `agent_identity_scope`), `team_has_more`, `workspace.alias`,
  and for a retained seat its `workspace_path`, `hostname` and `alias`. The
  roster is display data (section 1.3).
- `aw workspace connect --service=URL --team=T [--role=R]`, with and without
  `--identity-home` and `--json`. v1 has the `--json` form.
- `aw workspace delete ALIAS_OR_ID --json`, from the home and through an
  external identity home: `alias_released`, `alias_released_reason`, and for
  leave the exact `team_not_hosted` stderr sentence. Retirement in v1 is the
  exact `--retire-member` form; leave needs its standing effect and receipt
  (section 2.2).
- `aw --identity-home IH id team accept-invite --token-stdin --name=A --local
  [--parent=ROOT/.aw] --json`, `aw team invite --team-id=T [--member-local]
  --json` (frozen spelling), `aw team invite inspect --json` (token on stdin),
  `aw id team create`, `show-server`, `register`, `set-server` and `invite`,
  `aw init --do-not-touch-agents-md` with an API key, and `aw init
  --new-account` (now a typed unsupported refusal). Most are in v1.
- `aw heartbeat` for a retained seat (exit status only). Not in v1.

### A.4 Spawn identity

- `aw init --join-from=ROOT --join-team=T --name=INSTANCE --json
  --do-not-touch-agents-md`, from the new home: the one way a child seat gets
  its default-team identity, in one process, without the token leaving it.
  It reads `alias`, `team_id`, and on failure `error.code`
  (`unknown_or_invalid`, `native_agent_signature_pending`, `alias_conflict`,
  `http_error` with `reason` `self_custody_reinit_unproven`). v1.
- `aw --identity-home ROOT/.aw who --json [--registry ORIGIN]`: `outcome`,
  `id`, `reason`, `human_id`, `chain[].id`. An adopted root makes joined teams
  pass `--parent`. v1.
- Joined teams at spawn: `team invite`, then `accept-invite`, then
  `workspace connect`, from the team's root.

### A.5 Mail

- The mail reader (`lib/mail-read.mjs`), all through `--identity-home IH`.
  v1.
  - `whoami --json` (:303–307): `did` or `stable_id` (one is required),
    `alias`, `address`, and `grant_scopes`, which must include `mail.read`
    only when it is an array.
  - `mail threads --limit 50 [--cursor C] --json` (:343–360): `conversations[]`
    (`conversation_id` or `legacy_message_id`, `conversation_type`, which must
    be absent or `mail`, `last_message_at`, `title`, `subject`) and
    `next_cursor`; paging stops at an empty page or no cursor.
  - `mail show --conversation-id ID --limit 500 --json` or `--message-id ID
    --json` (:311–334): the answer must carry a `messages` array; for a
    conversation, 500 rows mark it partial (oldest first only), apart from the
    probe's `has_more` and `next_cursor` rule. Each message (:198–235):
    `message_id`, `conversation_id`, `subject`, `body`,
    `created_at`; the peers' `from_`/`to_alias`, `_address`, `_stable_id` and
    `_did` (a peer's identity is its stable id, else its did); `read_at` (read
    when a nonempty string); the encryption markers `content_mode`
    (`encrypted_v2`), `message_version` (2) and `encrypted_envelope`
    (present); `priority`; and `verification_status`, mapped to verified
    (`verified`, `verified_legacy`, `verified_custodial`), unverified,
    failed (`failed`, `identity_mismatch`), or unknown for any other value
    (:184–189).
  - A refusal and a missing message are detected from the message text,
    which the standing edition replaces with codes.
- The delivery probe (`lib/probe.mjs`, `lib/probe-proof.mjs`:10–46): `whoami`,
  `id team list`, `mail send --to A --subject S --body-file F`, and `mail
  show` in both forms, each with `--team T` where it applies. v1. It binds the
  exact message by `message_id` (distinct from the request's), `conversation_id`,
  `from_did`, `to_did`, `verification_status` `verified`, the nonce in `body`,
  `type` (absent or `mail`), `content_mode` and `message_version`. Separately
  it checks one of two envelopes in full: for encrypted mail, the
  `encrypted_envelope` (`message_version` 2, `envelope_type`
  `aweb.e2ee.message`, `kind` `mail`, matching ids, `from.did` with no stable
  id, exactly one recipient by did); for plaintext, `signed_payload`, whose
  `type` is `mail` and whose `body`, `message_id`, `conversation_id`,
  `from_did` and `to_did` equal the message's. A conversation page is
  incomplete at 500 messages, `has_more` or a `next_cursor`.
- `mail inbox --count-only --json` (`unread_count`). v1.
- Not called: `aw chat`, `mail ack`, `mail reply`. Seats call them directly.

### A.6 Health, version and help

- `status-host set|clear --json` and `status publish --document - --json`:
  dropped (section 2.5).
- `aw version` as text (three different parsers), and help reads of `mail
  send --help`, `mail inbox --help` and `status-host clear --help`: replaced by
  the version probe of section 1.2. The clean client promises no help text.

### A.7 Installed units and printed commands

- The wake unit runs `[ABS_AW, wake, run]` (launchd `ai.aweb.wake`, systemd
  `ExecStart=… wake run`), with `PATH`, `AW_WAKE_OATS_BIN` and optionally
  `AWID_REGISTRY_URL`. The provider recognises its own unit by the binary's
  basename `aw` and the arguments `wake run`.
- The custody unit runs `[ABS_AW, custody, serve]` in the resident root
  (`ai.aweb.custody.NAMESPACE.NAME`).
- Commands printed for operators include `wake deregister`, `custody stop`,
  `id grant revoke`, `id team members`, `id team remove-member`, `workspace
  connect`, `id namespace prepare-controller`, `team switch`, the `init`
  forms, and the mail, chat and task commands in briefs. Printed text is not a
  contract, but the briefs and skills move with section 2.2's last row.
