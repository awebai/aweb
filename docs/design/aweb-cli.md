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
  `AWEB_STANDING_IDENTITY_HOME`, then `./.aweb-standing`, or without one the
  `./.aweb-standing-seat` of an agent started in this directory, all through one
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
- The person signed in here. `team join`, `team invite` by email, `mail
  send`, `inbox`, `show` and `reply`, and `team connect` run as the
  person signed in on this machine when none of the three selectors selects a
  home (the default `./.aweb-standing` is absent or empty), no person is
  named, and a person is at a terminal outside a recognised agent runtime. A
  standing or grant home signs as itself, even with a person at the
  keyboard, and every refusal above stays. In an agent runtime mail and
  `team connect` with no home answer as before, that there is no
  standing identity. Mail says on stderr who it is sent or read as. Proof:
  beside a populated `./.aweb-standing`, and in an agent runtime, nothing is
  signed as the person.
  A person's command (`--human`, or the person signed in here) waits for its
  custody when another call holds it alone: a founding or a team's authority
  holding the founder home, or a sign-in holding the hosted sign-in's
  `login.lock`. It asks again every 20 milliseconds for up to 15 seconds, or
  until the command's own time ends (`openPersonCustody`), as a command that
  opens a team's key from a founder home waits for the home (section 3.8). This
  covers its reads, its sends and each stream of its events, the first stream
  too. A custody still held after the wait is the refusal one try gives, with
  its code (`founding_in_progress` for a founder home) and its exit status,
  and its message says how long the command waited.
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
| Release (§3.9) | Carry the separate grant-revoke and exact member-retirement commands and their receipts. An unsupported authority or binding refuses with the contract's typed reason. On a hosted team, retirement is its own entry, `retire_member_hosted_refused`: refused before any effect with exit 2, `error.code` `certificate_binding_unavailable` and a `release` whose outcome is `refused`, until its exact target and receipt are proved. `retire_member`, the exact retirement, uses the selected team controller after the seat's exact workspace cleanup. The controller may be in the seat's home, in a selected founder home, or on a remote key holder. |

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
work per request. A message page grows with its bounded page size. A member is
read by key; member enumeration is a bounded cursor page and is never on a
send, receive or verification path (aweb-sot.md, Scale rules). The roster must
not gain a whole-organisation scan, per-member network verification or a
silently truncated result.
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
| Foreground wake service | `aw wake run` | `wake run`, with `--max-streams` and `--oats-bin`; `--coalesce` and `--rate-limit` dropped | implemented (`5c9e19814d`, install ACK `de05b415`); its service is section 2.8 |
| Wake pause, resume, register flags, guarded deregister, store selection | `aw wake pause\|resume`, register's flag form, `deregister --require-managed-stop --expect-registration`, `AW_WAKE_STATE_DIR` | the same spellings; `AWEB_STANDING_WAKE_STATE_DIR`, default `~/.config/aweb-standing/wake` | proposed (section 2.7) |
| Resident custody service | `aw custody serve` | pending. The pair's companion, `framework/aweb-resident-custody` (`scripts/e2e/installed/aegi17-custody/entry.go`), serves resident custody from the frozen sources by overlay, encrypted mail and chat with them; its app signing (the grant app calls row), its reads of the service and the renewal of the encryption key are native | needs review |
| Wake and custody manager lifecycle | provider-installed units | separately versioned E6.2 surface | reviewed as a separate surface; spellings pending |
| Agent control | `aw control pause\|resume\|interrupt --agent A` (the provider sends none) | pending | needs review |
| Roster, team and receive calls beyond v1 (the registration document, the extra wake status keys, `heartbeat`, frozen `team list` and `team invite`) | the provider's current calls (appendix A) | pending | needs review |
| Key-on-machine team admission: `id team add-member`, `install-cert`, `fetch-cert` (.11.3) | `install-cert --registry` and `fetch-cert --registry`, falling back to `AWID_REGISTRY_URL` and discovery; `add-member --lifetime`; after an install, the E2E key is ensured and its assertion published; installs also take `team-certificate-install.lock` | the same subcommands, and `fetch-cert --force` with the same checks on the replacement. Differences: install and fetch use the home's recorded pin only (section 1.2: no inherited or discovered locator selects a standing registry); `--lifetime`, `aw`'s deprecated scope alias, is not carried; the E2E key is set up and published by its owner (section 3.1, `encryption.yaml`); installs write under the standing home's lock, which serializes every writer (section 3.1), so `aw`'s install lock file is not created | decided |
| Addressed admission by the own-domain team custodian | Existing `id team add-member --member` and `team invite --founder-home` key selection | `aweb id team add-member --namespace D --team N --member D/NAME --founder-home F`. The operator explicitly selects the completed founding's protected home F. The existing founder lock, namespace registry pin and registry-pinned current team key authorize admission for N:D. The command resolves the exact registered address at the checked registry and signs its global team certificate using the current member DID and key. Before it signs, `--member`, and `--did` with `--address`, ask who signed for an agent (product spec section 13): the agent's current ID chain must verify and end in a person, or end in no person where the organization's record has `every_agent_answers_to_a_person` false. An agent in no ID tree, one whose chain does not verify, or one that answers to no person under the rule is refused with `agent_owner_missing`, naming the owner's `aweb id child invite --human … --kind agent --subject-id …`, and nothing is signed. An unreadable issuer, or one with no `_awid` record, is refused with `agent_identity_unverified`. A person's address, and `--did` without `--address` (a local seat, a person's did:aw), are admitted as before. The ordinary registration result and repeat refusal apply. The resident reads and verifies the exact certificate with `id team fetch-cert`. Recognized agent runtimes, alternate authority selectors and direct-key issuance flags are refused in this lane. The existing `--expected-binding-file` hand-off retains its guarded local-seat contract. | isolated development (aweb-aegi.13) |
| Own retirement: `workspace delete` (.11.3) | `aw workspace delete ALIAS_OR_ID` retires a local member that holds its team key, and otherwise deletes the workspace only, or refuses through an external home | `workspace delete WORKSPACE_ID --retire-member --expect-certificate CERT [--founder-home PATH \| --key-holder]`. The member signs its own exact cleanup using the same checked selection of workspace and certificate. Without a selector the seat still needs the team's current key. `--founder-home` selects the founding's existing team key at the seat's pinned registry. `--key-holder` sends the existing signed leave request to the bound team service after a confirmed cleanup receipt. Both retain the receipt for retry until the exact certificate is revoked at the pin. A hosted team refuses `certificate_binding_unavailable` before any effect and continues to use its own service leave. Refusals and unconfirmed cleanup report `{error, release}` | decided A member whose own `signing.key` is lost (no file, or one that holds no key) signs nothing: retirement takes the way of a member whose machine was removed. The team's key ends the membership, and the person in use here, a member of the team, releases the workspace once it is stale; the answer has `member_key_gone: true`. With `--key-holder` the holder has no signed request to act on, so the founder of the team's domain ends the membership when they are the person in use here; for anybody else it stays pending, naming the certificate the holder revokes. A key that is there and cannot be read is not lost: the retirement refuses. A hosted team's leave still needs the agent's key. |
| Controller removal: `id team remove-member --team N --namespace D --cert-id C` (.11.3.1) | `aw id team remove-member` selects the certificate by `--cert-id` or by `--member`, an address resolved to its alias in the team; the team key from `~/.awid/team-keys/`; the registry from `--registry`, `AWID_REGISTRY_URL` or discovery; a hosted team posts to the hosted service | `--cert-id` only: the home holding the team's current key at `team-keys/` revokes that exact certificate at the team's pin, chosen and checked against the namespace's `_awid` record as for `add-member`, so a crossed or unreadable record refuses and never selects another registry; the registry's already-revoked answer is `already_revoked` and any other refusal, an unknown certificate included, is an error. Differences: `--member` is not carried; a hosted team is refused before any request; nothing is written to the home (docs/awid-sot.md, Revocation). Removing a person (a certificate whose member is a registered ID whose own verified chain names it as its nearest human, or whose chain cannot be evaluated) also revokes, with the same key, every other active certificate in the team whose member's nearest human, by the ID-tree evaluation, is that person (`agents`), as product spec section 7 requires. The team's local members, whose certificates name no ID, and any registered member whose chain this read cannot evaluate (one whose ID is in no ID tree, or not at the team's registry, included), are listed as `unattributed` ("not attributable from the registry; revoke by --cert-id if they are this person's"), and with any of them `removal` is `partial`; it never says complete. The server stopping a removed person's local seats is aweb-aegm.24. While the person owns a permanent agent of the team in the applied organization record, the removal refuses `permanent_agent_owned` and revokes nothing (spec section 17's open point). Removing an agent, whose own chain answers to another person or to nobody, and an agent's own leave, revoke its one certificate. With `--founder-home HOME`, the key and registry are those of an own-domain founding's admin team, as for `team invite --founder-home` | proposed |
| Own leave: `id team leave --team N --namespace D --cert-id C --service BASE` | none | an agent of a hosted team ends its own membership: the selected home's own key signs one `POST /api/v1/spawn/agent-leave` to BASE, in the envelope its accept used. `left` once the registry shows C revoked, `pending` once the service has recorded the leave; both let the home go. A refusal is the service's code. Nothing is retried, and nothing is written to the home; the same command may run again. With `--key-holder`, the team is one of an own domain, and BASE its service: the agent's key signs a request to leave that ends sixty seconds after it was made, with C's certificate in it, and the holder of the team's key, the wake service on the founder's computer (section 2.8), revokes C with nobody asked. `left` once the registry shows C revoked; after twenty seconds without an answer, `key_holder_waiting` names the computer it waits for, and the same command may run again | proposed |
| Namespace controller and addressed create: `id namespace prepare-controller`, `id create --name --domain` | the controller key under `~/.awid/controllers/`; the registry from `--registry`, `AWID_REGISTRY_URL` or the default; `id create` makes a controller when there is none, prompts for DNS only when it just made one, and takes `--skip-dns-verify`, `--human-parent`, `--root-parent` and `--org` | the controller in the home's `controllers/`, or in the explicitly selected separate `--controller-home` for addressed create. Differences: the pin comes from the home's identity, else from the controller's recorded metadata, else from `--registry`, which is then required and never from the environment (section 1.2); `id create` uses only a controller already set up, as the contract's authority text says ("namespace D's controller, already set up on this machine"); the namespace's `_awid` record is always checked to name the controller and the pin before any registry request. Flags not carried, each with its reason: `--human-parent` and `--root-parent`, because the ID-tree chain is B10's import; `--org`, because hosted creation is the pilot's, not the client's; `--skip-dns-verify`, because the client always proves the pin by DNS (section 1.2) | decided |
| Namespace registration alone: `id namespace register --domain D` (.11.1.1) | none as its own command: `aw` registers a namespace only inside `id create` and `id team create` | registers D at the pin of the controller this home already holds, through the same namespace registration `id create` and `id team create` perform first, after the same checks: the controller in the home's `controllers/`, its pin (with `--registry` accepted only for that origin), and the `_awid` record naming both, before any registry request. It creates no identity, address or team, and writes nothing in the home, so the namespace root can enrol the organisation's first person before any team exists. It needs an explicit `--identity-home`. Answer: `{status, domain, controller_did, registry_url}`, `status` `registered`, or `existing` when the registry already records this controller; a namespace the registry records for another controller is refused, and a missing controller is refused `controller_key_missing` | needs review |
| Namespace delivery origin: `org set-delivery-origin --domain D --origin O` (`--namespace` an unlisted alias) (aweb-aeeb.1; `id namespace set-delivery-origin` until aweb-adyx.11.11) | `aw id namespace set-delivery-origin`, with the controller key under `~/.awid/controllers/` and the registry discovered for D | aw's command on the standing home: the controller this home holds for D, after the namespace register's checks of the controller, its pin (with `--registry` accepted only for that origin) and the `_awid` record naming both; the registry is that pin, not discovered. O is canonicalized as a delivery origin (no path, so an API base is refused). The registry must already record D for this controller: an absent namespace is refused `namespace_not_registered` and not registered, another controller's is refused `namespace_controller_mismatch`, and a registry answer for another domain or none is refused `namespace_mismatch`, all before any write; the readback after the write is held to the same checks, and a mismatch there is reported unconfirmed. The controller and pin are rechecked under the home lock just before the controller-signed `update_namespace` write, and the namespace is read back. The namespace's addresses inherit O as their delivery route; no identity, address, team or team server changes, and nothing in the home is written. There is no clear. It needs an explicit `--identity-home`. Answer: aw's `{status, domain, origin, controller_did, registry_url}`, `status` `updated`, or `unchanged` with no write when the registry already records O | needs review |
| Team create: `id team create --name N --namespace D` (.11.3) | `aw id team create --namespace D`, with the controller key under `~/.awid/controllers/` and the team key written to `~/.awid/team-keys/`; the registry from `--registry`, `AWID_REGISTRY_URL` or the default; `--display-name`, `--hosted`, `--team`, `--org`, `--request-id` and `--show-token` select hosted or sibling creation | the namespace controller in the selected home's `controllers/`, refused `controller_key_missing` when absent; the pin as for `id create` (identity, else controller metadata, else a required `--registry`); the namespace's `_awid` record checked to name the controller and the pin before any registry request; the namespace registered through `id create`'s owner when absent; the team key saved exclusively in the home's `team-keys/` before the registry pins it, so the same command completes an interrupted create, and a key an earlier run set aside is restored only when the registry pins exactly that key; the controller and pin rechecked under the home lock at each local write after a registry request; the team created through the standing registry's `create_team`, which signs `{name, team_did_key}`. Answer: `{status: "created", team_id, team_did_key, team_key_path, registry_url}`. A 409 is success only when the read-back shows this run's key; otherwise the refusal keeps its code and adds the classification `team_name_taken` (the key this run saved is removed) or `team_name_unconfirmed` (it is set aside). Flags not carried, each with its reason: `--display-name`, since the contract's argv has none; `--hosted`, `--team`, `--org`, `--request-id` and `--show-token`, because hosted and sibling creation are the pilot's, not the client's | needs review |
| Team service binding: `id team register`, `set-server`, `show-server` (.11.3) | `aw id team register --service URL --team T`, which discovers the registration endpoint from the service and signs the URL it finds, with `--registry`, `--dry-run` and `--timestamp`; `aw id team set-server --team N --namespace D --url URL` and `show-server --team N --namespace D`, with `--registry`; the team key from `~/.awid/team-keys/`; the registry from `--registry`, `AWID_REGISTRY_URL`, discovery or the default | the contract's argv (team_register, team_set_server, team_show_server): `id team register --service BASE --team T`, T the canonical team id; `id team set-server --team N --namespace D --url BASE`; `id team show-server --team N --namespace D`. `--team` is the root selector. Register and set-server run in the team controller's home, the one whose `id team create` holds the team key and the namespace controller's pin, chosen as for team create and checked against the namespace's `_awid` record before any registry request. They sign only with the team key this home holds, refused `team_key_missing` when it holds none and refused unless the registry pins exactly that key; a private team's refusal of the read that key signs is that refusal. `--service` is the service's API base with its mount, as set-server's `--url` and `team connect --service` name it: `https://host/api` for a service mounted under `/api`, `https://host` for one served at its origin's root as `aweb serve` serves it. Register signs aw's canonical `team_service_register` payload `{operation, awid_team_id, service_url, dry_run: false, timestamp}` with `service_url` that base's origin (no path), as the service compares it to its own origin, and posts it to the base's `/v1/teams/service-register`. Answer: `{status, awid_team_id, service_url, dry_run, timestamp, controller_did}` and the service's `next_steps` when it gives them: `status` is the service's outcome, every other field is the signed request's, and `controller_did` is the registry-pinned key that signed, never a key the service names. A refusal keeps the service's open code in `error.code` and `error.reason`, such as `service_url_mismatch`. Set-server publishes the `aweb.team-server/1` record naming BASE, the service's API base with its mount, which is the one base `team connect --service` accepts; it then reads the record back and verifies it as connect does. Answer: `{status: "published", team_id, server_url, audience, issued_at, team_did_key, registry_url}`; a record that is not newer is refused, naming `not_newer`. Show-server needs no selector or authority: it reads the registry the home records for the team (its membership's pin, else the pin of the namespace controller it holds), checked against the `_awid` record as connect checks it, and with no recorded pin the registry that record names, refused when it names none. It verifies the record as connect does, trying the normal team read first. Only that read's typed HTTP 403 with parsed `team_private` selects the public routing proof described below; unrelated refusals never select it. Answer as set-server's, `status: "verified"`; no record is classified `team_server_record_missing`. Not carried, each with its reason: register's service discovery, since a discovered locator never selects what the home signs (section 1.2); `--registry`, `--dry-run` and `--timestamp`, since the contract's argv has none; `AWID_REGISTRY_URL`, discovery and the default registry (section 1.2) | needs review |
| Typed delivered-event read | none | none: the existing presentation vector is adopted | proposed (section 2.7) |
| Channel on stdio, for an integration that is not an MCP host (the Hermes platform) | none: the Hermes platform drives `aw events stream`, `mail show`, `chat history`, `mail ack` and `chat read` itself | hidden `channel stdio`: channel-core's channel loop, embedded and run with node as `aw` embeds its wake runner, for the selected standing home; each awakening is one JSON line on stdout (a withheld notice teaches the seat's aweb binary and `--identity-home`, quoted, never `aw`), and each change of the event stream's state is a line `{"type":"stream_state","state":…}` whose fields and reading rule are `packages/channel-core/src/stdio_wire.ts` (times in milliseconds: `retry_in_ms`, `next_attempt_at_ms` in epoch milliseconds; an awakening has no top-level `type`, and a reader ignores any other typed line), and its stores are under `~/.config/aweb-standing`. The integration acks mail itself with `mail ack` once it has handled the message; chat is marked read on presentation, unless the integration sets `AWEB_CHANNEL_CHAT_READ=manual` and marks it with `chat read` itself. With `AWEB_CHANNEL_MAIL_EVENTS=1` it also writes a line `{"type":"mail_event","message_id":…,"conversation_id":…,"encrypted":…}` at the moment a mail's event arrives, before it fetches the mail: it says that the seat has the mail, not that the mail is presented (its awakening follows when it is). It is written once for a mail, and not for a mail that was already presented or that the seat sent. Its team requests, as the wake worker's, carry the home's member standing, which node reads from hidden `channel standing` (section 3.1's reuse rule, and `--renew` after a refusal) | decided (coordinator 13c446bc; ack 6767d6aa; standing eec2c225) |
| Recipient verification: `mail show --message-id ID --envelope`, `verify [FILE\|-]` (adzj.13) | `aw mail show --message-id ID --envelope` exports the one exact message's original signed bytes, or its encrypted envelope, with the adjacent ID presentation; `aw verify` checks it with DNS and public registry reads alone (`cli/go/cmd/aw/verify.go`, `docs/message-envelope-verification.md`) | the same export and verification, with the same closed envelope, the same result fields and exits 0/1/2. `--envelope` needs `--message-id`, refuses `--conversation-id`, acknowledges nothing and never carries decrypted text. `verify` selects no home and reads no identity, team, token, stored registry or locator setting: its client is anonymous, and only an explicit `--registry` is trusted for transport. Each domain's registry is the one its `_awid` record names; `--registry` fills a record that names none or the frozen registry and cannot contradict a named one; without `--registry` such a domain's evidence is unavailable. This public route relaxes no standing identity's registry pin or frozen-service refusal. It checks message authentication and ID-tree responsibility, not team membership, creation or approval evidence, hardware grade or human action; the reserved `evidence` member is accepted and never evaluated, so no evidence report is printed | needs review (Protocol 5a8a7f07, contract fit) |
| Mail send to an alias the selected team lacks | without an explicit `--team`, after the alias is confirmed absent from the selected team, may search the home's other workspace memberships, and switches team only for a unique match (`cli/go/cmd/aw/helpers.go`:504–593) | resolves a bare alias within the selected team. A failed lookup never switches teams (section 1.2): an alias miss that fell through to another team would change the team on failure, and a failure never changes binary, home, issuer, team or protocol (:131–132) | accepted (Antares 2e235508) |
| Hidden mail flags `--legacy-plaintext` and `--new-conversation` | hidden: `--legacy-plaintext` is a deprecated alias for `--plaintext` on send and reply, and `--new-conversation` is accepted for compatibility with released OATS providers (`cli/go/cmd/aw/mail.go`:1056–1059, 1073–1074) | not carried. Released providers keep calling the frozen `aw` (:260–277); the framework on aweb is new, and the framework's argument array passes neither (`docs/vectors/standing-integration-contract-v1.json`:1978–1993) | accepted (Antares 2e235508) |
| Identity-only send from a home with no team | signs as the identity alone, at the configured service (`cli/go/cmd/aw/mail_sender_selection.go`:19–58; `cli/go/cmd/aw/mail.go`:73–85 and `cli/go/cmd/aw/helpers.go`:401–415) | Identity-only send from a home with no team: not carried. A standing home's service is its team's signed server record (awid-sot.md:993-1011; section 1.2); a home with no team has none. | decided (Antares 9d214c32) |
| Grant mint's apps | binds the app installations the resident approved for the team, or those `--app-tool` names, and takes `--bundle` (`cli/go/cmd/aw/id_grant.go`:341–493; `cli/go/cmd/aw/app_approvals.go`:194) | `--scope` only, as the contract's argv names it. Mint binds every signed agent tool of each app the resident approved for the team's current installation, as `aw`'s default selection does (`cli/go/cmd/aw/app_approvals.go`:194–265). The approvals are read under the home's lock. Each app is then checked against the team's live installation with no lock held. The grant's snapshot, `grants/<grant-id>/app-tools.json` (section 3.1), is written after the mint and before the seat, under the lock and only while the approvals it records are unchanged. A failed write revokes the grant. An app left out is in `skipped_apps` with its code and recovery command. `--app-tool` and `--bundle` are not carried: no caller (oats-aweb `bin/oats-aweb.mjs`:612), and either is refused as an unknown flag. `--custody-socket auto` arrives with the custody service | decided (Antares 03852ba1, a5514eeb); the binding proposed (aweb-adyx.11.4 head 1) |
| Manifest app install and list (.11.4) | `aw plugin install <source> [--grant-scope S]` fetches the manifest from the app's served origin, registers the team's installation and records the resident's approval of it; `aw plugin list` reads them back (`cli/go/cmd/aw/plugin.go`:175–209, 606–773; `cli/go/cmd/aw/app_events.go`:20–131) | `aweb plugin install <origin> [--grant-scope S]` and `aweb plugin list`, the same subcommands, flags and JSON, from a resident standing home. The manifest, provenance and approval live in that home (section 3.1). A grant seat is refused with `app_management_denied`, and a damaged catalog is refused before any fetch. Update, remove and uninstall are the next rows; approval and reserved-name arrive in later heads. A person installs an app for a team of theirs with no home, as [A person installs an app for a team](../app-installation-api.md#preview-and-confirmation) says: it shows what the app asks for and asks once (`install_not_confirmed`, `confirmation_required`), and the answer is `team_id`, `app_id`, `origin`, `installation_id`, `generation`, `granted_scopes` and `already_installed`. Reason: a new organization has a person before it has an agent (aweb-aeld.59) | proposed (aweb-adyx.11.4 head 1) |
| Manifest app update (.11.4) | `aw plugin update <name> [--grant-scope S]` refetches an installed manifest app from the source its provenance recorded and confirms it on the team's installation, which must be the one this resident approved, active and from the approved origin; the app id must not change, existing grants keep their scopes unless `--grant-scope` names them, and no event subscription is posted (`cli/go/cmd/aw/plugin.go`:71–76, 152, 313–358, 606–773; `cli/go/cmd/aw/app_events.go`:20–75) | `aweb plugin update <app> [--grant-scope S]`, the same flags, JSON and refusals (`app_not_approved`, checked before anything is fetched; `app_manifest_mismatch`; `app_origin_mismatch`; `app_installation_changed`), from a resident standing home, sharing install's path. Not carried: aw's branches for an executable plugin, a `--dev-origin` rewrite and a home that is not the resident, as for install (the executable-plugin, `--dev-origin` and host-only rows) | proposed (aweb-adyx.11.4; Fable 387c2a58) |
| Manifest app remove and uninstall (.11.4) | `aw plugin remove <name>` withdraws this resident's approval of an app and keeps the team's installation and the installed manifest; with no resident it deletes an executable plugin, or a manifest installed with no identity, from the per-machine plugin directory (`cli/go/cmd/aw/plugin.go`:62–68, 133–138, 255–311, 503–512). `aw plugin uninstall <app-id> [--expected-generation N]` removes the selected team's server installation at the installation's generation, read first unless the flag names it, and the server decides install-admin authority; local files are kept (`cli/go/cmd/aw/plugin_uninstall.go`:1–80) | `aweb plugin remove <app>` and `aweb plugin uninstall <app-id> [--expected-generation N]`, the same flags, JSON and refusals, from a resident standing home. Remove changes only that home's `app-approvals.json`, under the home's lock; an app the home neither approved nor installed is refused, as `aw` refuses a plugin that is not installed. The branches that delete an executable plugin or a manifest installed with no identity are not carried, as neither install is (the executable-plugin and host-only rows). Uninstall goes through the home's standing team client, or a person's, as install does; an app that the team never had is refused with `app_not_installed`. A grant seat is refused with `app_management_denied` for both, as for install. Callers: the Secrets and Logs journeys' uninstall (aweb-aehy.1) and folio's `test_e2e_asset_capabilities.py` | proposed (aweb-adyx.11.4; Fable 387c2a58, ff5e7ad8) |
| Grant app calls through resident custody (aweb-aejw) | A worker on a grant calls an installed app's signed tool through its resident's custody: `sign_app_request.v1`, with the session key's proof over the request digest, custody's admission of the grant, the grant's mint-time snapshot, the team's current installation and the replay cache. Custody re-interprets the call from the app, verb, arguments and raw body, chooses origin, method, path and body itself, and signs an ordinary team-auth v2 request with the resident's key and certificate. The worker reads its own per-machine manifest first, for help, unsigned tools and argument checks (`cli/go/cmd/aw/custody_app.go`:27–200; `cli/go/cmd/aw/plugin.go`:1404–1465; `cli/go/cmd/aw/grant_app_tools.go`:22–54, 200–264) | The same operation, wire and refusal codes, served by the pair's companion at `/sign_app_request`, listed in its status `ops`. The signing is native (`cli/go/aweb/internal/grantapps`), with the companion's admission and replay cache. The resident's standing is signed into the request, as the resident's own app dispatch signs it. Differences: a grant seat holds no manifests, so `aweb <app> <verb>` on a seat sends the app, verb and arguments to custody with no local checks; app help and unsigned tools are not available on a seat. An installation refusal's message names no commands, because the companion does not know the resident's command line. Custody signs only `team-cert` tools: an `identity` tool is left out of the snapshot at mint and refused, until the identity-only form is agreed. A refusal is reported under its custody code. The callers are the Secrets and Logs journeys through a grant (aweb-aehy.1) | proposed (aweb-aejw; Fable 76c29a49) |
| `plugin install --dev-origin` | rewrites the manifest's origin to a self-hosted or development base and skips the origin self-consistency check; refused for a resident install with `origin_verification_required` (`cli/go/cmd/aw/plugin.go`:150, 739) | not carried. Every standing install is a resident install, which `aw` already refuses it for | decided (Antares d796a5ab) |
| Executable plugins | `aw plugin install <path or URL>` of a non-manifest source installs an executable `aw-<name>`, with the provenance flags `--app-id`, `--manifest-version`, `--app-version` and `--origin`; remove and update act on it too (`cli/go/cmd/aw/plugin.go`:146–149, 203–251, 269, 327) | not carried: a non-manifest source is refused with `executable_plugin_refused`, and the provenance flags are not carried. No caller. aweb counted on 2026-11-30 (aweb 70468109, the five points of 04e14d7d): (1) no executable plugin in any plugin directory on antares, altair, merak or the coordinator's machine, which hold manifest apps only (folio, library); (2) appendix A has no `plugin` call; (3) the pilot's install path (aweb-adyx.23) installs Tasks by manifest from a resident; (4) every documented install is a manifest install from a resident home (`docs/naapp-access.md`:7, :20; `docs/app-events.md`:62; `docs/app-installation-api.md`:94, :106, :254), and the provenance flags appear in no doc but the command reference; (5) see the host-only row | decided: no caller (aweb 70468109) |
| Host-only install | `aw plugin install` with no resident identity installs into the per-machine plugin directory and warns that app events were not registered (`cli/go/cmd/aw/plugin.go`:759) | not carried. Every `aweb` command resolves a standing home (section 1.2), and each home holds its own manifests (section 3.1), so an install with no home has nowhere to write. Its one caller is `aw`'s own check of that warning in the folio-wakes e2e (`scripts/e2e/folio_wakes.py`:182), the old-client half this work replaces | decided: no caller (aweb 70468109) |
| Hook bindings: `hooks bindings\|activate\|revoke` (.11.4) | `aw hooks bindings <app-id>` reads the team's hook bindings of an installed app; `aw hooks activate\|revoke <app-id> <binding-id> [--yes]` shows the act and signs an `aweb.owner-act/1` with the team key from `~/.awid/team-keys/`, for the audience and team of the worktree's selection; activation first fetches the manifest from the app's origin and signs only what it still declares at the binding's digest, and revocation never asks the origin (`cli/go/cmd/aw/hooks.go`:1–441) | `aweb hooks bindings\|activate\|revoke`, the same arguments, checks, shown act and JSON, from the selected standing home: the server, the team and the member's signature are that home's one reading, and the act's audience is that reading's service. Differences: the team key is the one the home holds at `team-keys/`, or with `--founder-home HOME` the one an own-domain founding's home retained, chosen and checked against the namespace's `_awid` record as for `id team remove-member`, so a member without it is refused `owner_key_required` before any fetch; a hosted team, whose key the hosted service holds, is refused `owner_key_required` before any request; without `--yes` the owner confirms at a terminal of their own, and an agent runtime is refused `confirmation_required`, as for every confirmation of this client; activation reads the manifest version the team installed, where `aw` reads the highest the app offers and refuses the binding once the app adds a newer one | proposed (aweb-adyx.11.4) |
| App roles held by people: `app role designate\|revoke`, `app credential replace` (.11.4) | `aw app role designate\|revoke <app> --role R --principal ID [--yes]` and `aw app credential replace <app>` sign `human-role.designate`, `human-role.revoke` and `human-credential.replace` as `aweb.owner-act/1` with the team key from `~/.awid/team-keys/` and post them, with no team-auth and no redirect, to the human origin the app's pinned manifest declares; designate and replace take the holder's export with `--credential` and `--notice-contact`, check that the holder's certificate is an active certificate of the team under its current key and that the holder's ID chain shows a human, and show the holder and the passkey fingerprint before signing; without `--credential` the owner registers their own passkey first (`cli/go/cmd/aw/app_role_cmd.go`:1–485; `cli/go/cmd/aw/app_role.go`; `cli/go/cmd/aw/app_holder.go`:26–101; `cli/go/cmd/aw/app_holder_export.go`) | the same subcommands, flags, checks, shown act, delivery and refusal codes, from the selected standing home. The manifest that names the app and its human origin is the team's installation's, read and checked as [Commands from the team's installation](../app-installation-api.md#commands-from-the-teams-installation) rule 1 requires, and no home's manifest is read (`app_installation_inactive` where the team has no active installation). Reason: becoming an owner must not require a person to know which home installed the app (aweb-aekb item 5). Differences: the team key is chosen as for `hooks activate` (the home's `team-keys/` or `--founder-home HOME`, a hosted team refused `owner_key_required`); the team, its roster and the holder's ID tree are read at that one registry, the team's pin, as `id team remove-member` evaluates a member, where `aw` reads its default registry and follows the holder's address to a discovered one, so a holder whose ID is not at the team's registry is refused `principal_status_unavailable`; `--credential` is required (`credential_required`): a holder is a person and the owner signs from a home, so an owner who holds the role registers as themself first, in two commands where `aw` has one; without `--yes` the owner confirms at a terminal of their own | proposed (aweb-adyx.11.4) |
| The holder's passkey: `app credential register` (.11.4) | `aw app credential register <app> --role R [--out FILE]`, from the holder's own workspace, which has the app installed: starts a credential handoff at the app origin with team-auth v2 as the holder, opens the page at the app's human origin in the browser, receives the return on a loopback listener, collects the registered public credential with the handoff's own key, and writes it with the holder's team certificate and ID chain as the export the owner designates; prints the passkey's fingerprint (`cli/go/cmd/aw/app_role_cmd.go`:113–206; `cli/go/cmd/aw/app_holder.go`:103–196; `cli/go/internal/handoff`, copied whole to `cli/go/aweb/internal/handoff`) | the same handoff, export and fingerprint. Differences: the holder is a person, selected as every person is (`--human`, `--human-domain`, or the one signed in on this machine) at a terminal, and never a home, which signs as itself and is not a human; a person selects no home, so the manifest is the person's team's installation's, read at that membership's service and checked as [Commands from the team's installation](../app-installation-api.md#commands-from-the-teams-installation) rule 1 requires; the team (`--team`), certificate and chain are the person's membership on this machine; a handoff's refusal keeps its code under `--json`; the last line names the owner's next command, `aweb app role designate … --credential FILE`, with the file written and `--notice-contact CONTACT` only when the role's designation names one, since the owner's step is a second command | proposed (aweb-adyx.11.4) |
| A holder's session actions: `app human` (.11.4) | `aw app human <app> [<action>] [--<param> <value>...]` runs a session action the app's manifest declares under `owner_acts.session_actions`, in a console session a browser passkey login opens for a holding of the action's role: a session handoff started with team-auth v2, requests signed with the handoff's key, one renewal, a confirm sent at most once and completed by reading, a protected field typed at the terminal with no flag, terminal-only output written to `/dev/tty`; an agent certified directly by a human asks for that human with `X-AWID-ID-Chain` (`cli/go/cmd/aw/app_human.go`:1–349; `app_human_confirm.go`, `app_human_output.go`, `app_human_terminal.go`, copied unchanged; `cli/go/cmd/aw/app_holder.go`:143–167, 216–242) | the same actions, session, completion, protections and refusal codes. Differences: the selected standing home asks for itself or for the human who certified it directly; a person asks for themself with `--human` and `--human-domain`, or as the one signed in on this machine when no home is selected; either way the manifest is the team's installation's, as for `app credential register`; aweb's own flags (`--identity-home`, `--team`, `--json`, `--human`, `--human-domain`) are read wherever they are given and every other flag is the action's parameter | proposed (aweb-adyx.11.4) |
| Grant home | a directory holding `grant.yaml` and `grant-signing.key` (`cli/go/awconfig/grant_home.go`:51–73) | a grant seat: the same two files in aw's formats under the standing marker, with the seat's registry pin, and nothing else (section 3.1). A seat holding any resident file is refused as mixed. Mail, chat and `events stream` act from a seat as its grant's subject; an encrypted send and every command that needs the resident's own authority refuse it. Mint verifies the resident's binding as team connect does (the pinned registry, the team server record under the team's current key) and writes `aweb_url` and `team_did_key` from that reading; the seat uses it as its binding and never reconfirms it. A permanent run's mint writes the same pin and replays it under the seat lock if interrupted. A changed team key or server record is refused, and the seat is minted again. `who --session --json` presents the locally recorded subject and grant, with `grant_status` `unknown` before local expiry or `expired` after it; it does not read live grant state. Default `who` retains its ID-tree verification | decided (Antares a5514eeb, f6b7f388) |
| Encryption key setup, rotation, renewal and inspection | `aw id encryption-key setup\|rotate\|show`, and the same setup, re-signing, renewal and publication before an encrypted send and before a networked command, holding the keyring's own lock across the publication (`cli/go/cmd/aw/id_encryption_key.go`:100–330, `cli/go/cmd/aw/encryption_renewal.go`, `cli/go/cmd/aw/mail.go`:675–690) | `aweb id encryption-key setup\|rotate\|show`, with aw's JSON (`status`, `key_id`, `public_key`, `private_key_path`, `state_path`, `assertion_path`, `published`, `publish_skipped`, `warning`), and the same steps before an encrypted send and before a mail or chat command. Each write holds `standing-home.json` exclusively (section 3.1) but never across a publication, which readers would otherwise wait out: the key is prepared under the lock, published without it, and recorded under it again only while the published assertion is still the active one. Publication goes only to the home's pinned registry and its checked service | proposed |
| A person's sign-in and their ID | `aw auth login` is a browser device login for the host CLI (`cli/go/cmd/aw/auth.go`:47); a hosted account is made with its identity by `aw init --new-account` | `aweb auth login EMAIL` signs an account in by an emailed code and issues no ID: the sign-in is the one in use with no ID (`signed_in`), and the person's ID is issued by their first organisation (`aweb org create NAME`, for the sign-in's own key) or by an organisation that invites them: `aweb team join` of a hosted invitation takes the ID from the organisation that made it, for the sign-in's own key, in the same command. Reason: the person model (Juan, 24 Dec 2026): an ID is issued by an organisation, with an address in it, so that a person who signs up can take part as any other person; an ID issued by a sign-in had neither an organisation nor an address | implemented ("Hosted sign-in inputs and custody" and "Hosted organisation creation" below) |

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

### 2.8 The wake service

The wake service keeps `aweb wake run` running for this user: a launchd agent
on macOS, a systemd `--user` unit on Linux. It is the released product's
`oats aweb wake install | status | uninstall` (oats-aweb v1.49.2,
`lib/wake-service.mjs`) for the standing broker.

The same service admits new agents from members' enrolled machines into the
ordinary teams whose keys this user's own-domain foundings hold here. This
includes new agents that the founder starts on another computer. On the
computer that holds the founder home, an organisation start admits there
(`team_founder_home`) and asks no holder. `org create` on an own domain
installs the service too. A founding still completes if the service cannot
run. New ordinary starts through the holder wait for a reachable holder.

`aweb machine add` installs and starts it. It says the machine is added only
once the service runs, then the next command. When it already runs this
release, `machine add` does nothing to it. When it cannot run or start, which
includes a machine with neither launchd nor systemd running (a container may
have only `systemctl`) and another `HOME`, the machine stays added: the command
says so first, then the cause and the command to run once it is fixed, and
exits 1 with the cause's code; running `aweb machine add` again tries again.

For a fresh or existing own-domain founding, prepare the holder before the
next new agent start. At the host and account where the team's current key is
already held, run `aweb wake service install` on a supported service manager
and check `aweb wake service status`, which also shows what the running
holder reports: the teams whose keys it holds and the registry it reads each
at, or why it holds none, and its last error with its time. The holder logs
the same once as it starts, and the broker keeps it in `status.json` as
`key_holder`. Without a supported manager, supervise
`aweb wake run --framework-node <absolute-node-path>` with the installed
pair and an initialized standing wake store. The service carries the
machine's requests to that holder. Keep the pending seat and receipt when the
holder has yet to answer. Explicit handoff recovery remains available to the
authorized operator. An already admitted agent resumes using its membership.
Use a custodian host or OS account inaccessible to the agent runtime when
claiming custody isolation. A user-local service provides availability under
its account's existing access rules.

**Commands.** `aweb wake service install | status | remove [--json]`:
- `install` is what `machine add` runs, and is how an upgraded aweb replaces
  the one running;
- `status` reads, and changes nothing;
- `remove` stops the service and removes its unit. With no unit it does
  nothing. It then removes the timer of the organisation's automations when no
  organisation's directory is registered with it (section 2.8.2).

**Resident custody drain.** When the unit serves resident custody, `install`
and `remove` first drain it, in the store's private `machine-custody.json`:
`{"version":1,"drain":"<uuid>","drain_owner":"did:aw:…","drain_lease":"<dev>:<ino>","runs":{…}}`. The
drain is authorized by the selected machine owner. While it is recorded,
custody admission refuses with "the installed machine owner is draining
resident custody". The drain keeps new runs out while the unit changes.

An `install`, by an update or after a change of Node, keeps the recorded runs,
open or closed: to a permanent agent that runs it is one more restart of the
service. The run stands on its grant and on the agent's own key, neither of
which the service holds. The new unit restores the custody of each open run
on the same socket within seconds, and its entry identifies the socket that a
killed one left. A `remove` leaves nothing that could restore them: a recorded
run that still depends on custody refuses it, and one that completes
discharges the closed runs. A change that fails clears the drain and keeps the
runs.

For its whole drain, the process holds an exclusive lock on the lease file
`machine-custody.drain`, from before it records the drain until after it
clears it. The lease must be a private regular file of this user with one link,
on the store's file system, and it is opened without following links and
closed on exec, so the broker, companion and service manager that a change
starts never hold it. A lease the process creates is set to 0600 whatever
the umask. The drain records the lease's device and inode as `drain_lease`. An unsafe lease file refuses with "the machine custody
drain lease … is not a private regular file of this user on the store's
filesystem".

A change killed partway through leaves its drain recorded beside a free lease,
because the kernel drops a dead process's lock. The next `install` or `remove`
by the owner named in `drain_owner`, under the same authorization, takes the
drain over and completes. This includes an `install` that finds the unit
already this release and running under an unchanged process, which ends the
recorded drain because the interrupted change had completed. It also includes
a `remove` that finds no unit file, but only on the manager's definitive
answer that it has no job: launchd's "no such job", or systemd's `not-found`
load state together with the `inactive` active state. A launchd job can stay
loaded after its plist is gone, and a systemd unit deleted and reloaded while
it runs is `not-found` yet still active, so any other answer, or none, keeps
the drain. That check runs under the drain's lease, after the index is read
and before anything is written, so an `install` cannot create the unit or
start its job between the answer and the takeover; and it settles only the
drain still recorded there. Likewise, `remove` deletes a
plist only after launchd has either unloaded the job or said it has none. The
takeover itself discharges nothing: while a run still depends on custody, a
`remove` refuses, and the earlier drain stays recorded; an `install` goes on,
whichever of the two was interrupted. It is refused:
- while another process holds the lease: "a change of the machine custody unit
  is in progress: rerun once it has finished";
- when another owner recorded the drain: "an earlier machine custody drain
  belongs to another machine owner";
- when no owner was recorded: "an earlier machine custody drain has no
  recorded owner and cannot be taken over";
- when the lease file is no longer the one recorded in `drain_lease`, because
  it was removed or replaced while the old one is still open (a filesystem
  reuses an inode number only once no process holds the file, so a match
  with a free lock still shows that nothing holds the recorded lock): "the lease of an earlier machine custody drain
  was replaced, so its process cannot be shown to have ended".

In the last two cases no command may take the drain over, and resident custody
stays unavailable on the machine. The message names `machine-custody.json` and
the lease file and asks that both be left exactly as they are, as the record of
the interrupted change, for the machine owner to reconcile. Editing the index
by hand is not a remedy: removing `drain` alone leaves `drain_owner` and
`drain_lease` behind, which makes the index invalid.

**The unit.** Its label is `ai.aweb.standing-wake`, beside the released
`ai.aweb.wake`, which this never touches:
- systemd: `${XDG_CONFIG_HOME:-~/.config}/systemd/user/ai.aweb.standing-wake.service`,
  with `Type=simple`, `Restart=always`, `RestartSec=10` and
  `WantedBy=default.target`;
- launchd: `~/Library/LaunchAgents/ai.aweb.standing-wake.plist`, with
  `RunAtLoad` and `KeepAlive`, and its log in
  `~/Library/Logs/ai.aweb.standing-wake.log`;
- its program is `[ABS_AWEB, wake, run, --framework-bin, ABS_FRAMEWORK,
  --framework-node, ABS_NODE]` (section 2.8.1), over the default standing
  store, which `install` makes when there is none;
- its environment is `PATH` only: the directories of those executables and of
  `tmux`, then
  `/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`.

**What `install` does.** It proves the framework (section 2.8.1). When the
unit is already this one and its process is the running broker, at this
executable's version and commit, it stops there. Otherwise it writes the unit
and starts it:
- systemd: `daemon-reload`, `enable`, `restart`;
- launchd: a loaded job is booted out, and once launchd says it is gone (up
  to 30 seconds) the unit is bootstrapped. It is never kickstarted, because
  a kickstart of a replaced program fails.

It then waits up to 30 seconds for the unit's process to answer as the broker,
at that version and commit. A rerun completes an `install` that stopped part
way.

**What is refused, or fails.** Exit 2, before the unit or the manager is
changed:

| Code | When |
| --- | --- |
| `wake_service_inside_instance` | `install`, `remove`: in an agent's own shell (`OATS_INSTANCE_HOME` or `OATS_HOME` is set), whose `PATH` the unit would record |
| `wake_service_state_dir` | `install`: `AWEB_STANDING_WAKE_STATE_DIR` is set, and the unit would not carry it |
| `wake_service_home` | `install`, `remove`: `HOME` is not the user's own, whose one service launchd and systemd would replace |
| `wake_service_path` | `install`: the framework or the host's Node.js fails its proof (section 2.8.1) |
| `wake_service_unsupported` | the machine has neither launchd nor systemd running |
| `wake_service_conflict` | the file at the unit's path was not written by `install` |
| `wake_service_unsupervised` | `install`: a broker started by hand is running |

Exit 1, after a step ran: `wake_service_manager` names the manager's command
that failed and what it said, and `wake_service_not_running` names the log.

Two warnings do not stop it: `tmux` is not on `PATH`, and, on Linux, systemd
lingering is off, so the service stops when the user logs out.

**Beside the released aw's wake daemon.** Both can run for one user on one
machine, and neither reads, starts or stops the other:

| | Released `aw` | This service |
| --- | --- | --- |
| Label | `ai.aweb.wake` | `ai.aweb.standing-wake` |
| Store, with its lock and control socket | `~/.config/aw/wake` | `~/.config/aweb-standing/wake`, which refuses the released one |
| Log | `~/Library/Logs/ai.aweb.wake.log` | `~/Library/Logs/ai.aweb.standing-wake.log` |
| Trust pins | `~/.config/aw/known_agents.yaml` | `~/.config/aweb-standing/known_agents.yaml` |

Their workers' temporary copies share a name pattern in the system's temporary
directory. Each is a fresh directory, and neither daemon removes one that is
locked in use.

An agent is woken by the daemon its home is registered with: an agent the
released `oats` started by the released one, and an agent `aweb spawn` started
by this one. This one refuses a released home. The released daemon does not
refuse one of ours, so registering such a home with `aw wake register`, by
hand, would deliver its mail twice: never do that.

### 2.8.1 The framework the wake service runs

**The release layout.** `ABS_AWEB` is the real path of the executable running
`install`, so the unit names the physical release, never a public link to it.
Its basename must be `aweb`. In that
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
failed step, before any manager call or unit write. A managed
broker refuses to start a worker from a launcher that fails the proof.

**The host interpreter.** The framework runs on host Node, as it does today.
It is outside the private bundle and outside `framework.bundle_sha256`.

- `install`, right after the operator-shell refusal, selects Node once: the
  `node` on the operator's `PATH`, resolved to its real path. It then pins the
  path to that Node that survives an upgrade of Node, by the framework's one
  rule for a node path written into something that outlives the process
  (`framework/lib/stable-node.mjs`, `stableNode`, ported): Homebrew's
  `<prefix>/opt/<formula>/bin/node` when it resolves to that real path, else
  the first `node` on the operator's `PATH`, outside a versioned Homebrew keg
  and an agent's `.oats/bin`, that resolves to it, else the real path itself
  (aweb-aeih). It verifies the pinned path as every start does (below), and
  checks the version against the framework's range `^22.13.0 || >=23.4.0`.
- `install` refuses, with `wake_service_path` and a sentence saying to put a
  Node.js that stays first on `PATH` and rerun, a pinned path that goes away
  before the service does: one with a `fnm_multishells` directory (the link
  fnm makes for one shell, which goes away when that shell ends), or one in
  a temporary directory (the system's temporary directory, `/tmp`,
  `/var/tmp`, `/var/folders`, their `/private` forms and
  `$XDG_RUNTIME_DIR`).
- What the version managers get. Homebrew: the `opt` link, which each
  upgrade moves, so the service keeps running across upgrades. fnm: its
  per-shell link is refused at install; its default alias
  (`$FNM_DIR/aliases/default/bin/node`, a linked directory) passes the same
  checks and is followed. nvm: it puts each version's own directory on
  `PATH`, so the pinned path is that version's real path, which lasts until
  that version is removed; a start then refuses and names the repair (below).
  asdf: its shim is a shell script, which the interpreter rule does not
  admit as a stable choice; with asdf the pinned path is the real path of the
  version found, as with nvm.
- An unsupported version is refused with `wake_service_path`, carrying the
  framework's `E_NODE_UNSUPPORTED` reason with the version found and the
  range. A missing or unusable interpreter is also `wake_service_path`.
- A foreground framework command a person runs, such as `aweb spawn`,
  selects Node by the same rule at each invocation, refuses with
  `framework_refused` where `install` refuses, and executes that absolute
  path explicitly. It pins and records nothing and takes no override, so it
  a later invocation may select another
  admissible interpreter. The managed `wake run` keeps its pinned
  `--framework-node` and its rechecks.
- Once selection and the proof succeed, the foreground command hands its
  process to the framework: on Unix, aweb is replaced by the proved Node
  running the proved launcher, which imports the kernel in that process,
  with the arguments after the verb, aweb's environment, working directory
  and terminal streams. aweb's `--json` before the verb is handed on as the
  framework's `--json`, after the soul, or right after the verb when the
  first argument is a flag. Every signal then reaches the framework once,
  whoever sends it: an interrupt or quit from the terminal, or a termination
  sent to the command's pid or to its process group. The caller observes the
  framework's own ending: its exit status, or its end by a signal, which a
  shell reports as 128 plus the signal; a SIGKILL sent to the pid ends the
  command. A selection or proof refusal (`framework_refused`), or a handoff
  that fails to start, is reported by aweb before anything runs.
- The pinned absolute path is in the program as `--framework-node
  ABS_NODE`, beside `--framework-bin ABS_FRAMEWORK`. The argument binds the
  managed `wake run`. `install` takes no override for it, and no environment
  variable feeds it.
- The pinned path is resolved again before each managed start and each
  worker start, one name at a time, following every link on the way (at most
  32; more, or a loop, is refused). Each link is admitted only when the
  directory that holds it, and every directory above, passes the ownership
  and permission rule below, with its macOS admin-group exception: that
  directory is what could retarget the link, and a link's own mode means
  nothing. The resolved interpreter is then rechecked as before (regular
  executable, ownership and permissions, version in the range), and it is
  what runs: the broker executes the resolved path explicitly, never through
  a shebang or a `PATH` lookup, for its JavaScript worker and for the
  framework launcher.
- A retarget of a link by its trusted owner, as an upgrade of Node moves
  Homebrew's `opt` link, is accepted, and the next start runs the new Node.
  The protection is the same as pinning the real path: whoever can retarget
  such a link already owns the directories that hold the Node it named, and
  could replace that Node in place, which the rule has always accepted. An
  admissible replacement at the same path by its trusted host owner is also
  accepted. A missing, dangling, unsafe or unsupported interpreter, and an
  unsafe link, are refused before anything is used for the launcher. No
  content pin binds host Node; the private bundle's byte binding and its
  replacement refusals are unchanged.
- A start refused for its interpreter names the one repair: run `aweb wake
  service install` in your own terminal with the Node.js you want first on
  `PATH`. Reinstalling aweb does not repair it, and that refusal does not say
  to. A start refused for the bundle still says to reinstall the owned
  wake service from the matching release.
- The unit's environment is `PATH` only, and the operator-shell refusal comes
  first.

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
directories above them, and the same rule applies to `ABS_NODE`, with one
exception: on macOS, a directory above `ABS_NODE` may be writable by the admin
group (gid 80), as Homebrew's are. This trusts a program already running as
another admin of that Mac, who could become root with their password. Unsafe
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

No worker runs after a failed proof.

**What is checked of it.**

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
    pinned as `--framework-node` by the stable-node rule: Homebrew's `opt`
    link, a link on `PATH` that resolves to it, or the real path (nvm's
    shape);
  - a pinned path with a `fnm_multishells` directory, or in a temporary
    directory, is refused at install with words saying what to put first on
    `PATH`;
  - the pinned supported interpreter is the one used, even when the
    manager's `PATH` finds another `node` first;
  - refused with `wake_service_path`: an interpreter outside
    `^22.13.0 || >=23.4.0` (with the `E_NODE_UNSUPPORTED` reason), a missing
    or unusable one, and one with unsafe ownership or permissions;
  - at a managed start or a worker start, a bound interpreter that fails
    its recheck refuses before it is used for the launcher;
  - a `--framework-node` that is relative is refused before use; so are a
    link to nothing (naming both), a link in a directory another user could
    change (naming the link and the directory), a loop of links, and an
    unsupported version after a retarget;
  - the accepted neighbours: a retarget of a link by its trusted owner, as a
    Homebrew upgrade of Node moves the `opt` link and removes the old
    version, passes the recheck, and a worker started after it runs the new
    Node; a linked directory on the way (fnm's default alias) is followed;
    an admissible replacement at the same path by its trusted host owner
    passes the recheck and is used;
  - a start refused for its interpreter names `aweb wake service install`
    with the wanted Node.js first on `PATH`, and not reinstalling aweb;
  - the worker and the launcher run by executing the resolved interpreter,
    with no shebang or `PATH` lookup;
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
  - the new pair succeeds through the exact owned reinstall.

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
  archives carry only `LICENSE*` and `README*`. The wake service admits only
  an executable named `aweb`. The binding goes into the release metadata of the executable that runs the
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

### 2.8.2 The timer of an organisation's automations

An organisation's automations (product spec section 12) run from the
framework's host timer: a launchd agent or a systemd user timer that runs the
tick at second 0 of every minute (`framework/docs/schedules.md`, The host
timer's unit). The tick runs only the directories in its registry. This
section says which directories are registered, and when the timer is installed
and removed.

- `aweb machine add`, once the wake service runs, runs the release
  framework's private `tick-install` in the directory the add runs in. When
  that directory is in an organisation's directory whose `aweb-local.yaml`
  names a machine (`machine: <team>/<machine>`, Appendix D), the directory is
  registered and the timer installed. The add says "The automations of the
  organisation in DIR now run here, as TEAM/MACHINE." Anywhere else nothing is
  registered and no timer is installed. A personal machine runs none of an
  organisation's automations, and the add says to run it in the organisation's
  directory. A machine whose wake service could not be set up is refused,
  added (section 2.8), and installs no timer either. A machine whose framework cannot run (no node on
  `PATH`, no release layout, a failed proof) is added with a warning that the
  organisation's automations cannot run there. A timer the framework fails to
  install leaves the machine added and its service running: the add says so
  and fails, and the next add tries again.
- Under the native pair the unit runs the release's launcher with its node,
  the pair the wake service runs (section 2.8.1), never `bin/oats.mjs`.
- `aweb wake service install`, which an update runs, has a timer that an
  earlier version installed run this one, with the framework's private
  `tick-renew`, while a directory is registered. The unit names the launcher of
  the version that wrote it, and that version may not take what the
  organisation has applied since. The unit keeps its `PATH`, and its node
  unless that node cannot run this version: then the new node's directory
  comes first on that `PATH`. A timer that somebody turned off stays off, and
  the command says so. The command makes no timer, changes
  none that is not the pair's, and loads nothing again when the unit is the
  same. A timer that cannot be renewed leaves the service installed: a warning
  says why, and to run `aweb machine add` in the organisation's directory.
- A directory whose `aweb-local.yaml` is gone, or has no `machine:`, leaves the
  registry at the next tick, once none of its jobs holds a slot.
- `aweb wake service remove`, after the service, runs `tick-remove`. That
  removes the timer when no directory is registered, and leaves it otherwise.
  Where the framework cannot run, the service is removed and a warning says
  the timer was not checked.

The JSON of `machine add` carries `tick`: `{installed, directory, machine,
warnings}`, or `{installed: false, reason}`. The JSON of `wake service install`
is `{started, tick_renewed, tick_active, warnings}`, and that of `wake service remove`
`{removed, tick_removed, warnings}`.

## Founding an organisation

The public command is `aweb org create [--root-domain DOMAIN] NAME`. The name is required at creation. These examples specify the customer interface for the new line. The installed new-line executable is `aweb`; at the cut it becomes `aw`. These are new-line commands. The frozen `cmd/aw` executable retains its released service and commands unchanged. The release pair builds `cli/go/aweb/cmd/aweb`, and qualification exercises that installed binary.

- Hosted. For a person who needs to sign in, `aweb auth login ADDRESS` sends a single-use code. Enter it in the initiating CLI to obtain the scoped login. Preserve attempt binding, expiry and limits on guesses. No dashboard visit is required. A person who already has the required login skips this step. The sign-in makes an account and issues no ID (person model, Juan 24 Dec 2026: a person's ID is issued by their first organisation). `aweb org create acme` creates the hosted child `acme.aweb.ai` with two teams, `admin` and an ordinary one, `main`, issues the signed-in person their ID under it when they have none, registers their address, and admits their registered ID to both.
- Own domain. `aweb org prepare --root-domain acme.com` works offline with no organisation name or controlling terminal. It saves domain-scoped setup and prints the exact public DNS TXT owner and value to publish. Its output shows the subsequent create command with a placeholder for the name. Preparation grants no public authority. On aweb-hosted infrastructure use the hosted registry. For self-hosting, `aweb org prepare --root-domain acme.com --registry https://registry.acme.com` includes that registry in the printed DNS record. Create discovers and checks that registry and refuses a conflicting selection.
- After DNS publication, `aweb org create --root-domain acme.com acme` completes the organisation named acme at exactly acme.com. This also works without a prior prepare when matching DNS and the required protected signer material already exist and the caller supplies their references. The CLI must document those inputs and their exact option names in its help. A previous CLI invocation is never a credential.
- Run again for an organisation that is already founded, the same command takes it up on this computer, from a copy of its founder home. It installs the founder's current membership of every team they are in there: `admin`, `main`, and each team made since, which the registry lists to the founder's own key, whether or not the copy holds that team's key. It admits them to no team. A team whose membership it could not install is named with why, in words and in `teams_not_taken_up`.
- Default own-domain creation can run on the founder’s behalf without a TTY or approval service. It uses the namespace controller to authorise the founder identity, the founder's own key to prove possession and each team's key to admit the founder to the organisation's two teams, `admin` and an ordinary one, `main`. It reports completion only after verifying the organisation record, the registered identity and active membership of both. The starter definition is `aweb-org.yaml`, where `main` offers the soul that ships with aweb, `aweb-agent`; membership lives in the registry.
- The founder is in both teams under one name of their own: `--member-name`, or the account name of whoever runs an own-domain creation, or the part of a hosted person's address before the `@`. `main` becomes the team they act in when they name none. That name is also the founder's address in the organisation, `DOMAIN/NAME`: the founding registers it with the namespace key after the founder's ID, reads it back, and only then admits the founder, with both team certificates carrying it as `member_address` (person model, Juan 24 Dec 2026: a person gets an address when their ID is issued; `docs/id-certificates.md`). An address already registered to another identity stops the founding as `founder_address_conflict`.
- Missing DNS leaves setup pending. Conflicting authority or another existing founder stops creation. Retry after a partial write reconciles the same keys and state. A completed retry returns the same organisation and founder.
- Optional `--prove-human` on create requests authenticator evidence bound to this founder's original creation. Report the verified grade or an explicit failure if the requested proof cannot be obtained. Default creation carries no independent human-presence evidence. The CLI may run without a TTY even when the optional authenticator requires the person to act.


Hosted sign-in inputs and custody:

- `aweb auth login ADDRESS` reads the single-use email code in the initiating
  CLI, including from stdin when no terminal exists. It never writes the code
  to retained state or accepts it as a command-line option. `--service ORIGIN`
  selects the hosted service (default `https://dashboard.aweb.ai`), `--registry
  ORIGIN` explicitly pins the modern identity registry, and `--auth-home DIR`
  selects an existing protected sign-in home or the home to prepare. The default
  is a per-service/address directory under the user's `.config/aw/founder-auth`.
  The sign-in makes an account and nothing else: it issues no ID, registers
  no key and asks the service for none (the session answers `person: null`).
  It answers `status: "signed_in"`, code `signed_in_without_id`, with empty
  `did_aw`, `did_key` and `domain`, and says that the ID comes with the
  person's first organisation: `aweb org create NAME`, or the invitation
  that gives them one. The account is the one in use on this machine, and
  `aweb auth status`, `select` and `list` show it with no ID. A command that
  needs a person says the same and signs nothing; `aweb status` works.
  A sign-in made by a client up to 0.1.9, which issued the ID under the
  service's own domain, is read and used as it is; its next emailed code is for
  the scopes of today. Such a client on the same machine also still reads it.
  It refuses the sign-in of a person whose ID is under their organisation,
  whom it cannot serve (`internal/olderclient/accepts.go`).
  A person who signed up in the browser has an ID whose key the service holds:
  the session answers `person` with `custody: "service"`, and the sign-in binds
  no key of this machine. Their current key is read at their registry, they
  are selected, and `aweb auth list` names them. A command that would sign as
  them here is refused (`service_custody`); `aweb machine add` asks the service
  instead (aweb-aeie). The sign-in requests `cli.machine_add` with the other
  scopes.
- Before a key of a person's own becomes their ID's, aweb says what losing it
  means: `aweb org create NAME` and `aweb team join` for an account with no ID,
  `aweb id enroll` and `aweb id human init`, and `aweb org prepare` for an own
  domain (`internal/foundercli/own_key.go`). At a terminal the person goes on
  with Enter or stops with `n` (`own_key_declined`): nothing is made and no
  organisation is asked. An account is told the other way too: to start in the
  browser, where the service holds the key. With nobody at the terminal it is
  said on stderr and the command goes on; with `--json` it is the answer's
  `key_notice` (in a join, `identity.key_notice`). It is said once: a rerun that
  finds the request made, or the keys there, does not repeat it. On an own
  domain it names the directory to copy, which brings back the organisation and
  the founder's ID ([If you lose this computer](../own-domain-install.md#if-you-lose-this-computer)).
- An account that had no ID when it signed in here may get its person in the
  browser: `aweb org create NAME` reads the session again before it takes the
  account for one with no ID, and then gives the organisation made there its
  directory. Only an instruction that was sent counts as a creation begun here.
- A person whose key the service holds reads their mail here through the
  service, which runs their client
  ([a held person's own computer](../mail-and-chat.md#a-held-persons-own-computer)).
  `aweb mail inbox`, `mail show --conversation-id`, `mail threads`, `mail sync`
  and `events stream` print what it read, for the person at a terminal and for a
  program that names them with `--human` and `--human-domain`. The team is
  `--team`, or the person's one team. Two requests serve them, signed with the
  session's key and naming no ID, under
  `/api/v1/cli/sessions/{session_id}/teams/{team_id}/mail`:
  `GET /api/v1/cli/sessions/{session_id}/teams/{team_id}/mail/stream`,
  server-sent events, each one line of `mail sync --json`, with
  `since` a cursor or `recent=0` for no mail before the first `synced` line; and
  `GET /api/v1/cli/sessions/{session_id}/teams/{team_id}/mail/threads/{conversation_id}`
  with `newest` (1 to 500) and `before`, the
  answer of `mail show --json`. A stream that is cut, or gives no line for 75
  seconds, is opened again from its last `synced` line, and a program sees one
  sync. An `error` line `session_ended`, `not_a_member` or
  `reading_not_allowed` ends the command.
  - Where the person has not let this computer read, both answer 403
    `reading_not_allowed` with `approve_url`, a page at the service's origin; an
    address of another origin is dropped. At a person's terminal
    (`humanAtTerminal`) the command prints it, asks again every 3 seconds for at
    most 30 minutes, and goes on. Anywhere else it is refused with the address.
    `aweb team connect` takes that refusal for its yes: the service gives it only
    for a team whose mail it reads.
  - Nothing is marked read, so `mail inbox` shows a mail until the person reads
    it in their browser. `--show-all`, `--cursor`, `--rows-only`, `--message-id`,
    `--envelope` and `--limit` of `mail show` are refused: the service answers
    no such question.
  - A send, reply, answer, resolve or reopen is refused `service_custody` and
    names the service's address. In `mail sync` it is an `error` line with
    `code` `not_sent` and `reason` `needs_browser`.
  - `aweb team connect` connects nothing: the service does. It says whether it
    has, or `not_connected_yet`.
  - A service that has no such route is `service_custody` too.
- The organisations the signed-in person has at the service, made on the site
  or on another computer, are read from the session:
  `GET /api/v1/cli/sessions/{session_id}/organizations` answers
  `{"organizations": [{domain, registry_origin, person_id, custody,
  admin_team_id, teams}]}`. An answer with an entry that cannot be meant (a
  domain that is not canonical or is listed twice, a custody other than `self`
  or `service`, an admin team that is not `admin:<domain>`, a team of another
  domain) is refused whole. `aweb status` lists them with the ones this
  computer keeps. A list that could not be read is said, and is never "none
  yet". The list only says where to look: nothing is believed from it.
- `aweb org create NAME`, when the person already has NAME at the service and
  this sign-in did not start making it, gives it a directory here instead of
  making another: the person's certificate of each of its teams is proved
  current at the organisation's own registry (its domain names that registry;
  its namespace is under the controller its DNS establishes, by the
  parent-authorised delegation for an inherited record; the team's key is the
  one that controller last signed for it; the certificate is the person's,
  under that key, registered and not revoked), and then `aweb-org.yaml` is
  written, as a creation writes it. A file with other content is kept and the
  command refuses. A person whose key is on this computer has those
  certificates installed in their record; one whose key the service holds
  keeps nothing here. A list that cannot be read refuses the command, since it
  may hold the name.
- The sign-in keeps the directory that each organisation was given here
  (`directories.json` in its home), which counts while its `aweb-org.yaml` names
  that organisation. `aweb auth login` ends with the command for each of the
  person's organisations that has none, and for which this computer holds no
  membership: `mkdir -p ~/NAME && cd ~/NAME && aweb org create NAME`, in
  `--json` as `next`, one a line. `aweb status` lists the same commands, and
  gives the first as the next step until this machine is added. Given its
  directory, an organisation that was there already answers `DOMAIN is in
  DIRECTORY`, not that it was made.
- For a person whose key the service holds, what `aweb spawn` reads and does as
  the person, a member of the team the agent joins, the service does in their
  session, under `/api/v1/cli/sessions/{session_id}/teams/{team_id}`:
  - `GET …/membership` answers `{"certificate"}`, the person's certificate of
    the team in the `X-AWID-Team-Certificate` form. The client proves it
    current as above and writes the same membership artifact
    (`id team fetch-cert --export`).
  - `GET …/members` answers `{"members"}`, the registry's certificate rows of
    the team, the revoked included (`id team members`). A private team's
    roster is the service's word: only a member's key reads it.
  - `POST …/agent-invitations` takes the mint's request body with the agent's
    name, `{subject_id, subject_did_key, subject_id_chain, alias_hint}`, and
    answers 202 `{"state": "pending", "id", "token"}`: the token once, of which
    the service keeps the digest. `GET …/agent-invitations/{id}` answers
    `pending`, `{"state": "issued", "invitation"}` with the team server's
    answer to the mint less its token, or `{"state": "refused", "code"}`. The
    token and the invitation together pass the checks of a mint the client
    signs (`team invite-agent`, which needs `--name` here). The client reads
    once a second for at most 20 s, within the 30 s a start gives the
    command, and then refuses `invitation_pending` and asks nothing more. An
    asking not yet settled answers a second one 409 `already_asking`; the
    person runs the command again.
  - The team's server record needs no service: it and the key act that proves
    the team's key are public registry reads (`id team show-server`).
  A team the person is not in answers 404 `not_a_member`, which the client
  reports as `team_membership_missing`. The reads need the scope
  `cli.team_read` and the invitation `cli.agent_invite`; without it the
  service answers 403 `scope_missing`. A sign-in asks for both; a `team join`
  sign-in asks for neither.
- What a sign-in allows is said in the service's words, the same as in its
  email: `permissions` in the start answer, and in the attempt's answer while
  it is pending, a list with one string for each thing the asked scopes allow
  that the person should read. The client prints each on its own line before
  it asks for the code, and has no words of its own. It refuses a string that
  is not one line of at most 200 printable characters
  (`permissions_invalid`). When the sign-in asks for `cli.team_read`,
  `cli.agent_invite` or `cli.team_accept` and the field is missing or empty,
  it refuses `permissions_unsaid`, so none is allowed unread.
- The issuer domain, the domain under which the hosted service creates
  organisations (`<name>.<issuer domain>`), is the service's, not the
  client's. A founder's ID is issued by their first organisation, under that
  organisation's own domain, never under the issuer domain itself. A new
  sign-in takes the issuer domain from the `issuer_domain` of the service's `POST /api/v1/cli/sign-in/start` answer, keeps it with
  the sign-in and shows it to the person before asking for the code, so before
  anything is signed under it. An answer naming none refuses as
  `issuer_domain_unavailable`, one that is not a canonical domain name as
  `issuer_domain_invalid`, and a later answer naming another domain than the
  sign-in's own as `issuer_domain_changed`. The service only chooses the
  domain: its `_awid` record must name the registry, and the issued chain must
  verify under the domain's namespace controller, as before. A join with an
  existing ID keeps that ID's own domain.
- A new sign-in tells the service the computer's name: `computer_name` in the
  body of `POST /api/v1/cli/sign-in/start` is the host name without a trailing
  `.local`, one line of at most 64 printable characters. The person is told so,
  with the name, before it is sent. It is there so that a person who lost a
  computer finds it by its name in their account; nothing is authorised by it.
  A computer with no usable name signs in without the field.
- The account session is scoped, expiring, revocable and bound to the local
  subject key. Its identifier is not a bearer credential. Retain the original
  attempt and subject through interrupted calls. A login of an account whose
  session names a person is complete only after that person's head and
  current key have been checked at the independently selected registry: a
  person whose key is this sign-in's own (`custody: "self"`, the ID their
  first organisation issued) against the request and response this sign-in
  retains, a person whose key the service holds against the registry's
  current key. A new session of an account whose own-key ID is registered
  names nobody until the client says who its key is with `person/bind`.
  Email access cannot replace a lost key.
- Default founder keys use protected noninteractive files. Public identity and
  chain records are installed in the canonical `.awid/humans` directory;
  memberships continue to use that record's `teams.yaml` and certificates.
  There is no second account-specific membership store. Selecting a person
  exposes a command-owned signer, not private key bytes. Before each
  signature it checks the identity it retains on this machine; whoever accepts
  the signature checks that the identity is current. Existing explicit keychain-person
  selection retains its own terminal/unlock contract.
- `aweb auth status` verifies the selected hosted session and current identity,
  or the selected own-domain founder's retained custody and current registration.
  For an account with no ID it verifies the session and answers `signed_in`.
  `aweb auth logout` revokes a hosted session and retains the person's original
  key and memberships. Either accepts ADDRESS to inspect or revoke a retained sign-in.
  The frozen `aw` device login and its status/logout remain unchanged.
- `aweb auth list` names the people saved on this machine: every email
  sign-in kept in the user state's `founder-auth` profiles, signed out or not
  (a sign-out keeps the person), with its person's ID or, for an account
  that has none yet, with empty `did_aw` and `domain`, and the selected
  person, marked in use. It ends with the
  `aweb auth select` command for another one, or with how to sign in when
  there is nobody (exit 0). It reads only, and selects nothing. `--json`
  gives `sign_ins`: each `address`, `name`, `did_aw`, `domain`, `service`,
  `in_use`.
- `aweb auth cancel-replacement` stops a replacement of your ID that you did
  not ask for (aweb-aegm.25.3; name aweb-fable 5c9d315a). It runs as the
  person in use here, a hosted sign-in whose key is the ID being replaced, at
  an interactive terminal; a person who is not a hosted sign-in is refused
  with `replacement_not_hosted`, before anything is signed. It looks the
  pending replacement up, shows "Cancel the replacement of OLD by NEW (moves
  at TIME)?", asks once, and
  cancels it. It answers `cancelled`, `too_late`, `frozen`, `none_pending` or
  `declined`.

  The service interface (a deliberate public operator interface, baselined
  in `scripts/check-private-boundary.py`):
  - Both requests go to the sign-in's recorded service origin, the one
    `aweb auth login --service` names, which is also the audience. Each is a
    `POST` whose body is the two bytes `{}` with `Content-Type:
    application/json`, and no redirect is followed.
    - Lookup: `/api/v1/person-replacements/lookup`.
    - Cancel: `/api/v1/person-replacements/{instruction}/cancel`.
  - The signed payload is canonical JSON: keys sorted, no whitespace, UTF-8.
    It has exactly these fields:
    - `v`: 1;
    - `type`: `aweb.person-replace-lookup` or `aweb.person-replace-cancel`;
    - `aud`: the canonical service origin;
    - `method`: `POST`;
    - `path`: the request path;
    - `body_sha256`: lowercase hex SHA-256 of the body;
    - `timestamp`: RFC 3339 UTC, `2006-01-02T15:04:05Z`, equal to the header;
    - the claims: `replaced`, the old did:aw; the cancel adds `instruction`
      and `replacement`, as the lookup gave them.
  - The headers:
    - `X-AWEB-Timestamp`: the timestamp;
    - `X-AWEB-Signed-Payload`: the payload bytes, base64url without padding;
    - `Authorization: DIDKey <old did:key> <signature>`: the Ed25519
      signature by the old key over the payload bytes, standard base64
      without padding.
  - The answers:
    - Lookup: 200 `{"instruction", "replaced", "replacement", "moves_at"}`,
      or 404 with `detail.code` `no_replacement_pending`. The client refuses
      an answer unless `instruction` matches `[A-Za-z0-9_-]{1,64}`,
      `replaced` is the ID asked about, and `replacement` is a different
      canonical did:aw. `moves_at` is shown only as the RFC 3339 time it
      parses to, in UTC; a value that does not parse is left out, and so is
      the "(moves at TIME)" clause.
    - Cancel: 200 `{"state":"cancelled"}`, or 409 `{"state":"too_late"}` or
      `{"state":"frozen"}`.
    - Any other refusal carries `{"detail":{"code":...}}`.
  - Vectors: the service's `test_old_key_envelope_vectors.py`, pinned here by
    `cli/go/aweb/awid/person_replace_test.go`.
- On the invocation that starts the public writes for a new own-domain
  founding, successful completion selects the verified founder in place of
  the hosted login that was selected when the command started, provided that
  exact login is still selected. If the selection was cleared meanwhile, it
  stays empty. Both profiles remain available. Pending or refused creation
  leaves selection alone. A retry after public writes began
  preserves a different selected person and reports `selection.status: retained_other`.
  A successful registration or founding otherwise selects the exact person
  when nobody else is selected. `aweb auth select ADDRESS` explicitly
  selects a current hosted identity from its original protected home.
  An address with no sign-in kept on this machine, and no `--auth-home`, is
  refused with the sentence that nobody has signed in on this machine as it,
  and `aweb auth list`; `aweb auth status` and `logout` say the same (aweb-aehv).
  For an existing own-domain person,
  use `aweb auth select --founder-home DIR --root-domain DOMAIN`. Selection
  reports the exact did:aw and domain and grants neither registration nor team
  membership. Person-facing consumers require explicit `--human ID` and
  `--human-domain DOMAIN` matching the selection; they never sign as an unnamed
  ambient person. The command presents the signature description, and the
  callback supplies no TTY or independent presence evidence.
- The deliberate public operator facade is the approved founder email-code
  interface (aweb-adyx.11.1.3, d092ec9a/edbfac52): POST
  `/api/v1/cli/sign-in/start` and `/api/v1/cli/sign-in/complete`, plus same-key
  attempt recovery and scoped `/api/v1/cli/sessions/{session_id}` operations
  for status, revoke, bind and organisation instructions/readback. V2 signatures bind audience, method, exact path and
  body. Attempt/session selectors are bounded opaque tokens, not bearer
  secrets. The transport carries email-code/account authorisation and public
  artifacts; it imports no operator account database or custody implementation.
  These endpoints are consciously added to the private-boundary inventory;
  the frozen client and its bearer facade are unchanged.
- A founder's ID is registered only under independently verified modern
  authority for the organisation's domain: the `_awid` record its domain
  inherits from the issuer domain, and the registry's record of the
  organisation as that domain's authorized child. A TXT record explicitly
  naming the frozen registry refuses; the account session cannot override
  DNS or a selected registry pin.


Hosted organisation creation:

- `aweb org create NAME` uses the selected hosted person's original protected
  profile and a live `cli.org_create` session. It asks for no new code when that
  session is valid. `--service`, `--auth-home` and `--registry` are checked
  against that selection; explicit acting `--identity-home` is refused.
  Own-domain signer options require explicit `--root-domain` and never select
  a hosted fallback. `--timeout` bounds the asynchronous creation wait.
- A person who has a registered ID signs POST
  `/api/v1/cli/sessions/{session_id}/organizations` with
  `{slug: NAME, name: MEMBER}`, the same body on every retry, and
  reads its own account's child at the same path plus `/{domain}`. The readback
  contains `domain`, `state` (`creating`, `active` or `frozen`),
  `registry_origin`, optional `namespace: {controller_did, epoch}`, optional
  `admin_team_id`, `main_team`, `first_admin: {did_aw}`, optional `waiting_on`,
  and, for a creation that issues its creator's ID, `founder`.
- An account with no ID gets it from this organisation, its first (agreed
  with the hosted service, aweb-cloud-expert-connector-port f3dd23f4,
  53a61a8d). (a) The client signs, once, an ID certificate request for the
  sign-in's own key (`kind: human`, `domain` and namespace parent
  `NAME.<issuer domain>`, a fresh `invitation_id`) and sends the instruction
  with it, `{slug, name, request_b64url}`, signed by the sign-in's key with
  no ID header; every retry sends the same bytes. `409 slug_taken` or
  `slug_invalid` forgets the request, so another name can be chosen. (b) The
  readback's `founder` is `{state: "pending"}`, then `{state: "issued",
  response_b64url}`: the client checks the response against its request and
  the organisation's controller, registers its DID and the certificate at
  the registry itself, and reads them back current. (c) It sends the same
  instruction body again, now signed as the registered ID; the session then
  names that person, `custody: "self"`, `domain` the organisation's, and a
  session that names nobody refuses as `no_bound_person`. (d) It reads the
  coordinates until `active` and verifies them as below. The person becomes
  the one in use on this machine. A second organisation of a person whose ID
  is still being issued refuses as `founding_another_organisation`, the
  service's code for the same refusal. A request that no organisation
  answered is dropped when the service refuses it, or names a person of the
  account whose key it holds; one that was answered never is. A founding that the
  account began with another key, on a computer it may have lost, is finished on
  this one by the same command: the client asks with this sign-in's key, and the
  service takes it in the place of an ID that was never registered, or refuses
  (`already_creating`).
- A person whose key the service holds cannot sign the instruction from this
  machine: `aweb org create` refuses `service_custody` and names the browser.
- `--member-name` must be lower case as given (`member_name_invalid`), here
  and in an own-domain founding: the name is the founder's address, and the
  registry takes lower case only. Neither changes a name into another.
  These are coordinates, not a current-membership verdict. The client expects
  exactly NAME under its selected managed issuer namespace. This operator
  profile requires the identity issuer domain and managed organisation base
  to be the same; a different returned domain refuses rather than selecting
  another target. The client keeps the
  original creator, key, registry, instruction intent, signed organisation
  record and the creator's certificates in a protected per-domain journal.
- Completion requires independent selected-pin DNS/delegation and current
  namespace epoch checks, the controller-signed initial organisation record,
  each of the two teams' controller creation act, the unchanged current
  original person, and their member-authenticated exact current global
  certificate of each team. Both carry the name the instruction gave; it
  selects the retained certificate, not authority from the string. Registry records and signatures
  supply authority. A historical `active` answer cannot replace those checks.
  Completed reruns retain the same original certificate; ordinary later
  members do not invalidate it. Revocation, changed keys/authority or another
  original refuses without reissuing, re-parenting or taking over anything.
- Pending creation exits nonzero with `status: pending` and
  `code: organisation_pending` at the wait deadline. An uncertain instruction
  is recovered by reading this same original before another send. Success is
  `created` / `organisation_ready`, and writes the same `aweb-org.yaml` format
  as own-domain creation. Both paths install the exact current admin
  certificate into the canonical person's existing membership store through
  the common installer; they create no extra person or membership store. After
  the final registry waits, completion rereads the exact canonical person,
  installed chain, admin membership pin and full certificate under the
  person's record lock, with no network under that lock. A changed original
  refuses without reinstalling over it.
- `--prove-human` keeps a sticky request for this original creation. This
  hosted route currently has no independent creation-time evidence, so it
  returns `pending` / `proof_unavailable` before any instruction, still
  `unproved`. A plain retry cannot drop that requirement. Once the original
  instruction began, a new proof request is `creation_proof_too_late`;
  registration or later evidence cannot be backdated.


Own-domain signer and result details:

- A completed founding or registered login that retains another valid person
  still succeeds. Its public result carries
  `selection: {status: "retained_other", did_aw, domain, message}`, naming
  `aweb auth select` for an explicit switch. The message carries no custody
  path. An invalid selection, custody failure or I/O error still refuses.
  Own-domain create requires an environment without an acting agent identity
  or recognised agent-runtime marker. A recognised agent runtime cannot
  obtain team creation authority from an ambient selected founder.

- `--home DIRECTORY` selects the protected local founder setup (default:
  `~/.config/aw/founder/DOMAIN`, outside the directory whose `aweb-org.yaml` is
  shared; a setup already in `.aweb-founder/DOMAIN` in the current directory is
  used there). `org create` says where its keys are, and `--json` reports it as
  `keys_directory`. It is separate from an acting
  agent's identity home. Preparation creates three distinct Ed25519 signing keys
  in owner-only files under an owner-only directory; no passphrase or private
  key bytes are passed in arguments. These files are the founder's custody, so
  backup and filesystem access remain the founder's responsibility.
- Direct create accepts `--controller-key FILE --founder-key FILE --admin-key FILE`:
  protected Ed25519 PEM files for the namespace, fresh personal subject and initial
  admin team respectively. `--founder-id DID` optionally pins the fresh did:aw
  derived from the subject's original key. Supply `--registry ORIGIN` to pin an
  origin explicitly; otherwise a direct create requires a DNS-named modern registry,
  and a record that names none refuses with `registry_required` before any effect.
  An omitted DNS registry preserves an already selected modern pin; it never
  selects the frozen legacy service. Explicit, discovered or retained frozen
  origins refuse with `registry_frozen` before a registry request.
- The clean client has no registry of its own choosing. A registry request goes
  to the registry the domain's `_awid` record names, or to the one the person
  selected (`--registry`, or the pin of the organisation or service they signed
  in to); with neither, it refuses before any request. Its sender verification
  reads a missing `_awid` record or an omitted `registry=` as naming no
  registry: it uses the home's selected registry only as below, and otherwise
  reports the sender's evidence unavailable with `sender_registry_discovery_failed`.
  The selected registry is never the frozen one, and it replaces only the
  registry choice, never the evidence: the full cohort is still required, and
  its answer never replaces another origin's evidence. A domain whose own
  `_awid` record names the frozen registry is refused by every registry read
  of the client before any request, and `mail send` and `chat send` report it
  as `registry_frozen`. `awid-sot.md`:604-606,
  where absence selects the canonical public registry, continues to govern the
  receiving service.
  All keys remain distinct. The command refuses a crossed pin, key, subject or
  existing founding original. No prior preparation marker is required.
- `--json` reports `status`, `code`, `message`, `domain`, `registry_url`, original
  `founder_id`, `founder_key`, `admin_team_id`, exact `dns` and `finish_command`,
  `proof_requested` and `creation_grade`. The signed public `organisation`,
  `founder_chain` (once issued) and `admin_certificate` support independent
  readback; no private key is returned. DNS pending is exit zero with
  `status: pending`, `code: dns_pending`. Successful current verification is exit
  zero with `status: created`, `code: organisation_ready`. Conflicting authority
  is nonzero with `status: conflict` and a specific code; an unreadable authority
  is nonzero with `status: failed`. Neither falls back to hosted creation.
- This implementation has no supported independent founder authenticator-evidence
  producer. `--prove-human` therefore retains the requested intent and refuses
  with nonzero exit, `status: pending`, `code: proof_unavailable`; it makes no
  registration writes and never silently downgrades a retry to unproved. Requesting
  creation evidence after writes started refuses `creation_proof_too_late`.
  Default completion reports `creation_grade: unproved`; human-kind is the
  namespace issuer's domain-vouched claim.

## Help shows what a person uses

`aweb --help` and each command's help list only what a person uses: the
commands the install guides ([native-aweb-install.md](../native-aweb-install.md),
[own-domain-install.md](../own-domain-install.md),
[own-servers-install.md](../own-servers-install.md)) and the product spec's
Appendix H, what people use it for, name. Every other command is plumbing,
for the framework, scripts and recovery: hidden from help, and run and
documented as before; its own `--help` still works. The one list is
`shownCommands` in `cli/go/aweb/cmd/aweb/help_visible.go`, and
`TestHelpShowsWhatAPersonUses` holds help to it (aweb-adyx.11.11).

Help says the product spec's words: an organization and its key, an agent, a
team certificate; `TestHelpSaysTheSpecsWords` refuses the retired ones. A
person's team commands are under `team` (`team invite`, `team join`, `team
connect`), and an organization's under `org` (`org create`, `org plan`, `org
apply`, `org set-delivery-origin`). `team connect` was `workspace connect`, and
`org set-delivery-origin` was `id namespace set-delivery-origin`; the old paths
are gone, with no alias. A command group followed by a word that is none of
its subcommands is refused (exit 2, "unknown command"), whether it is run,
given `--help` or asked for after `aweb help`, so an old path is never taken
for its group's help (`unknownSubcommand`, before cobra runs). A group alone
is still its help.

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
| `aweb --identity-home H id create --local --expected-binding-file F --json` | The guarded local create (seat-binding r4 §4, the create row; its closed forms are under "The guarded local create" below). It creates the seat's key only for the binding and attempt F names, in H, the bound seat home, after before_create's local checks (it reads no registry), and binds that attempt in H before the key exists. The same attempt run again recovers the same key; another attempt, binding or home refuses and is kept as it is. A local identity only: no certificate, registration, admission, connect or wake. Here and in every command given `--expected-binding-file`, a registry read answered 429 waits the `Retry-After` it gave and is made again, at most three times in all, when that is at most a minute and leaves 20 seconds of the step's limit, which its starter gives in milliseconds as `AWEB_STEP_LIMIT_MS`; without that limit it does not wait. A write never is made again, and elsewhere a 429 stays a failed read. |
| `aweb --identity-home M id child invite --kind agent --recipient NOTE --expires DURATION --expected-binding-file F --json` | The guarded invite (seat-binding r4 §4, the invite row): the bound machine's invitation for its local seat, fixed once. F is an EffectInput with `operation: "invite"`, `seat: {did_key: K}`, `arguments: {kind: "agent", recipient, expires_seconds}` (1 to 604800), `prior: null` and the person's G5 `membership` Ref; the flags must be the arguments, and `--subject-id`, `--as-root` and `--human` are refused. M must be the bound issuer home, and H must hold this binding's created seat at K. The attempt `{binding_id, attempt_key, intent_sha256}` is stamped on the invitation (`effects.invite`) in the write that keeps it, under the issuer's lock, which also rescans for this binding's stamp. The same attempt answers its kept invitation again from the record alone, with no network read, even once the invitation is void or expired or the seat has moved on; another attempt or intent for the binding refuses `seat_binding_mismatch`, and a store that cannot all be read refuses rather than counting as empty. A new invitation needs the seat created and unissued (the preflight row below) and before_create's local machine, same-registry and membership checks. It reads no registry: an invitation creates no authority. The answer is invite's JSON with `binding_id`, `attempt_key`, `intent_sha256` and `status: done|replayed`. In every guarded exchange operation: a home held by another run refuses `seat_binding_unavailable` (exit 1) with nothing kept, and the same F goes on once that run ends; every present stamp must be whole (canonical `binding_id` and `attempt_key` UUIDs and a 64-hex `intent_sha256`) or it refuses `seat_binding_mismatch`, never counting as another binding's; and an operation's index is read whole before one record is accepted, so two records of one binding's operation refuse. Valid stamps of other bindings and unstamped records are left to their owners. |
| `aweb --identity-home H id parent request --domain DM --parent MACHINE --invitation-id I --out Q --expected-binding-file F --json` | The guarded request (seat-binding r4 §4, the request row): this binding's seat signs its request to the bound machine once. F has `operation: "request"`, `seat: {did_key: K}`, `arguments: {domain, invitation_id, parent, out}` (out an absolute, clean path), `prior: null` and `membership: null`; the flags must be the arguments, `--human` and `--root-parent` are refused, H must be the bound seat home holding this binding's seat, and parent and domain must be the bound machine's. A new request needs the seat unissued and nothing at Q. The attempt and the exact signed request are kept together, stamped on the outgoing record (`effects.request`) under the requester's lock, which also rescans for this binding's stamp, before Q is published: written exclusively and synced, with its directory. The same attempt answers from the kept record alone: where Q is absent it publishes the kept bytes again; where Q holds them it leaves it; where Q holds anything else, a file cut short by an interrupted write included, it refuses `seat_binding_mismatch` and leaves Q as it is for inspection. Nothing is signed again; another attempt or intent for the binding refuses. The answer is request's JSON with `binding_id`, `attempt_key`, `intent_sha256` and `status: done|replayed`. |
| `aweb --identity-home M id child receive Q --expected-binding-file F --json` | The guarded receive (seat-binding r4 §4, the receive row): the bound machine keeps this binding's seat request once. F has `operation: "receive"`, `seat: {did_key: K}`, `arguments: {request_file: Ref}`, `prior: {request_id, request_file: Ref}` (the same Ref) and `membership: null`; Q must be the Ref's path, read under F's file policy at its exact digest. M must be the bound issuer home; the request must be K's own, with the prior's request ID, and name an invitation this binding's guarded invite fixed. Under the issuer's lock the invitation is read and decided on once: this attempt's `effects.receive` answers the kept request again; another attempt, or a request already kept without this binding's attempt, refuses `seat_binding_mismatch`; otherwise the existing receive owner keeps the request and stamps `effects.receive` in the same write (`awid.ReceiveIDChildRequest` with `WithEffectStamp`; callers without the option are unchanged). The answer is receive's JSON with `binding_id`, `attempt_key`, `intent_sha256` and `status: done|replayed`. |
| `aweb --identity-home M id child approve REQUEST --out - --expected-binding-file F --json` | The guarded approve (seat-binding r4 §4, the approve row): the bound machine signs this binding's seat certificate once. F has `operation: "approve"`, `seat: {did_key: K}`, `arguments: {request_id, out: "-"}`, `prior: {request_id, request_file: Ref}` (the same request ID) and the person's G5 `membership` Ref; REQUEST and `--out -` must be the arguments. M must be the bound issuer home, the request file must hold exactly the bytes the machine keeps for that request, and the invitation holding it must carry this binding's `effects.invite` and `effects.receive`. Before any new approval's checks the record is read: this attempt's `effects.approve` is answered again; another attempt, or a request issued or refused without this binding's attempt, refuses `seat_binding_mismatch`. A new approval needs the seat unissued and before_create's local machine, same-registry and membership checks; then one live identity status read, on which the machine must be current and the person's membership certificate name the person's current key (their team membership is read at admit, which grants it). Then, under the issuer's lock, come the same decision again, that status under 30 seconds old (otherwise `seat_binding_unavailable`, with nothing signed), and the existing approval owner, which stamps `effects.approve` in the write that first keeps the response, before the issuance log (`awid.ApproveIDChildRequest` with `WithEffectStamp`; callers without it are unchanged). The same attempt's replay goes through the owner's issued path: the exact stored response, a missing issuance-log entry completed, nothing signed. The answer is the canonical response and exactly one LF. |
| `aweb --identity-home H id parent import RESPONSE --domain DM --registry R --expected-binding-file F --json` | The guarded import (seat-binding r4 §4, the import row): this binding's seat installs the bound machine's response once. F has `operation: "import"`, `seat: {did_key: K}`, `arguments: {response_file: Ref, domain, registry_url}`, `prior: {request_id, request_file: Ref}` and `membership: null`; RESPONSE, `--domain` and `--registry` must be the arguments, domain and registry the bound machine's, and H the bound seat home holding this binding's seat. The response, read at its exact digest, must answer the prior's request, and the seat must keep that request's exact bytes stamped by this binding's guarded request. The record is read first: this attempt's finished import is answered again from it alone. A chain already in the seat must be this response's, left by this attempt's own unfinished import; any other refuses `seat_binding_mismatch`. Under the home lock, after the response is verified and the selection rechecked, the attempt (`effects.import`) and the exact response are kept on the still-outstanding request before anything else; then the chain goes in through the credential owner, the identity is pinned at the registry, and the request is marked imported with the stamp kept. Only that attempt resumes an import stopped at any of those points; another attempt refuses even when the response and an installed chain are the same; an import without `--expected-binding-file` refuses a request a guarded import holds. Unguarded imports are otherwise unchanged. The answer is import's JSON with `binding_id`, `attempt_key`, `intent_sha256` and `status: done|replayed`. |
| `aweb --identity-home T id team add-member --team N --namespace DT --did K --name A --local --registry TR --expected-binding-file F --json` | The guarded O4 admission (seat-binding r4 §4, the admit row, and §6.1): the bound team-key home signs this binding's seat's team certificate once and registers it once. F has `operation: "admit"`, `seat: {did_key: K}`, `arguments: {team, namespace, did, name, registry_url}`, `prior: null` and the person's G5 `membership` Ref; the flags must be the arguments, `--local` is required, and `--member`, `--global`, `--did-aw` and `--address` are refused. T must be `binding.team.admission_home`; team, namespace and registry the bound team's, did the seat's key. One run of a binding's admission holds `admissions/<binding_id>.lock` for its whole run, the POST included; a busy one is `seat_binding_unavailable`. **The kept record** is `T/admissions/<binding_id>.json` (directory 0700, file 0600, an owner-only regular file, one JSON document of at most 16384 bytes, no unknown members): `{version: 1, binding_id, attempt_key, intent_sha256, team_id, registry_url, member_did_key, alias, team_did_key, certificate_id, certificate, certificate_sha256, state}`, `certificate` the base64url of the exact `EncodeTeamCertificateFile` bytes and `certificate_sha256` their digest; only `state` (`signed`, then `registered`) changes. Every read requires the bytes at their digest, canonical, signed by `team_did_key`, and naming the record's team, member, alias, ID and local scope with no address or did:aw; a record that does not hold together is refused and kept as it is. **With no record**: the seat's home holds the issued seat (the preflight row below) and before_create's local checks hold; then one live read, of the identity status and the person's certificate status, on which the machine, the person, the membership and the seat's chain must all be current; T's controller selected (`selectTeamController`) at the bound registry; its held key equal to the team key the person's G5 certificate was just verified current under; then, under T's home lock, no record for the binding, no other binding's record of the same team and member (every record read; one that cannot be read refuses), the held key unchanged, the team's registry selected again from T's own records (`teamRegistry`) and still the selected pin, that read under 30 seconds old (otherwise `seat_binding_unavailable`), the certificate signed once and the record written `signed` before anything is sent. The one POST follows; its success marks the record `registered`. **With this attempt's record** (another attempt or intent for the binding refuses): the record must be this effect's commitment, its team the bound team at the bound registry, admitting the seat's key under the effect's alias, or it refuses and is kept as it is; no signing key is loaded; the team's record of that exact certificate is read through `CheckCurrentTeamCertificate` at the kept registry, checked against the team namespace's `_awid` record, and nothing is ever signed or posted again. **The answer** (exit 0, for every state with a kept commitment): `{surface, mode: "effect", operation: "admit", binding_id, attempt_key, intent_sha256, status, admission: {team_id, registry_url, member_did_key, certificate_id, certificate_sha256}, registration}`. `status` is `admitted` (registered by this run), `recovered` (a `signed` record found registered) or `already_admitted`, each only with `registration: "current"` from that read; `pending`, with `registration: "unknown"`, when the POST failed, the registry answered an exact 404 (`CurrentCertificateUnregistered` with the registry's 404 as its cause) or could not be read, whatever the record's state; and `not_current`, with `registration` `revoked`, `stale_key` or `invalid` (another team, a bad signature, anything else not current). Only the first three, with `current`, may become an activation's Admission; `pending` keeps the attempt and its next step is the same F; `not_current` keeps it for the operator; no other attempt replaces either. Refusals before a commitment use the three existing codes; any other ending is unknown. |
| `aweb id team add-member --team admin --namespace DT --did K --name A --local --expected-binding-file F --founder-home H --json` | The guarded admission of a binding that hands its admission off (`binding.team.admission: "handoff"`, `admission_home: null`): the binding names no admitter, and an own-domain founding's home H, which holds the admin team's key, answers it. F, its flags and the answer are the guarded admission's above, and F also carries `evidence: {seat_chain, membership}`, which only a hand-off's admit request carries and a hand-off's must: the seat's installed chain as an ID chain header (`awid.DecodeIDChainHeader`: at most 8192 bytes encoded and 6144 decoded, canonical, a chain bundle's shape) and the person's G5 hand-back in standard base64 (at most 16384 bytes decoded), whose sha256 must be the `membership` Ref's. F's digest covers both, and a hand-off's F may be up to 46424 bytes; any other F stays at 16384. H is on the team key's computer and the seat on its own (docs/awid-sot.md, Issuance flow: keys never move between machines), so **the admission reads no path the binding names**: not the seat home, the issuer's home, the reader home or the `membership` path. `--founder-home` answers only a hand-off; a binding whose admission is a bound team-key home's is refused `seat_binding_mismatch`, naming that home. A hand-off run from a standing home is refused `seat_binding_mismatch`, saying to run it with `--founder-home`. `--founder-home` needs `--expected-binding-file`, and takes no `--identity-home`, `--registry` or ambient home. H's records are the bound team-key home's, at the same paths in H: the binding's lock `H/admissions/<binding_id>.lock`, then the kept record `H/admissions/<binding_id>.json`, read and written by the same owner. **With no record**: the seat's chain from F's evidence, verified at the issuer's pin, checked against the issuer domain's `_awid` record, as the admission above verifies an installed chain: a valid agent whose leaf is `seat.did_key` in the issuer's domain, whose immediate parent is the bound machine (at the registry's current certificate for it), itself an agent directly under the bound person, and whose nearest human is that person; and the G5 membership from F's evidence as before_create reads it. Then H's admin team's authority (`founderTeamAuthority`, the admin team only, otherwise `founder_team_mismatch`) opens under H's founder lock. That lock is held until the admission ends: the founding's pin, checked against the team namespace's `_awid` record, must be the bound registry, and its key both the key the registry pins and the team key the person's G5 certificate was verified current under. The team's signed server record, read at that pin with that key, must name the bound API base. Only then is the record read again, no other binding's record of the same team and member found, that live read still under 30 seconds old, the certificate signed once and kept `signed`, posted once and marked `registered`. **With this attempt's record**: as above, it reads the record and the team's record of that certificate. A `recovered` marking holds H's founder lock without loading the admin key (`orgcreate.LockFounderTeam`); nothing is signed or posted again. Another run holding H's founder lock is waited for, at both openings, as every `--founder-home` team command waits (below): a person's signed read holds it shared for moments. A lock still held after that wait is `seat_binding_unavailable`, which says how long it waited; this run has kept nothing, and the same F goes on. The admitter's answer is never proof of admission: the seat's own guarded fetch is. |
| `aweb id team add-member --team N --namespace D --did K --name A --local --expected-binding-file F --key-holder --json` | The same hand-off, for an ordinary team of an own domain, asked of the computer that holds the team's key by the machine that issued the seat; nobody is asked. The machine signs a request that ends sixty seconds after it was made, and the service the team's record names carries it to the holder and the answer back (docs/aweb-sot.md, Bootstrap and team metadata). The holder is the wake service on the founder's computer (section 2.8). It admits the agent of a machine directly under a current member, into a team that its organisation's published record names and gives no powers, as the `--founder-home` admission does. Any other team is refused `person_must_admit` or `team_not_published` before anything is asked. The original signed request is kept as `F.request` before sending it. The same F retries the exact bytes. The team's signed answer must bind those bytes, including the agent, team and responsible person. The holder rechecks that authority before recovering a prior admission. More than one computer can hold the team's key, and each is given the request. A holder that finds the agent let in under this name by another one sends no answer, and logs that: the one that let the agent in answers, or the request ends unanswered. An agent whose certificate there is under another name, of another kind of member or revoked is refused `agent_admitted_already`. `key_holder_waiting` exits 1 while the request is live. When the service answers that no holder has ever asked for the team's requests, and nine seconds (three of a holder's rounds) have passed since the request was made, `key_holder_unseen` exits 2 and names the computer to start the wake service on; nothing will answer that request, and a new start makes a new one. A service whose admission-request routes are missing (an uncoded 404: a service older than this client) gives `key_holder_unsupported`, exit 2, at once; the holder on such a service logs and reports the same. After its deadline without the signed answer, `seat_binding_unavailable` exits 1 with instructions to retain and retry the same F. A current registry certificate by itself leaves the admission pending. A service or registry out of reach also exits 1 with `seat_binding_unavailable`. It takes no `--founder-home` or `--identity-home`. |
| `aweb --identity-home H id team fetch-cert --team N --namespace DT --cert-id C --expected-binding-file F --json` | The guarded fetch (seat-binding r4 §4, the fetch row, and §6.1 step 5): the bound seat installs its one admitted team certificate. F has `operation: "fetch"`, `seat: {did_key: K}`, `arguments: {team, namespace, certificate_id}`, `prior` the Admission (`{team_id, registry_url, member_did_key, certificate_id, certificate_sha256, owner_receipt: Ref}`) and `membership: null`; the flags must be the arguments, and `--export`, `--human` and `--force` are refused. H must be the bound seat home, the team the bound team and C the Admission's certificate. It checks locally that H holds the issued seat (the preflight row below), and its activation: the Admission names the bound team at the bound registry and the seat's key; its owner receipt, read at its digest under F's file policy, is one closed admit answer for this binding with status `admitted`, `recovered` or `already_admitted`, `registration: "current"`, and exactly this Admission; and the bound team-key home's kept admission record (read through its owner, without the signing key) is that receipt's original `attempt_key` and `intent_sha256` with exactly this commitment. A hand-off's binding names no admitter, and no admitter's record is read: its Admission also names `intent: Ref`, the admit intent the seat handed off, which only a hand-off's Admission carries and a hand-off's must; it is read at its digest under F's file policy as this binding's admit of the seat to the bound team, namespace and registry, and the receipt must answer that intent's `attempt_key` and digest. A hosted binding's receipt is its accept's, with that accept's own kept record. Then the seat makes its own exact fetch of C at its admission registry, signed with its key (the registry states it current under the team's current key), whose `EncodeTeamCertificateFile` digest, ID, team and member must be the Admission's, its member the seat's own key, and local-scope with no `member_did_aw` and no `member_address`; and it installs that certificate through the existing locked install (`commitTeamCertificate`), which compares the digest once more inside its lock. The answer is fetch-cert's JSON (`status` `installed`, or `already_installed` on a rerun) with `binding_id`, `attempt_key` and `intent_sha256`. A home held by another run is `seat_binding_unavailable`. A seat whose own records disagree on the team's registry (the selection owner's crossed pin), and an identity or registry that changed between these reads and the locked install, are `seat_binding_mismatch` with nothing installed; a selection that cannot be read stays `seat_binding_unavailable`. Ordinary `fetch-cert` and `install-cert` keep their own codes. |
| `aweb --identity-home H team connect --team TEAM_ID --service A --expected-binding-file F --json` | The guarded connect (seat-binding r4 §4, the connect row): the activated seat connects to its bound team's service. F has `operation: "connect"`, `seat: {did_key: K}`, `arguments: {team_id, api_base}`, `prior` the Admission (as for the guarded fetch) and `membership: null`; `--team` and `--service` must be the arguments, and `--human` is refused. H must be the bound seat home holding this binding's seat; team_id and api_base the bound team's, and the Admission the bound team's admission of K. The Admission must be this binding's original current admission, read as the guarded fetch reads it (the owner receipt as one closed current admit answer for exactly this Admission, and the bound team-key home's kept record as its original attempt and intent, without the team's key); H must hold, for that team, exactly the admitted certificate the certificate step installed (its file at the Admission's digest and ID), and select its admission registry at the bound registry: the same team ID at another registry or API base refuses `seat_binding_mismatch`. The existing connect owner then runs with that expectation: the selection it captures under its lock before any request, and the one it reselects under its lock before recording, must be the Admission's certificate (file digest, ID and member) at the bound registry; another certificate, a crossed registry or a changed selection at either point is `seat_binding_mismatch` with nothing recorded. Its own checks are unchanged: the exact canonical base, the team's signed server record naming it under the current team key, and the certificate-signed `POST /v1/connect`. Ordinary `workspace connect` keeps its codes. The answer is connect's JSON with `binding_id`, `attempt_key` and `intent_sha256`; a rerun of the same F connects again. A home held by another run, or a selection that cannot be read, is `seat_binding_unavailable`. |
| `aweb wake register --registration-json W --expected-binding-file F --json` | The guarded wake registration (seat-binding r4 §4, the wake row): a seat's start registers its connected seat with the standing wake broker, through the existing register and its store. F has `operation: "wake"`, `seat: {did_key: K}`, `arguments: {registration_file: Ref}`, `prior` the Admission (as for the guarded fetch) and `membership: null`; `--registration-json` must be that Ref's path, and the file is read at its digest under F's file policy. The flag form (`--home`, `--identity-home`, `--delivery`, `--runtime-delivery`, `--primary-identity-home`, `--receive-identity-json`, `--backend`) is refused: W names the homes and delivery. W is read as register reads a registration document and normalized as the store normalizes it. The normalized registration must be the binding's: its instance home, the binding's delivery mode and runtime owner, the seat home as primary identity, no presence identities, and exactly one receiving identity, the seat home in the bound team. The single-seat profile is therefore the session one (`session`/`external-session`); a native mode, whose primary owns delivery, registers no receiving identity and is refused, so a seat started on Claude (bound `native-channel`) or on pi (bound `native-pi`), whose harness loads aweb's channel, runs no wake step. Before the store is touched, the seat must be the binding's issued seat, its Admission's owner receipt and the team-key home's record must be the original admission (as the guarded fetch reads them), and the seat home's service binding, read by its existing owner (`LoadSignedService`), must be the bound team at exactly the bound API base and registry, holding the Admission's certificate (ID and file-codec digest); the same team at another API base or registry is a `seat_binding_mismatch`. It registers with the control op `register-exclusive`: the running broker, or the store with the broker stopped and its lock held, decides under the same serialization as its write. A home already registered exactly as W names it answers `already_registered` with nothing written and its lifecycle kept: the stored document must be one the standing loader accepts (the same judgement `wake status` applies to each row, which the broker receives from `wake run`), and, member for member, the document the store writes for W at the stored registration time. A home registered otherwise, or whose registration file is present but empty, unreadable, rejected by the standing loader (an unknown or repeated member, `presence_identities`) or not that exact document, is never replaced (`E_WAKE_HOME_REGISTERED`, answered as `seat_binding_mismatch`). Otherwise it registers as register does. A broker that does not know the op refuses it and nothing is registered. Answer: `{status, home, identity_home, team_id, delivery, runtime_delivery, binding_id, attempt_key, intent_sha256}`, `status` `registered` or `already_registered`. A seat home whose binding cannot be read for a held lock is `seat_binding_unavailable`. Ordinary `wake register` keeps its own codes. |
| `aweb id child invite --kind agent --recipient NOTE [--subject-id DID] [--expires TTL] --json` | Return `invitation_id`, `parent`, `domain`, `kind` and `expires_at`. A person's invitation for a B10 machine requires `--subject-id`, the machine's registered DID; without it, that lane is refused. Before any file is exchanged, the issuer resolves the DID's current key at the selected registry, and retains the exact DID and key in the private invitation. A request for another ID or key is refused with nothing signed. `--recipient` is required, as in `aw`, and keeps `aw`'s meaning: a private note that grants nothing and is never exported. On the local-seat path, the first valid request binds under the machine's exact private invitation, as in `aw`. |
| `aweb id parent request --invitation-id ID --parent DID --domain D --out FILE --json` | Write the signed request to a named file. Stdout is one JSON summary with `request_id`, `invitation_id`, `id`, `kind` and `fingerprint`. Keep the terminal fingerprint available for the independent comparison. |
| `aweb id child receive FILE --json`, `aweb id child pending --json`, `aweb id child show ID --json` | Use the retained request state with the released command's JSON fields. The receive and show views include `request_id`, `state` and `fingerprint`. |
| `aweb id child refuse ID` | Record the refusal and return the existing exit status. |
| `aweb id child approve ID --out FILE` | Issue the bound child certificate and write the existing signed response to the file. For a person approving a B10 machine, the person's own ID must already be registered and valid (`id-certificates.md`:1127–1129). The person then confirms, at an interactive terminal, the exact retained request and the fingerprint obtained independently from the machine's terminal. This is B10's scoped machine confirmation, not a general rule for agent issuance (B10 §3 step 4 and §3.1; `id-certificates.md`:1238–1242, 1248–1255). A machine signs its local seat under its own current verified chain (:1331–1348). |
| `aweb --identity-home H id child --as-root --domain D [--registry R] invite --kind human\|agent --recipient NOTE [--expires TTL] --json`, and `receive`, `pending`, `show`, `refuse` and `approve` with the same selector | `aw`'s `id child --as-root` (`cli/go/cmd/aw/id_child.go`:163–188, `id_create_parent.go`:117–165 at `584ca030e6`), from the home that holds D's controller (§3.1 `controllers/`), refused `controller_key_missing` when it holds none. The pin is found as for team create. For `invite`, `receive` and `approve`, D's `_awid` record must name the controller and the pin before anything is written, and `approve` checks it again just before it signs, after any wait. `pending`, `show` and `refuse` read and change only the home's stored invitations, and check no DNS. The parent is `{kind: namespace, id: D}`. Only the root invites a person (`--kind human`), and never with `--subject-id`. Approving a person needs the root at an interactive terminal, confirming the retained request's fingerprint that the person told it (`aw` :640–656); a no signs nothing. An agent child needs no confirmation. Status is read for the child, since the namespace's open epoch decides the issuing key. The controller and pin are rechecked under the home lock before each write and signature. `--as-root` excludes `--human`; `--domain` and `--registry` need `--as-root`. |
| `aweb id parent import FILE --domain D [--registry R] --json` | Verify the response against the retained request. For a registered subject, register the byte-identical leaf with its own key (`awid-sot.md`:1300–1305). Report registered success only when the current head is registered and valid for the exact subject, key and person parent, and the registry's current certificate ID equals the ID of the exact issued leaf. A valid head with a different leaf does not settle this attempt (B10 §3 steps 5–6). For a local seat, install its carried chain. Keep `request_id`, `id`, `registration` and the existing optional registration and installation fields. |
| `aweb id human register FILE --human DID --human-domain D [--registry R] --json` | aw's `aw id human register` for a person prepared with `aweb id human init`, registering the pending enrolment a key holder's operator prepared with `bootstrap`, where the organisation requires approval to add a person (`key-holder/README.md`). An organisation without that requirement issues its people by invitation, and its founder at the founding, and neither uses this command. A file naming another person or key is refused before anything is signed, and the issuer is authenticated at the registry before any registry write. The registry is chosen as for the person's import, and pinned in the record before the first write. Running it again for the installed certificate changes nothing, and answers registered only after the person's pinned registry, checked against the domain's `_awid` record, finds that exact ID, key and certificate current; a crossed `--registry`, missing evidence or a revoked or superseded certificate refuses. A run that stopped after the registry accepted the certificate finishes. Output is the person's `status: registered`, `id`, `did_key`, `domain`, `registry_url` and `registered_at`. |
| `aweb id invite ADDRESS --name N --domain D --issuer URL [--policy verified-email\|independent-comparison] [--verifier BASE_URL] [--team T] --human DID [--human-domain D] --json` | A current person whose ID is under D asks D's key holder to issue one person's ID for the mailbox ADDRESS, with the address `D/N` ("Issue Bob an Acme ID"; [A person's address at issuance](../id-certificates.md#a-persons-address-at-issuance)). The request is signed by the person, carries their chain and presents their installed certificate of the team that holds `people.issue` in D's organisation record, else its admin team; without that certificate the client refuses `team_membership_missing` before sending. The holder checks their standing, that membership and that the name is free, now and again when it signs: `issuing_team_required`, `organisation_unpublished`, `name_invalid` (not a lower-case name of letters, digits, hyphens and underscores) or `name_taken` refuses with nothing signed. The default policy is verified email, through the verifier the issuer trusts, or the verifier base URL given with `--verifier` when it trusts more than one. Output is `status: invited` with the invitation's fields, its `name`, and the private `invitation` code (`aw_id_invite_v1_`), for the recipient to paste into `aweb id enroll`, and `show_command`. Issuance grants no team access. `--team` also keeps, in the founder home, the instruction to admit the person to that team of D once they are issued and have their address, which the wake service there carries out once ([Admission on the inviter's instruction](../id-certificates.md#a-persons-address-at-issuance)). It is refused before an invitation is made: `team_key_not_here` unless the inviter is the founder of D signed in on the computer whose founder home holds the team's key, and `person_must_admit` for a team with powers. |
| `aweb id invite withdraw-team ID --domain D --human DID --json` | The inviter withdraws what `--team` asked for: nobody is admitted on that invitation. It reads and writes the founder home only; the invitation stands, and its ID is still issued. `already_admitted` once the person is in the team, and `nothing_to_withdraw` when this computer was not asked, or the instruction is over. |
| `aweb id invite show ID --issuer URL --human DID --human-domain D --json`, `aweb id invite approve ID --issuer URL --human DID --human-domain D --json` | The inviter's view of one invitation: its `state`, its `name`, the `address` once the issuer has registered it, and the bound request's `request_id`, `id`, `subject_key` and key `fingerprint`. On the computer that was asked to admit the person to a team, `admission` has that instruction: its `team_id`, `state` (`waiting`, `admitted` or `ended`), `did_aw`, `address`, `certificate_id` and, when it ended, the `reason`. `approve` is only for an independent-comparison invitation with a pending request, and presents the inviter's certificate of the issuing team again. At a terminal, the inviter confirms that the fingerprint matches the one the recipient told them; anything else refuses `human_approval_required` with nothing signed. |
| `aweb id enroll [--human DID] [--name N] [--registry R] --json` | The recipient pastes the invitation at the terminal. Their own person key for its domain is prepared, or reused with `--human`. One request is signed for the invitation and reused on every retry. Under verified email, the client obtains the verifier's statement for that exact request from the issuer's verifier, through the public mailbox-verifier interface, and keeps it beside the request. Both calls are signed by the request's key. The recipient types the code mailed to the invited address; only a code of exactly the advertised number of digits is sent, and it stays text. A wrong code asks again. A verifier that cannot complete is retried with the same code a bounded number of times; then the client refuses `mailbox_verifier_unavailable` and keeps the request and the challenge id, never the code, so the next run asks for the code of that challenge. A challenge the verifier no longer accepts (`challenge_unknown`, `challenge_expired`, `attempts_exhausted`) is replaced once per run by a new one for the same request. A statement the issuer refuses is discarded. Once the issued certificate is imported and registered with the recipient's own key, the client asks the issuer, signing as that ID, for the invitation's address; the issuer registers it and reads it back. `--name` asks for another free name instead of the inviter's, on the request and on the address step; a name taken meanwhile refuses `name_taken`, and the next run with `--name` completes. An issuer whose worker has not signed yet (503 `issuer_pending` with `Retry-After`, [id-certificates.md](../id-certificates.md#an-issuer-that-signs-after-it-answers)) is waited for: the client prints one line, `Waiting for <issuer> to sign.`, and sends the same request again, signed once, after the time given and at least a second, for a minute from that first answer. An issuer that says it cannot sign (503 `issuer_unavailable`) is refused with that code and is not waited on. The answer is `status: pending` with `waiting_for` set to `issuer` (the holder could not be reached, or with `issuer_signing: true` was still signing when the wait ended), `inviter_comparison`, `registration` or `address` (the ID is registered and the holder could not be reached for the address, or with `issuer_signing: true` had not registered it yet); or `status: registered` once the address is read back, never before, and on every later run only while the recipient's pinned registry finds that exact ID, key and issued certificate current. Output has `id`, `did_key`, `fingerprint`, `domain`, `issuer`, `invitation_id`, `request_id` and `address`. When the code names a team, the client then waits up to two minutes, reading its own membership at the registry as that ID, and joins and connects as `aweb team join` does. `team` has the `team_id`, `joined` and `connected`; a registered person not admitted yet has `waiting_for: team_admission`, and a later run goes on from there. |
| `aweb id seat-binding preflight --expected-binding-file F --json` | The read-only per-seat binding check proposed in B9's seat-binding proposal (r4 §3). It takes no lock and writes nothing, and it never selects a home from the environment or `--identity-home`. The only key it reads is the machine's signing key, to check that it is the key the machine's record names. F must be an absolute, clean path to a regular file the operator owns. A special file is refused before any open, and the open cannot block. F is opened without following a link, not group- or other-writable, at most 16384 bytes. It holds one strict JSON object: no duplicate members, depth at most 16, closed shapes. This client answers `resolve` and the `before_create` check; any other stage is refused. The machine's home must hold the bound machine: its actual key, record and installed leaf agree, and the leaf's immediate parent is the bound person. `resolve` reads no more than that, and answers the expected binding with the machine's actual key. `before_create` is the seat start's one batch of registry reads. It reads the identity status once, at the machine's pin, checked against its domain's `_awid` record: the machine must be a valid registered agent, its installed leaf the registry's current one, whose nearest human is the bound person. It does not read the team's signed server record: the binding's registry and API base come from `id team show-server`, which the seat start runs first, and each admission reads the team again. `before_create` also requires a fresh seat home and the G5 membership proof. The team may be at another registry than the machine's: the seat's chain is issued and pinned at its issuer's registry, and its team facts are read and its certificate admitted at the team's, as for any local seat whose nearest registered identity is its machine at the other registry ([Local membership evidence for standing](../aweb-sot.md#local-membership-evidence-for-standing); aweb-adyx.43.3). That proof is a five-member artifact (`registry_url`, `team_id`, `certificate_id`, `certificate_sha256`, `certificate`, in that order, then one LF), read by its `membership` reference under F's file policy and digest. Its certificate must name the bound person globally, at the key the person's ID status holds current, and must be current at the team's checked pin. The later commands check the seat themselves, before any network read. **The created seat** (invite and approve): the bound seat home is standing and holds what the seat's guarded create made for this binding: a `done` retained record (`seat-create.json`) naming the binding, the home and `seat.did_key`; the local identity at that key with no stable ID or registry; that key as `signing.key`; and no installed chain, so nothing has been issued to it. **The issued seat** (admit, fetch, connect and wake): the same created seat, pinned at the issuer's registry, with an installed chain whose leaf is `seat.did_key` in the issuer's domain and whose immediate parent is the bound machine. Anything else is a `seat_binding_mismatch`: no seat, a seat not yet issued, another seat's chain, another machine's leaf or another pin. The preflight issues no certificate, admits or grants nothing and changes no credential. Its local reads (the machine home, the seat home, the `membership` path) are the seat's machine's, where the seat start runs them: an admitter on another computer runs none of them, and a hand-off's admitter reads its request's evidence instead (the `--founder-home` admission). Results are bounded at 32768 bytes. Refusals use the existing error envelope: `seat_binding_input` and `seat_binding_mismatch` exit 2, and `seat_binding_unavailable` exits 1, with the message cut to 2048 bytes. The native read does not check `client` or the enrollment's contents. |
| `aweb id team fetch-cert [--human DID --human-domain D] --team N --namespace DT [--cert-id C] --export FILE [--json]` | The self-held person's export of their own membership, without `--human` the selected person's, whose JSON then names them as `person` (`did_aw`, `domain`, `registry_url`, for a team whose key their founding's home holds, that `founder_home`, and, for a team whose key its service is known to hold, `hosted_team: true`: one of an organisation made at the hosted service they signed in at or, without `--cert-id`, one that a join kept on this machine says it of, section 3.8); without both, `--cert-id` is the certificate they hold on this machine for the team, the artifact the preflight's `membership` reference names. A file, and both person selectors or neither, are required. Either person selector given, even empty, selects the export. These are refused as usage before anything is read: `--export` with an explicit `--identity-home` or `--force`, and `--export -` or an empty path. No ambient or default home is consulted. The file is checked by the strict checked-output policy, as attachment output is, before anything is read and again just before the write: its path may have no `..` segment, no existing component of its path may be a link, with no exception for system or temporary-directory links, and the file must be absent or a regular file; otherwise `export_path`. On macOS, name the physical path (`/private/tmp`, not `/tmp`). As for the issuer commands, the person must be at a terminal; their record and installed chain, a human's, are read without the person's lock, and the record's pin must be the registry their own domain's `_awid` record allows. The team namespace's `_awid` record must allow that same pin. The member read is signed through the person's signing session as the record's key, and the record and chain are read again after the passphrase prompt, before the signature is used. The certificate must name the person, at that key, globally, in the team, and be current. Nothing is installed. The artifact must be one the preflight reads. The certificate field is kept as the registry returned it, and must be at most 8192 bytes. The whole artifact must be at most 16384 bytes, with its LF. Either bound exceeded is `export_too_large`, and an artifact the preflight's reader otherwise refuses is `export_invalid`; neither writes a file. The file is created exclusively with mode 0644 and its exact form. Output is `status: exported`, with `team_id`, `certificate_id`, `certificate_sha256` and `export_path`, the absolute path that was checked and written. An existing file is refused `export_exists`. If the write fails after the file was linked into place, that is `export_unconfirmed` with exit 1, and the file is kept. Without `--export` and the person selectors, fetch-cert installs into the selected home as before. |
| `aweb machine add [--enrolment-stdin] [--report-agents] [--json]` | The person signed in on this machine adds it, once (product spec section 10). It runs the machine's `id create --no-address`, the person's `id child invite`, `receive` and `approve`, and the machine's `id parent request` and `import`, in `~/.config/aw/machine`, which is this user's one machine identity. The person must be at a terminal and answers one question, in place of the fingerprint: the request was made by the same command. With `--report-agents` they answer a second one, whether this machine tells their team's service what its agents do (`docs/agent-state.md`); without a yes to it the machine is added all the same, and reports nothing. A no signs nothing, and the next add goes on with the same identity. An add stopped after a yes finishes on the next one, without asking again. It then installs and starts the wake service, unless it already runs (section 2.8), and, run in an organisation's directory whose `aweb-local.yaml` names a machine, registers that directory with the timer of the organisation's automations and installs the timer (section 2.8.2). It prints the machine's ID, which `aweb id revoke` needs when the machine is lost: no other command shows it, and the registry lists no person's machines. The JSON is `{status, did_aw, human_id, wake_service, tick}`, `status` `added` or, for a machine already theirs, `already_added`; `wake_service` is `{started, warnings}`; `tick` is `{installed, directory, machine, warnings}` or `{installed: false, reason}`. A machine that answers to somebody else is refused (`machine_not_yours`): when a sign-in here holds the person who added it, the refusal gives the command that switches to them and also `aweb machine remove`, which stops their agents so that the person signed in can add it (aweb-aehn); otherwise it gives `aweb machine re-parent` and `aweb machine remove`. Also refused is one whose id cannot be verified now (`machine_unverified`) or is at another registry (`machine_registry`). A machine added whose wake service then cannot run or start is refused with the service's own code and exit 1, in one message that says the machine is added, why its background service could not be set up, and the command to run once that is fixed; it installs no timer then. One whose service runs and whose timer then fails to install is refused the same way, with the timer's code, saying that running `aweb machine add` again installs it. A machine at another registry than the person in use names each saved sign-in whose ID is there, with its `aweb auth select` command, or else how to sign in with one. For a selected person whose key the service holds (aweb-aeie; docs/design/oats-machine-identity.md §3.2), the machine makes its key and genesis the same way. The service's custody signs instead of the person's keychain, on the wire agreed with it: `POST /api/v1/cli/sessions/{session_id}/machine/prepare` `{subject_did_aw, subject_did_key}` answers the invitation, checked to be for exactly this machine, to the person as parent (`kind: identity`), kind `agent`, live. The machine's request goes to `POST …/machine/issue` `{request_b64url}`, and the same bytes again present the same request. The pending answer `202 {state, approve_url, key_fingerprint, expires_at}` must name this machine's own key's fingerprint, or nothing is shown and the add is refused (`machine_fingerprint_mismatch`). The add prints the page to approve it on and the fingerprint, from the key on disk, for the person to compare in the browser. It reads `GET …/machine/issue` every 3 seconds until `200 {state: issued, response_b64url}`, then imports and registers the certificate as for any person. Past `expires_at` it is refused (`request_expired`); stopped before the approval (`approval_pending`), a rerun goes on with the same request. Nothing on the machine holds or asks for the person's key, and the rest of the add is the same. `aweb machine add --enrolment-stdin` is the add of a machine the service rents to a person, run at the machine's first boot with nobody signed in on it (aweb-aein.4; docs/design/oats-machine-identity.md §3.2.1). It reads one JSON object from standard input, `{service_url, registry_url, secret}` and nothing else, at most 4096 bytes: the renting service's https origin (a DNS name, with no path, port 443 written out, userinfo, query or fragment; http only for a loopback host, as for a team's server), the registry the machine's identity is made at, and the one-time secret, 43 characters of `[A-Za-z0-9_-]`. Standard input that is a terminal is refused, and so is anything else there (`enrolment_malformed`, which says nothing of what was read), before anything is made or sent. The secret is written to no file, argument, environment or output. A machine whose ID is at another registry than the enrolment names is refused (`machine_registry`). The machine makes its key and genesis as in every add, and records `service_url` as the service it takes its owner's requests from, as `aweb machine act-service` does, with no organisation's directory, since nobody has been at the machine; a directory already recorded stays, and a machine set to another service is left so and refused (`act_service_set`, with the command its owner changes it by). The record is written before the secret is presented, so that a later run knows this enrolment by it; the machine asks that service nothing until it is added and its wake service installed. Then `POST {service_url}/api/v1/machine-enrolments/prepare` `{secret, subject_did_aw, subject_did_key}` answers `{invitation, registry_origin}` as `machine/prepare` does; the invitation is checked to be for exactly this machine, kind `agent`, live, at the enrolment's registry (`invitation_binding_invalid`), and names the person. The machine's request goes to `POST …/machine-enrolments/issue` `{request_b64url}`; it carries no other credential. Until the service has signed, the same secret with the same key answers the same invitation, so a lost answer does not fail the machine; another key, or any presentation after the signature, is refused. The same request bytes again, every 3 seconds, ask whether it is signed: `202 {state: pending, expires_at}` or `200 {state: issued, response_b64url}`. Past `expires_at` it is refused (`request_expired`), and the whole exchange with the service ends 30 minutes after the machine's first call, which is as long as the service lets an enrolment live: a call the service holds open is given up then, and an answer that comes after is not used, whatever time the service names (`enrolment_timed_out`). A call the service refuses is refused `enrolment_refused` with the HTTP status and nothing of the service's answer, its code included: a code and a secret are written in the same letters. One that reached no web service is `enrolment_unanswered`, in fixed words that repeat nothing a peer wrote, and an answer that is not the agreed JSON is `enrolment_answer_invalid`. After the import the installed chain is read back, and a nearest person other than the invitation's is refused. The JSON's `act_service` names the service. An installed chain says the machine is somebody's, not that this enrolment made it so: a machine with a chain and the record of this service answers `already_added` and presents nothing; one with no record was added some other way, and is refused (`machine_added_otherwise`) with nothing sent, made or changed. The rest of the add, the wake service and the JSON are the same. |
| `aweb machine act-service URL [--replace] [--json]` | Set the service this machine takes its owner's signed requests from, and the organisation's directory it runs them in (aweb-aein.5; `docs/machine-act.md`, "The act service record"). `URL` is an https origin with no path (http for a loopback host). Run in an organisation's directory, it records that directory; run elsewhere, it is refused (`act_service_directory`). It writes `act-service.json` beside the machine's home, in `~/.config/aw/machine-local`. A record that names another service, or another directory, is left as it is and refused (`act_service_set`) unless `--replace` is given; a URL that is not such an origin is `act_service_invalid`. `aweb machine add` writes the same record for the service the person is signed in to: with the directory when it runs in an organisation's directory, and with the service alone otherwise, in which case the machine makes a directory in the home when its owner first starts an agent on it (aweb-aein.27). Its JSON then also carries `act_service` and `act_service_note`. The JSON here is `{version, service_url, directory}`. The wake service reads the record on every call, so a change needs no restart, and `aweb wake service status` says which service the machine asks, for which directory, whether the definition there is one the machine made itself, and its last failure. |
| `aweb machine report-agents on\|off [--json]` | Whether this machine tells a team's service what its agents do, for an organisation that never applied an `aweb-org.yaml`; an applied file decides instead (`docs/agent-state.md`, "Who decides whether anything is sent"). `aweb machine add --report-agents` is the same choice at the add. Off until told; `on` asks the person at the terminal, `off` anybody may say. It is kept beside the machine's home (`report-agents.json`) and goes with it at `machine remove`. |
| `aweb machine app-link --app URL [--app URL] [--name NAME]` | A service of the machine that stays in the foreground: it tells each server of the person's own app which agents this machine has and what each one does, at each change and as a sign of life when nothing changes (`docs/machine-link.md`). It runs in the organisation's directory of an added machine. `URL` is an https origin with no path (http for a loopback host), and `NAME` is what the person calls the machine, its host name by default. The report is names and states, signed with the machine's key for that one server; nothing goes to the hosted service. Of the answer it reads one number, the time to the next call, and carries out nothing. It ends with 78 when the machine is not added (`machine_not_added`), when it is not in an organisation's directory (`act_service_directory`), and for a flag that is missing or malformed: started again as it is, it would end the same way. A server that does not answer or refuses, and a framework that does not run, do not end it: it tries again. It has no JSON; it writes to standard error when a server begins or ceases to take its reports. SIGINT and SIGTERM end it with 0. |
| `aweb machine check --id ID --key KEY --domain DOMAIN [--json]` | Who a machine answers to, by its domain's registry now: the server of a person's app asks it about a machine that reports to it (`docs/machine-link.md`). It reads the DNS and the registry of `DOMAIN`, and nothing of this computer. The JSON is that of `aweb who --json`: `{id, domain, outcome, human_id, identity_valid, kind, reason}`. It exits 0 also when the answer is a no, such as another key than the ID's (`subject_mismatch`), and 2 when the registry cannot be read (`outcome` is then `unavailable`) or a flag is missing or malformed. |
| `aweb machine remove [--json]` | Whoever is at this machine removes it, so that it can be added again, whoever added it (aweb-adyx.11.20; Fable 657ab676). It needs a terminal and asks first, naming who added the machine, that the agents started on it, theirs included, cannot be started again, that those running in this directory are stopped, and that they stay members of their teams until each is removed. A no, or nobody at the terminal, changes nothing. A yes revokes the machine's ID at its registry with the machine's own key (docs/id-certificates.md, "Revocation authority": proof from the ID itself), then removes all of `~/.config/aw/machine`, so the next `aweb machine add` makes a fresh identity; a revocation the registry refuses removes nothing. Once the machine is revoked, it stops each running agent that `aweb status` lists in the directory it runs in, through the framework's stop as `aweb stop` does, and names them; for the agents started on it in other directories it says that they may still run and that `aweb stop NAME` in their organisation's directory stops one, and for all of them that they stay members of their teams and that `aweb retire NAME` in their organisation's directory removes one (aweb-aeho, aweb-aemf). An agent it could not stop is named with why; the machine stays removed. A machine whose add stopped before it installed its chain is looked up at its registry first: a live certificate is revoked the same way before the machine's key goes, and a registry that cannot answer removes nothing. While the resident custody unit has a drain recorded it is refused (`machine_custody`), with `aweb wake service remove` as the person who added the machine. What else knows the machine: the organization record's `machine_ids` holds names from `aweb-org.yaml`, never this ID, so nothing there is left; neither the service nor the registry keeps a machine table. The agents started here lose their authority when their chain is next checked. With member standing off, every ordinary request checks the seat's chain at the registry on a status cached for 60 seconds, so its agents are refused as `revoked` within that bound. This is for a machine that the person has at hand. It does not stop somebody who took a machine and its keys: for a seat with no registered ID the refusal rests on the chain that the seat presents, and one that leaves it out works on as a plain member (docs/id-certificates.md, "Request disposition"). For a lost or stolen machine, remove its agents from their teams as well. With it on, the registry ends the standing of the machine's ID, and of every ID whose chain that breaks, and appends their handles to its feed (docs/awid-sot.md, member standing). A server holds the machine's ID-statement handle for each seat whose team is at another registry, so it refuses those seats once it applies that range. Removing `~/.config/aw/machine` also removes the kept `id-standing.json`, so those seats carry no statement from then on. For a seat whose team is at the machine's own registry, the registry also ends the team certificate of each ID whose chain the revocation breaks (bound by `member_did_aw`), so a seat with its own registered ID under the machine is refused once that range applies. A seat with no registered ID of its own is not bound to the machine in that feed: its team statement attests only its team certificate, so the server does not reuse its connect-time chain on that statement, and checks the chain on every request as with standing off, refusing it within the same 60 seconds (aweb-aehq; Gate VMs 62a81a12 measured each of the four cases: standing off at 60 seconds, same and other registry; standing on, other registry, at once; standing on, same registry, unbounded before this fix). Their team memberships stay until they are removed. The JSON is `{status, did_aw, human_id}`, `status` `removed` or `not_added`. |
| `aweb machine remove DID-AW-OR-NAME [--also CERTIFICATE-ID]... [--human DID --human-domain D] [--json]` | A person ends a computer of theirs that is not at hand, from another one (aweb-aemf). They sign as the person signed in here, at a terminal. An ID is taken as it is. A name is only looked for in what the person's own agents reported as their host name: one computer with it is meant; more are listed with their IDs, when they were last seen and their teams, and refused with `computer_ambiguous`; none is `computer_not_found`. The registry must show the ID as an agent whose current parent is this person, else `not_your_computer`; this computer's own ID is `this_computer`. It reads first, at the server of each team the person has here, which agents are theirs (`GET /v1/agents/mine`), says what goes, and asks. A yes first asks each service of the person's teams to take back the computer's open invitations and to name the agents it let in from it (`POST /api/v1/spawn/computer-removals`, signed by the person's ID alone), since one that never connected is on no server's list; an aweb server without that route makes no invitations, and a hosted service without it (one with a team of an aweb namespace, or where the person signs in) is named as not asked. Then it takes each agent of that computer out of its team, and then revokes the computer's ID, so a run that stopped is finished by running it again. After that it asks the services and reads the list again, until a look finds nobody new, and the teams not read are that last look's, since an agent may have come in meanwhile and none can after; a list that still grows at the fifth look is refused with `computer_agents_keep_coming`. A server is believed only about the teams that it serves for the person, and about a team that they have left, whose removal it is itself asked for; never about another team whose key this computer holds. A permanent agent of theirs that ran there (`ran_on`) has its key there and an ID directly under the person, so each has a question of its own, before the first act. The question shows its ID and the address that the registry gives it, since its name, its ID and where it ran are its server's word; this computer, and any ID that is another agent's computer, is never asked about, only listed. A yes ends its ID first and then takes it out of its teams; a no only takes it out, and the answer says that whoever has the computer can still write as it, with the command that ends it: this one with the agent's ID, which then asks about an agent, ends its ID first and says nothing of a computer. Its address stays the organization's. A person whose key a service holds is refused with `held_key_unsupported`: that service's site removes their computers. An agent goes with the team's key where the person founded the organisation on this computer, or through the team's service where that holds the key, which is asked under the person's ID alone, with no team certificate, so a person who has left the team can do it. With an agent not removed or a team not read, the status is `partial` and the exit status 1. The answer names each agent with its certificate ID, those not removed with why and the team key holder's command, or that the same command is run again, and each team whose agents could not be read. It lists apart the person's agents whose computer nobody knows, those that a service let in before it recorded computers included (`unrecorded` in its answer): none is removed by itself, and `--also` with its certificate's ID, on a run for the same computer, takes it out as the computer's own are, in each team that names that certificate. It lists apart too the other IDs the person issued themselves, since either may have run there; so too, with `state` `invited`, its `did_aw` and `invited_at` in the service's `unrecorded`, one that the person invited and that has not joined yet. The command for each is this one with that ID: it ends the ID and has the service take back the invitations recorded under it. One that is leaving its team already is not listed. It says that an agent which never showed whose it is may be missing, with the command that lists a team's members, and, to a founder, that keys of the organisation on that computer are not settled by this. |
| `aweb machine re-parent [--json]` | Move this machine to the person signed in here. Agents you start on it from now on answer to you; agents running now do once restarted. It forgets the yes to reports of the person before (`docs/agent-state.md`). Its ID, key and team memberships stay (aweb-aegm.25.2; product spec: "A registered re-parent moves it to another person, and keeps its id, key and certificates"). For a person who added the machine under an ID they have replaced, such as after a lost key; whoever is at this machine and signed in can move it to themselves, as `machine remove` is whoever is at it. The person invites the machine's own ID and key, the machine requests its certificate recording the head it replaces, the person is asked once, naming from whom to whom, and signs; the machine's import registers at that expected head (`docs/id-certificates.md`, explicit registered re-parent), so a head that moved since is refused with `head_conflict` and the machine keeps its chain. A machine not yet added is refused with `machine_not_added`; one already the person's answers `already_yours`. A machine whose chain is revoked or cut off by a replaced organisation key can no longer be moved (re-parenting comes before revocation, `docs/id-certificates.md`): `machine_unverified` says to remove it and add it again. A seat running through the move still carries the machine's old certificate (descendants keep their ancestry until refreshed, `docs/id-certificates.md`); when the certificate superseded is its machine's, read against this computer's machine, `aweb who` on it, and its `mail --parent` refusal, add: "Its machine was moved to another person after it started; restart this agent to answer to them." The `machine_not_yours` refusal for an adder not signed in here names this command beside `aweb machine remove`: the same person with a new ID moves; another person removes. |
| `aweb org applied [DOMAIN] --json` | Hidden from help: the framework's read of which commit an organisation's record was applied from, so that its automations run only as applied (product spec section 12; aweb-adyk.24). It reads the record with the verification `aweb org plan` and the permanent run use (`readOrgRecord`) and answers `organization`, `registry_url` and `definition_commit`. Without DOMAIN it reads only the `organization` key of the working directory's `aweb-org.yaml`, to find the record; the rest of the file may be mid-edit, and it never authorises anything. A record that names no commit is refused (`definition_commit_unavailable`). The framework then reads `aweb-org.yaml` from the Git blob at that commit, never from the working file. |
| `aweb spawn SOUL --team LABEL --permanent NAME` | Give the explicitly selected, already admitted permanent agent its working home here, by the agent's own name, and start it. It has one, which stays between its runs; `aweb start NAME` starts it again, and a second one is refused with that command. An agent that the file does not name is added to it first, by one yes that shows the entry and all else that applying the file does: it is written and committed alone (in a Git history started here for the untouched file of a new organization), and nothing is written where another change waits, or that cannot be told (`permanent_agent_not_declared`, with the entry to add). An agent that the file declares and that does not exist yet is made first, when its owner runs this at their terminal on the computer that holds the domain's key: `id create` with its owner's signature, asked for once, `id team add-member`, `fetch-cert` and `team connect`, each as that command does it, and `org apply`: at once when the agent is all that the committed file changes, else after showing what else it changes and asking. The framework first judges the command's words; help, or words that it refuses, make nothing. Each step looks for what an earlier run left, so the same command goes on. The agent's own identity is then in `~/.config/aw/permanent-agents/homes/DOMAIN/NAME`. `aweb --identity-home DIR` before the first start on a computer says where the agent's own identity is, and aweb keeps that place. The team must declare that exact name, offered soul and owner DID. The person in use on this machine must be that owner, current at their registry and a current member of the team, and must have added this machine. The owner's key is not opened, since the resident alone signs the run's grant; so the owner may be a person whose key their service holds, whose membership is read in their signed-in session and checked at the team's registry. A start does not show that its owner is present: any program that runs under their account on that computer can start the agent. Whoever wants a wall there gives the agents an account of their own. Use the native owner's current applied and resident evidence, and compare the selected definition bytes with the Git blob named by the signed applied record's `definition_commit`. A missing or crossed binding refuses before creating a local seat. `--name` does not select or rename a permanent agent. **Each start takes a new grant** (the `normal-agent` list of docs/identity.md), under the record as it is applied then, and the agent gets nothing else. It has one run at a time: a start first ends the grants that its earlier runs left, each by its ID or its key in the agent's own record of runs, and no other grant. A request whose answer was lost holds nothing up: its record stays open for 24 hours, and a start or a retire that finds its grant ends it. When the service does not answer, the agent goes on under the grant that its home still holds, and the start says so; with none, it does not start. The grant is made and ended by the installed pair, never by the copy of the hook in the agent's home. |
| `aweb status`, `aweb stop AGENT`, `aweb start AGENT`, `aweb retire AGENT` | The framework's own commands, handed over as `aweb spawn` is (section 2.8.1). Like `aweb spawn`, they act only on the agents of the organisation whose directory they run in (framework/docs/workspaces.md): what runs here, stop one agent and the agents it started, start it again, and retire it. An ordinary agent's membership ends and its home is removed. A permanent agent's stop ends its grant and keeps its home, with its notes and files; its start takes a new one, with the owner signed in here. Its retire ends its runs and removes its home here, and its identity, address, membership and mail stay. In an organisation's directory, before it hands status, start, restart or stop over, aweb looks for the agents started on a machine since removed (aweb-aehv; Protocol 326e09d1). It reads the framework's `status --json`. A candidate is an agent whose seat was issued from this user's machine home by a machine ID other than the one added here now, or when none is added. For each candidate it reads that ID's status at the registry the seat names, bounded at 3 seconds, and there are three outcomes. Revoked: status prints "NAME was started on a machine that has since been removed. Its team refuses it and it cannot start again: retire it with `aweb retire NAME`, then spawn a new one." `aweb start NAME` and `aweb restart NAME` are refused `agent_machine_removed` before the framework runs, and `aweb stop NAME` runs the framework's stop and prints its own closing line in place of "start it again". Not revoked (a re-parent keeps the ID): nothing is said. Unknown, when the registry cannot answer: status prints only that NAME was started on a machine that is not added here now, and that if that machine was removed NAME cannot start again. A permanent agent's seat is not issued by the machine, so it is never a candidate. In JSON mode the lines go to stderr, so stdout stays the framework's. A failed stop prints the framework's failure and keeps its exit code. `aweb stop NAME --plan` shows what a stop would stop, NAME and the agents it started, and stops nothing; `--plan-revision REV --idempotency-key KEY` stops only what that plan showed, and `--no-recursive` leaves the agents that NAME started (task-d13-47; framework/docs/desktop-cli-api.md, "Stop"). Retiring such an agent in a hosted team works as the person whose organisation it is (walk 0.1.5, 22 Dec). In a team whose key is held here, its retire's own workspace delete is refused as revoked once the service's chain status expires (60 seconds with member standing off). The retirement then records `member_revoked` in its receipt and ends the membership with the selected controller (`--key-holder` or `--founder-home`), as any retirement does. It then releases the workspace as the person in use here, a live member of the team, through the same route and cascade as a self-delete, once the workspace is stale (docs/aweb-sot.md, the stale rule). Before then it is retained, `workspace_release_pending`, saying first that the membership has ended, then when the workspace can be released. That time is the service's `stale_after`, in the person's zone, to the minute rounded up, with the date when it is not today; from a service that names none, the presence window instead. A rerun goes on from the receipt, and nothing signs with the removed machine's key (aweb-aehv; Protocol 5c68e09f). Any command whose team answers 403 `{"detail":"revoked"}`, which the server sends for an ended membership and for a revoked key in the chain alike, says so in a sentence that names both and points to `aweb status` in the organisation's directory. It keeps the request IDs. `aweb status --json --watch` prints status's JSON on one line, now and whenever an agent's row changes, until it is stopped or the process that started it ends. Outside an organisation's directory (no `aweb-org.yaml` or `oats-local.yaml` walking up, where the framework finds none), plain `aweb status [--json]` is aweb's own and reads only this computer, in five lines: who is signed in (a hosted sign-in whose session ended is the person in use, signed out, and is told to sign in again first; one whose saved session `aweb auth login` refuses to take up is damaged, and is told where it is kept, to restore it, and `aweb auth list`), their organisations (a founder's domain and those of the teams their record holds), whether this machine is added and by whom, whether the wake service runs, and the one command to run next. The JSON is `{person: {name, did_aw, signed_out, damaged}, organizations, machine: {state, did_aw, added_by}, wake_service: {state, reason}, next}`, `machine.state` `not_added`, `unfinished`, `added` or `other_person`, and `wake_service.state` `not_installed`, `not_running`, `running` or `unknown`. |
| `aweb restart AGENT [--now] [--empty] [--home HOME] [--dir DIR] [--json]` | Starts one agent's program again with its conversation: the framework's `restart`, handed over as `aweb start` is (task-d13-47). It looks the conversation up before it stops anything, waits for the end of the agent's turn (two minutes at most; `--now` cuts it), and stops and starts only that agent under one lock. It never falls back to an empty conversation: when the conversation cannot go on, it stops nothing. `--empty` is the caller's own choice of an empty one, with the same wait and lock. Exit codes: 0 restarted, 1 refused or failed. `error.details.running` says whether the agent runs after a refusal. The answer, the codes and the times: framework/docs/execution-targets.md, "Restart with the conversation". It is a command of its own beside `refresh`, which brings new files to an agent and restarts it only when they need it. |
| `aweb refresh AGENT [--plan] [--fresh] [--home HOME] [--dir DIR] [--json]` | Refreshes an agent's member capabilities, skills and soul body, and its home's record of whether it may hold top-level threads (framework/docs/aweb-threads.md), in place without changing its name, identity or threads. Refuses when `AGENT` equals `$OATS_INSTANCE` (`refresh_self_refused`: an agent may not refresh itself from inside its own turn). With `--plan`, prints the framework's `instance upgrade --members --plan` without modifying the agent (works on a running home too; if an older framework refuses a running home, says to stop it first or run without `--plan`). Without `--plan`, plans first: when nothing moves (a record of top-level threads that is not the soul's moves, also alone), it does not stop the agent and reports `already current`. When member capabilities stay old after the plan (`memberDrift`), it says `behind` with their names and the reason, also beside what moves, and never `already current`: the JSON has `status` `behind`, and the exit code is 1, as `--live` has it for that agent. Under `--plan`, `already_current` is false and the exit code is 0. A plan in which a provider refuses a moving module (`provider.decision` is `refuse`) is refused at once with `E_UPGRADE_REFUSED`, naming each such module, before any stop, and also under `--plan`: the apply would refuse it, so the agent is never stopped for it. A package module that the framework keeps because it cannot move in place (`kept` with `needsRespawn`) does not refuse: the plan and the result print one line for it (`= CAPABILITY: kept at VERSION @ COMMIT: REASON`), and the rest is applied. Under each moving module, the plan prints each setting that the move changes, sorted by key (`    KEY: FROM → TO`; a digest by its first 12 digits, `none` for no value): `aweb.messaging`'s move names the agent's client, `client_path` and `client_sha256`, which moves to the running build's client (framework/docs/upgrading.md, "The agent's client moves with `aweb.messaging`"). Otherwise, if the agent is running (or its status is unknown, `running: null`), it stops it alone (`stop AGENT --no-recursive`), applies `instance upgrade AGENT --members`, and starts it again with `start AGENT --continue` to keep its last conversation (or ordinary `start AGENT` with `--fresh`, or as a fallback if `--continue` is refused, so an agent is never left stopped); if the apply fails or is refused after the stop, it still starts the agent again and exits non-zero with the framework's error code and message. Two cases are planned again. One is `E_PLAN_STALE`, when the plan's facts changed between the plan and the stop (a `--live` renewal moved the home, or a push moved the rules): nothing can move the home of a stopped agent, so it plans once more, applies that plan and starts the agent; a second refusal ends it as above. The other is an apply that a module's check refused and that the framework rolled back whole (`E_UPGRADE_REFUSED` with `details.phase` `apply`, `details.rolledBack` true and `details.capability`). It prints `upgrade AGENT: rolled back (MESSAGE)` and plans once more. When that plan refuses nothing and keeps the module (`kept` with `needsRespawn`), it prints `keep AGENT: kept (CAPABILITY REASON)`, applies that plan (or, when it moves nothing, prints `upgrade AGENT: nothing else to move`), and starts the agent. It plans again only once: when the new plan still moves the module, refuses a module or cannot be read, it starts the agent and exits non-zero with the first error. Prints one line per step, or a JSON object under `--json`. |
| `aweb refresh (AGENT [--home HOME] \| --all) --live [--dir DIR] [--json]` | Gives a running agent, or with `--all` every running agent of the deployment, its new rules with no stop (framework/docs/upgrading.md, "New rules while an agent runs"): it runs the framework's `instance renew`. The agent is told at the top of its next turn. What the running program holds (its client, its hook lines, its bridge) does not move, and the answer names it as `restart`. It is a flag of `refresh`, not a command of its own, because the plan and the rendering are refresh's: only the running program is treated in another way. It does not combine with `--plan`, `--fresh` or `--when-quiet`. An agent may run it for itself. Exit codes, made for a deploy that runs it each time: 0 done, 1 failed for one agent or more (the others are done) or `behind` for the one `AGENT`, 2 wrong use, 3 nothing to do (also where there is no deployment or no running agent), 4 switched off by `AWEB_LIVE_RULES=off`, which is read before anything else. `--json` prints one document, `{status, code, reason, behind, agents: [{agent, status, reason, code, told: {rules, skills}, restart, respawn}]}`, with `status` `done`, `nothing`, `behind`, `failed` or `off` and `agents[].status` `renewed`, `current`, `behind` or `failed`; an agent is `behind` when a member capability of it stayed old, which its `reason` names: `behind` counts them, in the last line of the text too, and with `--all` they do not fail the run; a failed agent has a `code` when the next run mends it by itself: `sources_unreachable` (a repository did not answer: its home did not change) or `busy` (another command had the agent for all of the wait); the document has that `code` only when each failed agent has one. An error before any agent was reached (`framework_refused`, a framework's refusal) is the usual error envelope, with exit 1. |
| `aweb refresh (AGENT [--home HOME] \| --all) --when-quiet [--dir DIR] [--json]` | Restarts a running agent with its conversation when it needs a restart and is due (framework/docs/upgrading.md, "The quiet restart"): it did nothing for an hour and waits for no timer or background command of its own, or it has needed the restart for 24 hours and is between two turns. When only its client is old, for less than 24 hours, an agent that started in the last 24 hours is not due. With `--all`, one agent after the other, never two at once; after 2 minutes it begins no further restart and leaves the rest to the next run. For each due agent it plans as refresh does, holds the agent's next turn (`instance rest AGENT --hold`), stops it, applies what moves, and starts it with `start --continue`, with `--no-turn` when the agent waited for nothing. A start that is refused is tried once more; it is never replaced by a start with an empty conversation: the agent stays stopped, the row says so, and the next run starts it. An `aweb start AGENT` by somebody else between the stop and the start waits for the restart's end, 2 minutes at most. The new program must live for 5 seconds; after one that does not start or does not live, the run stops no further agent (`waiting`, with that reason). A run that is killed between the stop and the start is finished by the next one, and so is a restart whose new program died: that agent comes first, and a run that has one stops no other. An agent that a record calls old and whose plan moves nothing is checked with `instance renew` first: an old record restarts nobody, and what a restart cannot bring (`refresh_nothing_moves`) is a failed row and no restart. Exit codes and `--json` are those of `--live`; `agents` holds only the agents that need a restart, with `status` `restarted` (`seconds`, `steps`, and as `reason` `quiet`, `overdue` or `unfinished`), `waiting`, `current` or `failed`. |
| `aweb spawn SOUL ... --for-thread CONVERSATION_ID (--thread-title TITLE \| --doing WHAT [--for-task SLUG])` | Spawns an agent tied to the thread `CONVERSATION_ID` (lowercase UUID), with exactly one of `--thread-title` (it opens its own thread under that one) and `--doing` (it works for the thread and opens none); `--for-task` with either, a Task's slug and not `none`; each of the three without `--for-thread`, and each other mix, is a usage error. TITLE and WHAT are cut at 60 characters. With `--thread-title`, prepends a `## Parent thread` block at the top of the new agent's task naming `CONVERSATION_ID`, the exact `--subject "<TITLE>" --parent CONVERSATION_ID` command to open a child thread, and that it opens no thread with the person without `--parent`, and with `--for-task` the Task and `--task SLUG` in that command (the framework gets the title tie without `--for-task`); once the spawn succeeds, sends `starting: <instance> \| <TITLE>` in `CONVERSATION_ID`. With `--doing`, hands the task on as given; once the spawn succeeds, sends the agent line `agent: <instance> \| <WHAT>`, with a second line `task: <SLUG>` for `--for-task`. The tie goes to the framework, which records it in the agent's `instance.json` as `forThread` (`{conversationId, opensThread, title, doing, task}`), kept across stop, start and refresh; `aweb status --json` shows it with each instance's `liveState`. A line that is not sent (the service refuses it, as it does with 404 when the spawning agent is not in the thread; the send fails; or the spawn's answer has no instance name) leaves the agent and its tie as they are: exit 0, no second try, one line on stderr, `warning: thread_line_not_sent: ...`, and in `--json` `warning: {code, message}`, which is absent when the line was sent. Unknown flags under `--for-thread` are refused before calling the framework. A failed spawn sends nothing; `--preview` shows what would be sent without sending anything. It is refused with `--identity-home` before `spawn` (a permanent spawn, below, starts in the foreground, which `--for-thread` does not carry). Without `--for-thread`, `aweb spawn` hands off directly to the framework unchanged. See `docs/mail-and-chat.md`, "An agent tied to a thread". |
| `aweb coordinators post LINE\|--body-file FILE [--kind KIND] [--thread C] [--task SLUG] [--done]`, `aweb coordinators read [--all] [--limit N] [--soul SOUL]`, `aweb coordinators unread [--given MARK]`, `aweb coordinators holds [--soul SOUL]`, `aweb coordinators warm [--ensure] [--soul SOUL]`, `aweb coordinators warm --dir DIRECTORY --team TEAM [--soul SOUL]`, `aweb coordinators take LINE\|--body-file FILE [--thread C] [--task SLUG]` (each with `--json`) | The channel of an organisation's coordinators on this machine, hidden from `aweb --help`. An agent runs it, from its home and as itself; only `warm --dir --team` is also for a program that is no agent. `post` adds one line, what the agent took or no longer holds, or with `--kind` an update, a decision or a question to the other coordinators (refused `not_a_coordinator`, exit 2, when its record does not say `topLevelThreads: true`, and `question_limit`, exit 2, for a fourth question in 60 minutes); `read` shows what it did not read yet; `unread` gives the same lines to the stream bridge, which puts them at the top of the agent's next turn, and `--given` marks them as read; `holds` who holds what; `warm` which coordinator runs and waits for the person's next new message, and `--ensure` starts one, through the framework's `spawn`, when the team's `warm-coordinator` in `aweb-org.yaml` names a soul and none waits; `warm --dir --team` is the same read with no identity: it starts no agent, and the caller trusts the directory, as for `aweb status` (`team_unknown`, exit 2, for a team that the file does not name); `take` is `post` and then `warm --ensure`, and exits 75 when only the start failed. `warm-coordinator` names one soul or a list; with a list, each soul has its own channel and its own warm agent, a command acts for the caller's own soul or else for the first, and `--soul` names another one of the list (`soul_unknown`, exit 2, for one that it does not name). The lines are in `.aweb-coordinators/` of the organisation's directory: nothing goes to the service. See `docs/coordinators.md`. |
| `aweb thread card --conversation-id C [--json]` | What a thread of the caller's own is about and what is owed in it now, hidden from `aweb --help`: its title, its parent, its Task as the organisation's Task reader gives it (`tasks: { reader: [...] }` in `aweb-org.yaml`, `docs/task-reader.md`), its open question, the agents started for it and the threads under it that the caller is in. `owed` lists each debt, and `cannot_tell` each kind of debt that could not be read, which is never counted as done. It only reads: it sends nothing, marks nothing read and refuses nothing for what is owed. See `docs/mail-and-chat.md`, "A thread's card". |
| `aweb session input --home HOME --text-file FILE`, `aweb session inspect --home HOME [--json]` | Two of the framework's `session` commands, handed over as `aweb spawn` is (section 2.8.1). HOME is the absolute home of an agent of an organisation, on this machine: `<the organisation's directory>/agents/<soul>/instances/<name>`. The organisation is the home's own, whatever directory the command runs in, so a service runs it from its own directory. A home that is not an organisation's agent is refused (`E_HOME_MISMATCH`), and so is `--server` (`E_BAD_ARGS`); the framework makes both checks, also for the wake service's own calls. `input` types the text of FILE into the agent's session as one line that the agent then reads as a turn: it is how a service on the machine wakes a long-lived agent in its one home. `inspect` reports whether the session is there and runs (`present`, `running`); it does not say whether the agent is in a turn. Every other `session` subcommand is refused as usage before the framework runs: a session is started and stopped with `aweb start` and `aweb stop`. |
| `aweb schedule list\|show ID\|test ID`, `aweb trigger list\|show ID\|status [ID]\|test ID`, `aweb automations refresh` | The framework's reads of what runs unattended on this machine (product spec section 12; aweb-adyk.24), handed over as `aweb session` is. In an organisation's directory they list the automations its applied `aweb-org.yaml` declares, beside the members' own, with whether each runs on this machine and why not; `show` and `status` give a schedule's and a trigger's past runs. Every other subcommand is refused as usage before the framework runs, and so are `--server` and `--run-source`: what runs unattended changes in `aweb-org.yaml`, reviewed and applied. |
| `aweb program add NAME [--team TEAM] [--dir DIR]`, `aweb program list [--dir DIR]`, `aweb program remove NAME [--dir DIR]` (each with `--json`) | The framework's verb for the seat of a program that is no agent, such as a script on a timer, handed over as `aweb schedule` is (docs/program-seats.md). `add` makes `<the organisation's directory>/programs/NAME` with the steps of an agent's seat and all its ways to be admitted, but with no soul, task, session, instance record or wake, and starts nothing. `seat.json` keeps the name of the agent that ran the add, or that none did, and `list` shows it (`added_by_agent`). Its receipt is written before each step, so a run that is killed is undone by the next `add` or `remove`. A second `add` answers `exists` and makes nothing. A name is refused when it is that of a soul or a permanent agent of the file, or the person's own, or starts with one of them and a dash (`E_INSTANCE_NAME_TAKEN`), and so is the name of a member, now or before, of a team in the file that the person is in, so that a program does not read as somebody else; the name's own ended seats, known by their keys in `programs/.NAME.ended.json`, do not count. `remove` ends the membership as a retire does, and deletes the folder. The mark `program.json` in the seat's identity home says that it is a program's, and its state (`making`, `ready` or `removing`). For a home with that mark the client sends the label `agent_type: program` at each connect, which no flag sets, and the add fails when the service answers another. The client runs, for that home, only `mail send` to the person whom the seat answers to, or into a thread that the seat started with them, and `mail threads --started`, with the flags that the page names. Every other command, verb, app and flag is refused `program_seat_only`, exit 2, before anything is sent, also when the working directory alone selects the seat's folder; a send from a seat that is not `ready` is refused `program_not_ready`, exit 2. This is the client's guard and no limit of the service. A client from before the mark refuses the whole home, since it knows no `program.json` there. |
| `aweb mail threads --started [--json]` | The mail threads whose first mail is the caller's own, with a checked signature: `{threads: [{conversation_id, subject, started_at}]}`, the oldest first, every page or an error with no list. For a program's seat only those with its person. Refused as usage for a person, and with `--state`, `--rows-only`, `--limit` or `--cursor`. |
| `aweb id team fetch-cert --human DID --human-domain D --team N --namespace DT --cert-id C [--force] [--json]` | The self-held person installs their own membership into their person record, as `aw`'s human participation does (`cmd/aw/human_participation.go`). Juan approved this port on 5 December 2026 (aweb-adyx.11.2.4). Both person selectors are required, and an explicit `--identity-home`, `AWEB_STANDING_IDENTITY_HOME` or `AWEB_IDENTITY_HOME` is refused as usage before anything is read: a person is one principal and no home. The fetch is the export's, with the same checks and one signing session. The certificate is then written beside the person's record, with `teams.yaml` naming it, the certificate's alias and the person's pin as the membership's registry, under the person's record lock after the record is read again. The same certificate, compared in full, is `already_installed` with no change; another for the team is refused `certificate_conflict` unless `--force` replaces it. No key is written. |
| `aweb --identity-home H team connect [--service U] [--team T] [--json]` | The home connects its installed membership in T (its active team when not given) to U. Without `--service`, U is the base the team's verified server record names: read at the membership's pinned registry once the namespace's `_awid` record allows it, and verified under the team's current key, as the person form reads it. Before any request, as for a given `--service`: U is an exact canonical base; neither `workspace.yaml` nor the membership records another service; and the team's server record verifies and names exactly U. The connect is signed with the membership's certificate, and the service must answer the team and the certificate's alias with a workspace, or nothing is recorded. It tells the service the computer's name, which the team's members can read, and never the home's folder; the home's own `workspace.yaml` records both, and `workspace status` shows no teammate's folder. With no published record, no service is verified and nothing is sent. A seat binding's guarded connect always uses its binding's base. |
| `aweb team connect [--human DID --human-domain D] [--service U] [--team T] [--json]` | The person, named or signed in here (section 1.2), connects their installed membership to U, the service their team's verified server record names (a given `--service` must be it, or the origin whose `/api` mount it is), as `aw`'s human connect does. Before any request to U: U is an exact canonical base; the person is at a terminal; the installed certificate names them globally at their key, was installed from their pin and records no other service; the team namespace's `_awid` record allows the pin; and the team's server record verifies under the team's current key and names U. A private team is read as its member through the person's session. The connect is signed through that session with the person's chain, and the service must answer `agent_type` human, the team and the certificate's alias, or nothing is recorded. It tells the service neither the computer's name nor a folder. The service is then recorded for the membership under the person's lock. One prompt for the command. |
| `aweb id team show-server --team N --namespace T --human DID --human-domain D [--json]` | The person reads their team's server record as a member of it, through their custody (the selected one when the selection names them exactly, else the keychain at a terminal). The registry is the one the person's installed membership of N:T pins, which T's `_awid` record must allow. The team is read at that registry, signed as the member, so a private team's current key is read too. The record is the registry's, verified under that key, and no service is asked. The answer is show-server's: `{status: "verified", team_id, server_url, audience, issued_at, team_did_key, registry_url}`, where `registry_url` is the membership's registry. A person who holds no installed membership of the team is refused before the team is read. |
| `aweb id team members [--team-id T] [--human DID --human-domain D] [--include-revoked] [--json]` | The person lists a team they are a member of, as its private list is read by a member: signed through their custody, at the registry their membership pins, which T's `_awid` record must allow. T defaults to their active team. Without `--human` it is the person signed in on this machine, at a terminal, where no home is selected (section 1.2); a home reads as before. The answer is `id team members`': `{team_id, members: [{certificate_id, team_id, alias, member_address?, member_did_key, member_did_aw?, identity_scope, issued_at, revoked_at?, kind?}]}`. `kind`, in a person's list alone, is `human` or `agent`: a `local` member is an agent, and what a member with its own ID is, that ID's current certificate says, verified at the team's registry. It is absent where that could not be established, as for an ID another registry serves. |
| `aweb events stream [--team T] [--human DID --human-domain D] [--json]` | The person's own events as they arrive, in their active team or T: for a mail, that it waits, without marking it read. Without `--human` it is the person signed in on this machine, at a terminal, where no home is selected (section 1.2); a home's stream is as before. Their custody is opened for each connection to the service and released once it is open. A custody that another call holds is waited for, at the first connection too (section 1.2). It ends when it is stopped or the process that started it ends. |
| `aweb mail sync --json [--team T] [--human DID --human-domain D] [--since CURSOR] [--keepalive] [--local-drafts]` | A program's copy of the person's mail, kept by one process: JSON lines out (a `ready` line, a catch-up of `thread` and `mail` lines, after a `replay` line in the cases that the contract names, a `synced` line with a cursor, then every line of `events stream --json` and the `mail` line of each mail that comes in; a mail that cannot be verified or read has a `withheld` line with no content in the place of its `mail` line, and no line carries what nobody checked: a `thread` line has no preview, sender or subject and a title only when the client checked it, and an `actionable_mail` line has no subject or sender address) and JSON lines in (`send` to a name or into a thread, `sync`). It needs a selected custody, since it opens it for each act and never asks for a passphrase. It marks nothing read. A new thread is plaintext, and a mail into a thread is encrypted as the thread is. It ends when its stdin closes, on SIGTERM, and with the process that started it. The contract and the requests of each act: `docs/mail-and-chat.md`, "A program's copy of a person's mail". |
| `aweb events subscribe APP/TYPE [--intent wake\|steer\|ambient] [--resource REF] [--json]`, `aweb events unsubscribe APP/TYPE [--resource REF] [--json]`, `aweb events subscriptions [--json]` | The selected agent's own app event subscriptions in its team (`docs/app-events.md`, "Subscriptions"): `aw events subscribe`, with the list and the way back. A permanent agent's run makes them through its keeper (`docs/identity.md`, "App event subscriptions through custody"); a keeper of an earlier version refuses, and nothing is sent. |
| `aweb team invite-agent --service S --team T --request REQ --response RESP --out FILE --human DID --human-domain D [--name A] [--json]` | A member person mints a hosted team's invitation for one agent they issued, such as their machine's seat, which then accepts it with `id team accept-invitation`. The agent is the subject its certificate request REQ and its issuer's response RESP prepare (`idexchange.OfferedAdmissionSubject`): the issuer must be the request's parent, and the issued chain must be signed for the requested key. The service reads that it is current. The person signs once, through their custody, with their installed membership of T (its certificate and their chain), after the membership's registry passes T's `_awid` record and T's server record, read as the member, names exactly S. The mint is section 3.2's `POST /api/v1/spawn/agent-invitations` at S, with no redirect, cookie or retry. The answer must be the invitation of exactly that agent (subject ID and key), its creator and issuer domain, to T at S, with the name A when given and none otherwise, and a token naming S; anything else refuses `invitation_answer_invalid` with nothing written, and a service refusal keeps its code. The token can be given only once, so before anything is minted FILE must not exist and its directory must take a mode 0600 file under a temporary name; after the checked answer the token is written there, synced and linked into place, so it appears whole and never replaces a file. A token that cannot be put in place after the mint is left in that temporary file, which the refusal names. It is never printed. Answer: `{status: "invited", invite_id, team_id, subject_id, alias_hint?, expires_at, invitation_file}`. |
| `aweb team remove NAME\|ADDRESS [--cert-id C] [--team T] [--registry R] [--founder-home H] [--json]` | Takes a person out of a team by the name they have in it, or their address, with no certificate ID (product spec Appendix H, "Let people in and out"; aweb-adyx.11.11). It is `aweb id team remove-member`'s removal: the person's certificate is revoked, and so is every member that answers to them, their agents included; a person who still owns one of the team's permanent agents is not removed until the team names another owner. The member is found in the team's roster, read with the team's key, compared without case: the one member with that name or address, or, when only one revoked member has it, that one, so a removal that stopped part way finishes. None is refused as usage, naming the active members; more than one, an active holder beside a revoked one included (the registry gives a revoked member's name to someone new), is refused naming their certificates. `--cert-id` binds the choice to one certificate, which must have the name, and a removal that stops part way says to run it again with the person's `--cert-id`. Only a person is removed: a member whose verified chain answers to someone else, or a local member, is refused before anything is revoked, pointing at `aweb id team remove-member --cert-id`. On the machine its organization was made on, the founder removes from the main team unless `--team` names another; elsewhere `--team` is required. The answer is remove-member's. |
| `aweb mail ask (--subject S \| --conversation-id C) (--body B \| --body-file F) --choice A ... [--json]` | The agent's question, with one to five choices, to the person its own chain says it answers to (`no_person` when that is nobody), who is a member of its team. It starts a thread or asks in theirs. The thread has one open question at a time (`question_open`), and none while it is resolved (`thread_resolved`). The question is of version 2: the person's words do not close it, and the agent says that words answered it with `mail answered`. Answers `{message_id, conversation_id, thread}`, where `thread` is the thread's state (docs/mail-and-chat.md, "Questions in a thread"). |
| `aweb mail answered MESSAGE_ID --by WORDS_ID [--body B \| --body-file F] [--json]` | The agent that asked closes its open v2 question with the person's words: WORDS_ID is the person's verified plain mail to it in the thread, after the question. The question reads as answered, with no choice, `closed_by` WORDS_ID and `answered_by_act` this act. Refused `not_yours` for another's question, `question_v1` for a question whose person's words close it already, `question_closed`, and `not_their_words` for any other mail (exit 75 when the words cannot be checked now). The same words again send nothing and answer the same thread. |
| `aweb mail withdraw MESSAGE_ID [--body B \| --body-file F] [--json]` | The agent withdraws its own open question. |
| `aweb mail answer MESSAGE_ID N [--human DID --human-domain D] [--json]` | The person asked chooses the question's Nth choice. The same answer again sends nothing and answers the same thread; another is refused `question_closed`, and so is a choice after words closed the question. The person's words are their `mail reply` or `mail send --conversation-id` in the thread: they close a v1 question, and a v2 question only when the agent names them with `mail answered`. |
| `aweb mail resolve CONVERSATION_ID [--dropped WHY] [--json]` | In a thread with the person, the agent's resolve is refused while its matter is open, and nothing is sent: `open_children` when a thread that the client sees and is not resolved names it as its parent, then `open_agents` when an agent of the organisation folder that its own record names is tied to the thread (`forThread`) and its `liveState` is `working` or `idle` (the read failing, or not answering within 30 seconds, is `agents_check_unavailable`, exit 75), then, when its newest `task: ` line names no slug, `open_points` when the list that the app's pin shows has an item that is not done ("Which list holds the thread's points"). `--json` lists them beside the error (`children`, `agents`, `points`). A `dropped: ` or `moved: ` line of the agent that is newer than the person's newest message lets the resolve pass. `--dropped` sends `dropped: WHY` first (one line, at most 120 characters, else `dropped_reason_invalid`) and then the resolve; when that send fails, nothing is resolved. On a thread that is resolved already it sends the line alone, and nothing when the newest dropped line has the same reason; the thread stays resolved. A person gives no reason, named by `--human` or signed in with no flag: exit 2, nothing sent, nothing resolved. The thread state gives the newest dropped line as `dropped`. See `docs/mail-and-chat.md`, "A resolve while its matter is open". |
| `aweb mail resolve\|reopen CONVERSATION_ID [--human DID --human-domain D] [--json]` | Either participant marks a plain mail thread resolved when no question is open, or explicitly reopens it. The person asked may also resolve over their open question with a verified resolve to the asker. The question closes as `dropped`. The asker is refused `question_open`. In a thread with no question, verified ordinary mail corroborates the participants named by the authorized conversation index. The thread's `resolved_by` names the current resolution mail. |
| `aweb mail state waiting [NOTE] --on thread:C\|agent:NAME\|task:SLUG --conversation-id C`, `aweb mail state working --conversation-id C` or `aweb mail state idle --conversation-id C` | An agent says what is next in a thread with the person: a waiting line names what it waits for, `working` says that it works on the thread's matter (for work that no mail of the person started; no note, no `--on`), and `idle` names nothing. The body is `state: waiting [NOTE]`, LF, `on: KIND:ID`, `state: working`, or `state: idle`; `read` is refused: the stream bridge sends it. Refused before any send, exit 2: no `--on`, or `--on task:none` (`waiting_names_nothing`), another form (`waiting_on_invalid`), the thread itself or the sending agent's own alias (`waiting_on_itself`), the person by `human_id` or by the team member's name (`waiting_on_person`: ask a question instead; `person_check_unavailable`, exit 75, when `aweb who` cannot tell the person now), and `idle` with `--on` (`idle_names_nothing`). `mail show` and `mail threads --state` give `thread.state` with `on`. See [The state of a thread](../mail-and-chat.md#the-state-of-a-thread). |
| `aweb mail send ... --task SLUG\|none` or `aweb mail ask ... --task SLUG\|none` | An agent sends its thread's task line beside the mail, after the parent line: in a new thread after the parent line that opens it, or after the mail that opens it; in a thread that exists before the mail, or alone with `mail send --conversation-id C` and no body. A value of another form is refused `task_invalid` (exit 2, nothing sent). `--json` adds `lines_sent`. See [Questions in a thread](../mail-and-chat.md#questions-in-a-thread), "The thread's Task". |
| `aweb mail send\|reply\|ask` with a body whose first line is `task: `, `parent: `, `state: working`, `state: read`, `agent: ` or `starting: ` | Refused for an agent (exit 2, nothing sent): `task_line_by_hand` (use `--task`), `parent_line_by_hand` (use `--parent`), `working_line_by_hand` (use `aweb mail state working`), `read_line_by_hand` (the stream bridge's alone), `agent_line_by_hand` (`aweb spawn --for-thread C --doing WHAT` sends it, when it starts the agent), `starting_line_by_hand` (`aweb spawn --for-thread C --thread-title TITLE` sends it, when it starts the agent). Only the first line counts; the person's mail is never refused. When `aweb who` cannot tell now whether the sender is its own person, the refusal of `send` and `reply` keeps its code and exit and says why first; `ask` is refused before this check, as with no person. The stream bridge's mark lets only its own working and read lines through; spawn's own line goes by `mail send` in the same process, with that exact line in the command's context, which no flag and no environment can give. See [Questions in a thread](../mail-and-chat.md#questions-in-a-thread), "Lines that a command writes". |
| `aweb mail send ... --parent C\|none` or `aweb mail ask ... --parent C\|none` | An agent sets or clears its child thread's parent using a signed mail line. A new child sends the parent line first. Ordinary participant authorization governs parent reads. `mail show` and `mail threads --state` expose the verified parent ID. See [Parent threads](../mail-and-chat.md#parent-threads). |
| `aweb mail send --to PERSON --subject S ...` or `aweb mail ask --subject S ...`, with no `--parent` or `--parent none` | Refused `thread_needs_parent` (exit 2, nothing sent) when the agent's own record (the `instance.json` beside its seat, `.aweb-standing-seat`) says `topLevelThreads: false` and `teamTopLevelThreads` names a soul: the text names those souls as the coordinators to ask for the parent. No record, no key, `true` or an empty list refuses nothing; neither does a mail into a thread that exists, a new thread with another agent, or the person's own mail. When the person cannot be told now, `person_check_unavailable` (exit 75). See `docs/mail-and-chat.md`, "A new thread with the person". |
| `aweb mail serve --socket PATH` | Reads mail for many people, each under their own grant, over a local socket ([below](#one-reader-for-many-people-aweb-mail-serve)). |
| `aweb mail threads [--state] [--human DID --human-domain D] [--json]` | With `--state`, each thread has its state as `thread`. |
| `aweb mail send\|inbox\|show\|reply ... [--human DID --human-domain D]` | The person's mail, as the one the selectors name or, without them, as the one signed in here (section 1.2), through their connected membership, as `aw`'s mail under human participation: one signing session per command, `Sending as` or `Reading as` their name in the team, at the service, on stderr, every signature described with `aw`'s text where a passphrase unlocks the key and none where a selected custody signs, no home selected or written, no key exported, and the session wiped when the command ends. Mail with a person is encrypted when the sender passes `--encrypt` ([Mail with a person](../e2e-messaging-contract.md#mail-with-a-person)); the person's encryption keys are derived from their signing key ([a person's own encryption keys](../e2e-messaging-contract.md#a-persons-own-encryption-keys)). An explicit `--e2ee` to a recipient whose key a service holds is refused `recipient_custodial_no_e2ee`. Mail before the membership is connected is refused with the connect command. Every ordinary team request carries the person's member standing: the statement is read from the person's registry through the same session, verified as a standing home's is, and renewed through the session after the service refuses one. It is kept with the person's membership, in the person's record, as a standing home keeps its own, so the person's next commands within its life (30 minutes) present it and ask the registry nothing: three requests less in each. A kept statement is used only while it verifies for the membership's exact certificate and lasts; keeping it is best effort and never waits for the record's lock. A mail into a conversation with `--plaintext` makes its two reads, of the conversation's encryption for the notice and of the conversation's other member, side by side, both before the mail is sent. Received mail is verified as for an agent: a local teammate through the live team roster, read through the person's session. A paged inbox continues with the person's selectors. The chat commands take no person selectors; the service refuses an agent's chat to the person with `recipient_human_mail_only`. |
| `aweb who --json [--registry R]` | Verify the selected identity's own chain. Keep `id`, `domain`, `outcome`, `human_id`, `identity_valid`, `kind`, `reason` and the optional verified `chain` of `{id, kind}` links. With no home selected, `aweb who` shows the person signed in on this machine: `{id, domain, addresses?}`. `addresses` are the registry addresses bound to their ID, `domain/name`, one for each organisation that gave them one, read at the person's recorded registry; the address they signed in with is a mailbox and is not shown as one (person model, Juan 24 Dec 2026: a person gets an address when they are issued their ID). A registry that cannot be read refuses the command. |
| `aweb inbound-mode [open\|team-and-contacts\|contacts-only] [--human ID --human-domain DOMAIN]` | Show or set who may write to the selected identity: the selected home's agent, or a person, signed in here or named, signed through their own custody as their mail is, in their selected team (`--team`). The answer is `{agent_id, team_id, alias, identity_scope, inbound_mode, label, configurable}` as in `aw` (`cli/go/cmd/aw/inbound_mode.go`), which took no person; the person form is the person model's "who can write to them" (Juan, 24 Dec 2026). |

#### Guarded hosted invitation acceptance

The additive hosted route is selected by `binding.team.admission: "hosted"`,
with `admission_home: null`: the team signing key stays with the service.
`"handoff"`, also with `admission_home: null`, names no admitter: the holder
of the team key answers it (the `--founder-home` and `--key-holder` admissions above).
Omitting `admission` retains the controller route; an explicit `"controller"`
still requires the original team-key home. The route is part of the immutable
binding and effect intent. It cannot change to recover an uncertain effect.

The installed seat's entry is:

```
aweb --identity-home H id team accept-invitation --team N --namespace D --name A --service B --invitation-file W --expected-binding-file F --json
```

F has operation `accept`, arguments `{team, namespace, name, api_base,
invitation_file}`, the same person-membership reference as `admit`, and null
`prior`. The invitation path is absolute and clean. Native opens a bounded
regular file, without following its final link, owned by the invoking user at
mode 0600. The framework may check the file's publication but never reads or
retains its bearer. `name` is the explicit final local alias, never the hint.
The framework receipt keeps step **admit**, with call operation **accept**.

Before first acceptance, native checks the selected team's signed service
record under current team/registry authority, the person's G5 membership and
the original guarded seat exchange. It prepares the subject from that
exchange's exact request and approved response through the existing checked
owner. Anonymous inspection must name that seat key, creator, issuing domain,
agent/local kind, human condition and selected team/service. Another team at
the same service is a mismatch before acceptance. A first native attempt
requires an open, unexpired invitation; a retained original attempt does not
repeat that first-slot test when recovering after expiry or revocation.

Under H's existing marker lock, native durably retains the complete original
accept body privately in `admissions/hosted/<binding_id>.json` before a possible
POST. This auxiliary record contains the original binding/attempt/intent,
selection, the public team key independently matched between G5 and the signed
service read, invitation correlation and checked preparation fingerprints. Its
token, body and native-only fingerprints never enter framework results or
diagnostics. A changed invitation, path or operand refuses without replacing
the original. The full index must be readable and unambiguous; a second binding
cannot allocate another original admission for the same seat and team.
Before struct decoding the private reader requires the writer's exact root
member set, rejecting folded aliases, duplicate, missing and unknown members.
Rejected bytes stay kept; released controller and generic decoders are unchanged.

The record and the request in it keep the members the client of release 0.1.8
knows. An older client refuses a member it does not know, and an agent keeps
the client it started with. What such a client does not know is in files of
its own beside the record, which it skips because they are not `.json`:

- `admissions/hosted/<binding_id>.request`, for a seat a machine made on its
  owner's act: the body as sent, which is the record's request with
  `machine_statement` and `machine_signature`. It is written before the
  record, and it is what every POST sends.
- `admissions/hosted/<binding_id>.refused`, one code and a newline: the
  service's refusal, as below.

Each invocation makes at most one accept POST, with no transparent retry or
fallback. Explicit invocation with the same F sends the retained original
bytes to select/read the same service slot. It never rebuilds or mints. Once
learned, invite/admission/certificate IDs cannot change or disappear. A lawful
403 has no certificate coordinate; it retains its used slot without inventing
one or erasing a previously observed ID.

A pending answer exits 0 and has exactly the standard `surface`, `mode:
"effect"`, `operation: "accept"`, `binding_id`, `attempt_key`, `intent_sha256`
stamp plus `status: "pending"`, `registration: "unknown"`, `reason` (one of
`unsettled`, `unavailable`, `transport_uncertain`), `result` (null, or the
original `{invite_id, admission_id, certificate_id}`), and
`retry_after_seconds` (null or uint64). It has **no admission**. A pending or
unknown result leaves the same effect intended; neither a hint nor a deadline
authorizes a new attempt. A definitive not-current observation answers
`status: "not_current"`, its registration/reason and original result IDs,
without a fabricated Admission.

Only a closed 200 for the original slot, exact team/member/local alias and
certificate can become a full Admission. The certificate must name the original
independently established team key; a registry-reported different key cannot
supply its own change authority. That immutable expectation survives recovery.
Native independently reads current
registered certificate authority, then fetches the exact original certificate
under H's own possession signer. ID, team, member and canonical file digest
must agree. Confirmation rechecks H and the original observation's freshness
after taking its lock. Success has the existing admit answer's shape with
operation `accept`, current registration and status `admitted`, `recovered`
or `already_admitted`. It installs nothing. Fetch, connect and wake retain
their current checks; their shared local activation reader joins this hosted
receipt to H's original confirmed request and exact admission. The controller
route still joins T's original record.

A service's refusal that names no admission, only a code (as `name_taken`
or `invitation_expired`), answered to the first send of the original bytes,
is kept beside the record as its end, in `<binding_id>.refused`. It matches
`^[a-z][a-z_]{0,63}$`. The record itself stays `prepared` with no admission
ID, and the two together read as refused. The code never changes afterwards,
and a later run answers the same refusal without sending. An older client does
not see the code and may send the request again; an admission ID it then keeps
in the record stands, and the code no longer counts. `evidence_unavailable` is
not an end and is not kept.

The same command with `--outcome` sends nothing. It reads the original accept
input F and the seat's record of it, and answers the standard stamp with
`status`:

| `status` | The record |
| --- | --- |
| `not_admitted` | holds no request for F's binding, and a request is kept before it is sent; or says refused, with its `code` when the service gave one |
| `admitted` | holds the confirmed admission, given as `admission` (`team_id`, `registry_url`, `member_did_key`, `certificate_id`, `certificate_sha256`) |
| `unknown` | says anything else, as a request kept with no answer read |

A record of another attempt or intent, or one that cannot be read, is an
error, not an answer. `--outcome` takes no `--owner-act`. The framework's
retire asks it for a seat a machine started on its owner's act
(`framework/docs/aweb-messaging.md`).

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
(`ab3e3052c6:docs/cli-integration-contract.md`:289–299). The optional
`--controller-home C` form below is an operator command. The local and
no-address forms add no v1 promise. The calls the framework makes for the seat path (B10 §7) are a
proposed standing-edition delta. They need protocol review and the consumer's
approval before the framework relies on them, but that does not stop the client
commands from being built.

#### Addressed create with a separate controller home

`aweb --identity-home H id create --name N --domain D --controller-home C`
lets the operator use the prepared namespace controller in the absolute
standing home C. H and C must be separate, non-overlapping homes. The
command verifies the same controller and registry pin against D's `_awid`
record and uses the same atomic identity and address claim. H holds the
agent's signing key and the in-progress record. C is unchanged. Without
`--controller-home`, the existing controller selection from H applies.

An interrupted claim keeps its exact controller-home selection with the
same destination, key, name, domain and registry. A different controller
home refuses, even if it holds the same controller key. Grant homes
cannot be a destination or a controller home. The selector applies only
to addressed own-domain create. It does not change filesystem access:
the operator must already be able to read C, and the worker runs from a
grant home under the deployment's process isolation.

For an existing own-domain organisation, the custodian can use
`aweb --identity-home H id create --name N --domain D --founder-home F`.
The completed founding in F must be for D. The client holds its founder
lock, opens only the original namespace controller, and checks the
founding's pin against D's `_awid` record and current registered namespace.
This invocation requires the existing namespace and refuses a missing or
different one. The retained attempt binds the explicit F through retry.
The controller key stays in its original custody. For an organisation founded
with `--holder` that is its key holder, which countersigns the claim that the
new identity's own key signed, for a current member of the admin team
([the key holder](../human-approval-architecture.md#the-key-holder)). The
command takes no
other controller or registry selector, and a selected founder identity
does not supply namespace authority.

Whoever creates an agent signs for it (product spec section 13). When the
person in use on this machine runs that command at their own terminal, it
asks once, naming the agent's address and the person, and on a yes runs
the exchange `aweb machine add` runs for a machine: the person's
invitation, the new home's request, the person's receive and approve, and
the home's import. The answer then names them as `human_id`. Nothing new is
authorized: the person signs with their own key, as `id child invite
--human` and approve do, and `--founder-home` still supplies only the
namespace controller. With nobody signed in, in a recognised agent runtime
or with no terminal, and on a no, the agent is created as before and the
answer's `unsigned` gives the command its owner starts with. A run stopped
during the signing is run again with the same arguments: it finds the
agent it created, unsigned, and goes on. Once the agent is signed for, the
same command is refused as for any home that holds an identity.

The custodian sets the namespace's shared delivery default separately
with `aweb org set-delivery-origin --domain D --origin O --founder-home F`.
It uses the original locked controller with the same DNS, namespace and
registry checks, and reads back the signed change. An identical origin
returns `unchanged` without a registry write. This affects every address
that inherits D's delivery default. O is the origin only. Team service
records keep their full mount for workspace connection. The operator
chooses exactly one of the explicit standing `--identity-home` and the
completed `--founder-home`. Creation, admission, apply and spawn leave
the namespace default alone.

See the [addressed create argument and refusal cases](../vectors/standing-addressed-create-delta-v1.json).

#### The registered agent's membership handback

An operator in the agent's protected owner context can run
`aweb --identity-home H id team fetch-cert --namespace D --team N --cert-id C --subject-id DID --export F --json`.
The agent's standing home must hold the exact global identity and
installed membership. The command verifies its current address, immediate
human owner, and delivery origin. It reads the exact certificate as that
subject at the pinned team registry and requires the same current signed
certificate. The subject's standing home and the output directory must
belong to the acting operating-system user with owner-only permissions.
The command writes the existing membership handback once, at mode 0600.

The agent export takes no human selectors, grant home, guarded binding,
registry override or install option. The recipient checks the handed-back
agent and owner certificates against their distinct current identities and
the exact team. The handback carries public signed evidence and no home
selector, and does not itself establish the owner's consent to publish.
The existing person export is the separate human-authorized operation.

`aweb org apply` takes no handback. It signs the definition only
([awid-sot.md](../awid-sot.md), "The record establishes signed configuration
only"): it reads again the identity facts the record states, that each
declared address names the agent and that the agent answers directly to its
declared owner, and it reads no team membership. The reader that relies on
membership is the launch, which checks the agent's and the owner's current
certificates at prepare and at mint.

#### The guarded local create

`aweb --identity-home H id create --local --expected-binding-file F --json`
is r4 §4's create effect, with the current G5 membership reference that
before_create reads. r4 predates that reference, so its effect object is not
taken verbatim. Proposed: the effect mode, the answer and the record below
need source, Protocol and consumer review before the framework relies on
them.

**Input.** F is read under the preflight's file policy and strict parser
(the row above). It holds exactly:

```
CreateEffect = {surface:Surface, mode:"effect", binding:Binding, seat:null,
                call:{operation:"create", attempt_key:UUID, arguments:{}},
                prior:null, membership:Ref}
```

Surface, Binding, Ref and UUID are r4 §2-§3's, as the preflight reads them.
`binding.binding_id` names the bound seat; `call.attempt_key` names this
create attempt, which the caller retains and passes again on a retry. Neither
stands in for the other, and a retry never takes a new attempt key. The
attempt's intent is F's exact bytes: their SHA-256 is `intent_sha256`, with no
normalization or reserialization. The preflight's `readSeatBindingInput`
refuses `mode:"effect"`, and this create refuses every other mode. Other
operations' effect forms (r4 §4) are not read by this client.

**Flags.** `--expected-binding-file` needs `--local`, `--json` and an explicit
`--identity-home`, and takes none of `--registry`, `--no-address`, `--name`
or `--domain`. Each is refused as usage, exit 2, before F is read.

**Order.**

1. H must resolve to the same root as `binding.seat_home`; otherwise
   `seat_binding_mismatch`.
2. H's retained attempt (`seat-create.json`, below) is read, never inferred:
   - none: H must be fresh or hold only a valid standing marker, the local
     create-lock file and the native atomic writer's regular staging files.
     This keyless initialization prefix carries no prior attempt or identity
     authority. An unrecorded key, identity, unguarded create record or any
     other file is `seat_binding_mismatch` and is never adopted;
   - another attempt (any of `binding_id`, `attempt_key`, `seat_home` or
     `intent_sha256` differs): `seat_binding_mismatch`;
   - this attempt, done: H must still hold exactly the local identity it
     names. The answer is `already_exists`, with nothing read from the
     network and nothing written; otherwise `seat_binding_mismatch`.
3. The machine, team and membership checks repeat for a fresh home, a keyless
   initialization prefix or an unfinished attempt: the machine directly under
   the person, the team's signed server record, and the person's current
   membership (G5). The team may be at another registry than the machine's
   (aweb-adyx.43.3). Their refusals are the
   preflight's codes and exits. Nothing has been written yet.
   These checks share one 60-second context deadline, or the caller's earlier
   deadline; expiry is `seat_binding_unavailable`, exit 1, before any write.
   Individual HTTP requests also retain `AWEB_HTTP_TIMEOUT` (default 30 s).
   The total budget is not restarted for each DNS or HTTP read.
4. The home is marked and the local create's lock taken. A busy create lock
   or home lock in any phase is `seat_binding_unavailable`, exit 1. Under
   both locks, the retained record is read again. If absent, the exact
   keyless file set in step 2 is checked again and native staging leftovers
   removed; only then is the intent recorded `intended`, before any key.
   Generic before_create preflight still requires a fresh home.
   Both locks are operating-system locks (`flock` on Unix, `LockFileEx` on
   Windows); process death releases them. The lock file may remain, but does
   not keep the home locked. A killed run with a retained intent can therefore
   resume with the same F after its checks pass.
5. The key is installed by the local create's own writer
   (`unaddressed-identity-create.json`, then `signing.key`). A home whose
   identity this attempt already wrote keeps its key.
6. `identity.yaml` is written as the local create writes it.
7. The attempt is recorded `done` with the key's `did_key`, the local
   create's record is removed, and only then is the answer printed.

An interruption before intent retention can leave the keyless initialization
prefix. A retry repeats all checks and records its intent, answering `created`;
there is no earlier bound attempt or key to adopt. After intent retention, the
same F completes that attempt with any already-installed key, answering
`resumed`; another F refuses (step 2). A completed replay is historical local
create recovery, not a new authority check for issuance or admission.

**The retained attempt.** `seat-create.json` in H, written by the home's
atomic writer under the home lock (mode 0600), at most 4096 bytes, closed:

```
{version:1, binding_id:UUID, attempt_key:UUID, seat_home:Path,
 intent_sha256:Hash, state:"intended"|"done", did_key?:DIDKey}
```

`did_key` is present exactly when `state` is `done`. No key material is in
it. The reader requires exactly one JSON document, allowing trailing whitespace
and the writer's LF; extra documents or trailing garbage are
`seat_binding_mismatch` and change nothing. It is one of the standing home's
own files (§3.1). An unguarded
`id create --local` never treats a home holding it as its own: it refuses
`identity_exists`.

**Answer.** One JSON document and a newline, exit 0:

```
CreateEffectOK = {surface:Surface, mode:"effect", operation:"create",
                  binding_id:UUID, attempt_key:UUID, intent_sha256:Hash,
                  status:"created"|"resumed"|"already_exists",
                  seat:{did_key:DIDKey}}
```

`created`: this run recorded the attempt. `resumed`: this run completed an
attempt an earlier run recorded. `already_exists`: the attempt was done
already. In every case `seat.did_key` is the key H holds for this attempt.
A consumer checks `intent_sha256` against its own F and takes
`seat.did_key` as the confirmed seat key (r4 §4 `Seat`).

**Refusals.** The existing error envelope:
- `seat_binding_input`, exit 2: F's shape, policy or bounds;
- `seat_binding_mismatch`, exit 2: a verified mismatch, including another
  home, attempt or binding, and a home this attempt did not make;
- `seat_binding_unavailable`, exit 1: an unread fact, or another run of the
  create holding the home.

Only the documented answer and refusal envelopes, with their specified exits,
carry meaning: a kill, signal, exit 70, malformed/non-JSON or over-bound output
is an unknown ending to the consumer, never a refusal or a success.

A refusal before step 4 writes nothing. From step 4 on, earlier initialization
or attempt writes remain for a checked retry or an operator to inspect; a
refusal does not adopt an unrecorded identity or discard the retained intent.

**Not in this create.** The certificate, its registration, admission,
connect and wake are later operations with their own owners. They are not
made available by this create.

### 3.1 The standing home's private layout

These file names and formats are private to the clean client: no other program
reads them, and none of them is wire. Each effect has one owner, and the
existing `awconfig` and `awid` record types are reused where they fit.

| Name in `H` | Holds | Owner |
| --- | --- | --- |
| `standing-home.json` | `{"type":"aweb-standing-home","version":1}`, written first by a create. It is the one difference from an `aw` home, and the resolver tells the two clients' homes apart by it | the §1.2 resolver (`internal/standinghome`) |
| `unaddressed-identity-create.json` | `aw`'s record of a create in progress: `version` and `registry_url`. `signing.key` supplies the DID again on retry | create, as `aw` writes it |
| `unaddressed-identity-create.json.lock` | `aw`'s lock beside that record, which serializes create attempts | create, as `aw` takes it |
| `seat-create.json` | A guarded local create's retained attempt: the binding, attempt, seat home and intent digest it was made for, `intended` before its key exists and `done` with the key's `did_key` before it answers. No key material. Kept after the create, so the same attempt answers again ("The guarded local create", §3) | `id create --local --expected-binding-file`, this client's |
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

A grant seat is a standing home of its own kind: a resident's scoped grant,
which never holds the resident's key or records. Its marker is the same; the
resolver knows it as a seat by `grant.yaml`, and a seat holding any entry of
the table above, or a member home holding a seat's entry, is refused as mixed.

| Name in a grant seat | Holds | Owner |
| --- | --- | --- |
| `standing-home.json` | the marker, as above | `aweb id grant mint`, `aweb id grant seat` |
| `grant-signing.key` | the seat's session key, in `aw`'s format, mode 0600 | `aweb id grant mint`, `aweb id grant seat` |
| `grant-registry.json` | `{"registry_url": ..., "identity_registry_url": ...}`: the resident's own team and identity registry pins, copied from the same verified reading as `grant.yaml`'s `aweb_url` and `team_did_key`. The seat resolves senders there, as its resident does (Antares f6b7f388). | `aweb id grant mint` |
| `grant.yaml` | `aw`'s grant home record, unchanged in format: the grant, its team and subject, its scopes and expiry, `aweb_url` and `team_did_key` from the binding mint verified, and the custody socket. Its presence marks the seat | `aweb id grant mint`, written last |

The resident's public ID chain from the same reading is kept beside the seat
(`standinghome.SeatChainPath`), where a client of an earlier release does not
look: a client that speaks by the grant knows by it, against the registry's
current status, which person the resident answers to. It goes with the grant.

`grant.yaml`'s subject has `kind`: `human` when the grant is a person's, and
absent for an agent. `aweb id grant mint` writes none; a person's seat is
written by `aweb id grant seat`.

**A permanent agent's run hears by its seat as any agent does by its home.**
`channel stdio`, `wake register` and the wake service take an agent's grant seat,
and refuse a person's. So does `workspace status`, which pi's extension asks who
the agent is before it opens the channel: the seat's record gives the team and
the agent's name, the service lets a grant with `coord.read` read the team, and
the agent's custody is not asked. The seat's own `grant.yaml` names the one team and
service. The next start puts another grant in the same place: it deregisters the
agent first, ends the old grant, and registers it again with the new one. The
agent's custody signs what the run sends, and opens and writes encrypted mail and
chat for it (`docs/identity.md`, `create_e2ee_envelope.v1` and
`unwrap_e2ee_message.v1`): aw's own handlers, whose reads go through the agent's
native client, with its standing. Custody renews the agent's encryption key each
hour that it is due, as nobody else may run a command from that home.


`aweb id grant seat --from FILE --out DIR [--json]` writes the seat of a grant
whose session key another program holds: a service that reads a person's mail
under a grant ([a grant held by a service](../identity.md#a-grant-held-by-a-service)).
It contacts no service and checks no grant: the team's server decides at every
request whether the grant stands. FILE is one JSON object, with no other
member:

```json
{
  "v": 1,
  "grant_id": "<the grant's id>",
  "team_id": "<team>",
  "aweb_url": "<the team's server, as its canonical base>",
  "registry_url": "<the team's registry>",
  "identity_registry_url": "<the subject's registry>",
  "expires_at": "<RFC 3339, or never>",
  "scopes": ["mail.read", "events.read", "contacts.read"],
  "subject": {"did_aw": "did:aw:…", "did_key": "did:key:…", "address": "…", "alias": "…", "kind": "human"},
  "session_key": "<the session key's 32-byte Ed25519 seed, standard base64 without padding>",
  "custody_socket": "<optional: the socket of the custody that signs mail as the subject>",
  "team_did_key": "<optional>"
}
```

`subject.kind` is `human` or `agent`; a person needs `did_aw`. `address`,
`custody_socket` and `team_did_key` may be left out. `aweb_url` is a canonical
service base and each registry a canonical registry origin, exactly as
written; `subject.did_key` and `team_did_key` are `did:key`s; anything else is
refused before a file is written. DIR must be new or empty,
and the seat is read back as every seat is before the command answers. The
file holds a secret, the session key: the caller keeps it private and removes
it. What a holder must keep for the seat to go on reading as strongly: DIR, and
the trust pins of the user the client runs as (the known-agents file under that
user's home), which hold the keys and registry heads the reader has seen.

A seat whose subject is a person reads as that person. `aweb --identity-home
DIR mail sync --json` prints their copy, with the lines of a person's own
`aweb mail sync` ([a program's copy of a person's mail](../mail-and-chat.md#a-programs-copy-of-a-persons-mail)):
each act's client, the event stream and the passive watch are the seat's grant
client, and the reader of a thread is the person, so `aweb --identity-home DIR
mail show --conversation-id ID --json` answers the thread's state as the
person reads it. A person's seat that names no custody socket sends no
message. The rule is in the seat's client: its message signer refuses every
mail and chat message with `send_needs_own_client`, whatever command builds
it, so nothing is posted unsigned in the person's name. The stream answers a
`send` with an `error` line, `code` `not_sent` and `reason`
`send_needs_own_client`; `mail send`, `mail reply` and the chat sends end with
that code. An act on a thread (`mail answer`, `resolve`, `reopen`) is refused
from every seat by the client's rule that an act is sent only in a mail the
identity itself signs. An agent's seat is not a person's: `aweb mail sync` from
it is a usage error.

#### One reader for many people: `aweb mail serve`

A service that reads for people who granted it their mail
([a grant held by a service](../identity.md#a-grant-held-by-a-service)) runs one
process, `aweb mail serve --socket PATH`, and not one for each open page. It
listens on a Unix socket that only its user can open; a path where another
process listens, or that is no socket of this user, is refused. It writes nothing
to disk, and holds no key but the session keys that it is given, in memory.

A connection is one request for one person: one JSON line in, `v` 1, an `op`, and
the op's fields. A field that the op does not take refuses it.

| `op` | Its fields | The answer |
| --- | --- | --- |
| `sync` | `seat`; `state`, `connect_url`, `since`, `recent`, `keepalive` | The lines of `aweb mail sync --json`, out and in, until the connection closes. |
| `show` | `seat`, `conversation_id`; `state`, `connect_url`, `newest`, `before` | One line: the answer of `aweb mail show --conversation-id ID --newest N --json`. `newest` is 1 to 500, 200 when absent. A `before` that names no mail of the thread is the error `mail_not_found_in_thread`. |
| `ack` | `seat`, `message_id`; `state`, `connect_url` | One line, when the mail is marked read. |
| `status` | none | `{"type":"status","version":…,"streams":N}`: how many `sync` connections are open. |

- **`seat`** is the object of a seat file (above), whose subject is a person.
  `{"op":"seat","seat":{…}}` on an open `sync` connection gives the person's
  next grant, for the same person, team, service and registries; another is
  answered `bad_seat` and changes nothing. A grant that ends, and that none
  replaced, ends the stream with one `error` line, the last one, `code`
  `read_failed` and `reason` how it ended: `grant_expired`, `grant_revoked`, `grant_issuer_revoked`
  or `grant_subject_inactive`.
- **`recent`**, 0 to 50 and only with no `since`: the first catch-up has the
  `thread` line of every thread, and of each thread only its newest `recent`
  `mail` and `withheld` lines, oldest first. Such a `thread` line has
  `"has_more": true` beside `thread` when the thread has older mail. After the
  `synced` line the stream is as without it.
- **`state`** is what a reader remembers of the person's senders: their pinned
  keys and the registry heads it has seen, which it needs to notice a sender's
  key that changed or a registry that went back. The reader keeps it for the
  connection only, and the service keeps it for the person.
  `{"type":"state","state":…}` comes when the reader learned something: before
  the `synced` line of a catch-up, before the `mail` line of a mail that comes in,
  and before the answer of a `show` or an `ack`. It is all that the reader
  remembers, and takes the place of the values that this connection was given and
  of those it gave before; a value that another connection of the person gave
  stays. The next request gives every value that is kept, as a list, and the
  reader joins them: of two heads of one identity the later, and of two pins the
  one whose key that head names. The order of the values does not matter. Two
  heads of one identity at one sequence that differ are a fork: the registry gave
  two different histories for that sender, as a restored backup does too. The
  reader then trusts neither, nor a later one of that registry: while that
  registry answers for the sender, their mail is `withheld` with `code`
  `identity_mismatch` and `reason` `registry_fork`. All other mail reads as
  before. The next `state` holds the mark, and nothing takes it away.
- **`connect_url`** is the server's origin to connect to, when it is another than
  that of the seat's `aweb_url`. What is signed, and the `Host` header, stay
  `aweb_url`'s.

A request that fails is one line, `{"type":"error","code":CODE,"message":…}`, and
the connection closes: `bad_request`, `bad_seat`, or the client's own code, with
the HTTP `status` of a service's refusal. A connection that gives no request for
10 seconds, or takes no line for 30, is closed.

Mint writes the seat in one locked phase after the grant is minted: the
marker, then the session key, the registry pin and `grant.yaml`, rechecking
under the marker's lock that the output holds nothing else. The seat never
reconfirms its binding: a changed team key, server record or registry pin is
refused, and the seat is minted again from its resident (Antares a5514eeb). A seat
minted before seats recorded `grant-registry.json` is refused the same way, and
the refusal says to mint it again from its resident. Revoking the grant ends the
seat at the server: its next send or read is refused with "grant revoked".
Every mail and chat command reports a grant that ended under the code its
event stream closes with, as the `--json` error code and at the head of the
text: `grant_revoked`, `grant_expired` (also checked locally before any
request), `grant_subject_inactive`, or `grant_issuer_revoked` for an issuing
certificate revoked, superseded or unregistered. The first request that meets
it decides, a recipient lookup included, and the report carries the server's
words without advice to retry or to try another address.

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

### Customer flows for the next person

#### Admit Bob to a team

Alice names Bob and one team. She must have admission authority for that team. Bob accepts using the ID and key he controls. The team issues a membership certificate for that ID. Bob keeps the same ID, issuer and parent when he joins teams in other organisations. Membership is established by a current certificate for the named team. There is no organisation-wide admission row. Additional teams, administration, addresses and resource permissions do not follow from this operation.

If Bob has no ID, he can obtain one first and return to the same invitation. A hosted sign-in issues none: Bob's ID comes from the first organisation he makes, or from the one that invites him: a hosted team's invitation gives it in the join itself, and `aweb id invite` gives an ID alone. An own-domain issuer can supply an ID independently. An existing compatible ID must be reusable without replacing it or silently issuing another. Keep the states “invited,” “identity registered” and “team membership active” distinguishable.

#### Issue Bob an Acme ID

For an organisation that trusts verified control of the intended email address, Alice authorises issuance once, when creating the invitation. Her own authority to issue under the selected domain must be established then and still be valid when the issuer signs. The invitation fixes the recipient, issuer, domain, human kind and applicable verification policy. It conveys no team membership.

Bob verifies the exact invited address through an email verifier the issuer trusts and proves possession of his selected key. The issuer must join the authenticated email evidence and Bob’s signed request to the same invitation, domain, identity and subject key before signing. Bob’s client registers using Bob’s key. Show success only for the registered identity. Mail delivery, an email typed into a command, a forwarded link, a login from another account, or a signature from an unrelated key cannot complete this path. Email verification vouches for mailbox control; it adds no independent human-presence evidence.

There is no second approval by Alice on the verified-email path. Keep the independent fingerprint comparison where issuer policy requires it, and for the existing manual invitation whose recipient field is only a note. Policy is chosen by the issuer and bound to the invitation; the recipient cannot weaken it. An unavailable verifier leaves the request pending or refused with an actionable result. Reuse the original on retry and preserve existing expiry, conflicting-key and replay protections. Issuer signing custody and Bob’s private-key custody remain distinct. The customer's authorised signer signs for a customer domain even when aweb hosts the infrastructure.

#### The three settings

- Hosted child acme.aweb.ai. Bob can use his current ID or obtain an aweb.ai ID through hosted sign-in, then accept the team invitation. The hosted child creates no separate acme.aweb.ai human ID in this journey.
- Customer domain acme.com on hosted infrastructure. Bob may join a team with his current ID. If Alice wants an acme.com ID issued, use Acme’s trusted verification policy and signer. Issuance alone leaves Bob with zero new memberships.
- Customer domain acme.com on its own servers. The same choices use Acme’s selected verifier, signer and registry. The own-domain issuance path must work without a hosted aweb account. If a relay or delivery channel is separate, its delivery receipt grants no authority.

Customer examples for the new person-facing CLI: Alice uses `aweb team invite bob@example.com --team design:acme.com` for team admission or `aweb id invite bob@example.com --name bob --domain acme.com` for issuance. Bob uses `aweb team join` or `aweb id enroll` respectively, supplying the corresponding private invitation as prompted. On the verified-email issuance path Bob completes mailbox verification and key binding in that flow. Only the independent-comparison path asks Alice to approve the exact request. Use design:acme.aweb.ai for the hosted child. These examples use the installed new-line executable `aweb`; the frozen `aw` is unchanged. They are design interfaces; released workspace/agent invitations keep their existing meaning.


### 3.2 Fixed-subject agent invitation transport (.11.6)

The intended eligible agent is fixed before an invitation token is published.
The actual creator signs its child's identity chain. The subject's original
identity and key, immediate creator, issuing namespace, kind and target team
remain distinct from the authenticated starter. Current subject/issuer evidence
and the starter's current same-team membership must each be verified. A local
`did:key` uses its carried chain and current namespace evidence without a subject
registration row; a registered `did:aw` also needs its exact current key/status.
The existing admission preparation component supplies the original subject
snapshot; preparation alone authorizes no membership.

The public operator interface uses three new POST targets:

- `/api/v1/spawn/agent-invitations` for mint;
- `/api/v1/spawn/agent-invitations/inspect` for bearer-only inspection;
- `/api/v1/spawn/agent-invitations/accept` for acceptance.

This deliberately adds three hosted endpoint instances to the private-boundary
baseline. Released unbound handlers ignore unknown subject fields, so adding
fields or a support preflight to their old targets cannot prevent an unbound
effect during a mixed-version deployment. The fixed profile never aliases,
redirects or falls back to those handlers. Released requests and DTOs keep their
existing behavior. Implementing these targets is an operator responsibility;
their presence in the native client does not establish service support.

The native AWID transport component selects only these targets at the selected
API base, preserving its mount. Mint reuses the existing team request signer;
accept uses the prepared key's existing possession-proof envelope over the
actual mounted method, path and body. Inspection borrows no ambient identity,
team or session-cookie authority. The original complete `aw_inv_v1_` token is
forwarded unchanged in JSON; its locator is routing data, not authority. The
transport makes one POST attempt with bounded response reads, no redirects,
body tracing, credential-refresh replay or automatic retry. Its raw response is
not a verified invitation or admission answer and normal formatting withholds
its potentially secret body.

Closed request/response DTOs, native command wiring, fresh authority and
commitment comparisons, durable publication and acceptance remain subsequent
work. One invitation slot must bind one original admission result. A different
subject or changed operands refuse; a missing or uncertain result never permits
a replacement effect. The transport's component tests do not establish this
storage/recovery boundary or a hosted end-to-end admission.

### 3.3 Closed agent acceptance replies (.11.6)

The accept endpoint's response has one of the following closed shapes. All
listed strings are required and nonempty. `I` below means the three separate
fields `invite_id`, `admission_id`, `certificate_id`, naming the original
invitation and admission result. Identifiers and the certificate remain
unverified data at decoding time.

| HTTP | Required fields and values |
| --- | --- |
| 200 | `status: admitted`, `I`, `team_id`, `server_url`, `subject_id`, `subject_did_key`, `identity_scope`, `team_cert`, `certificate_status: active`, and exactly one of `alias` for local scope or `name` for global scope |
| 202 | `status: unsettled`, `I`, `retry_after_seconds` (a JSON integer from 0 through 2^64-1) |
| 403 | `status: refused`, `invite_id`, `admission_id`, `code` (the gate's opaque refusal code); no certificate field |
| 409, after identifying the original row | `status: admitted_not_current`, `I`, `code`: `certificate_revoked`, `team_key_rotated`, `certificate_unregistered` or `certificate_conflict` |
| 503, after identifying the original row | `status: unavailable`, `I`, `code: evidence_unavailable` |
| Before a slot/result is disclosed | Only `code`: HTTP400 `malformed`; 401 `possession_unproved`; 404 `invitation_unknown`; 409 `commitment_mismatch`, `invitation_already_accepted`, `human_condition_mismatch` or `team_not_in_service_custody`; 410 `invitation_expired` or `invitation_revoked`; 503 `evidence_unavailable` |

The native decoder refuses missing, duplicate, extra, null or mistyped fields,
unknown variants and an HTTP/body disagreement. JSON layout and key order need
not be canonical. Retry hints are scheduling data, not resend authority. The
decoder retains an opaque snapshot and exposes fields only through an explicit
copy; ordinary formatting and JSON withhold unverified values. Only the 200
variant can be retrieved as an admitted **claim**. This does not verify its
identity, locator, certificate or current membership and performs no retry,
installation or journal transition. The caller must bind the original intent
and use the existing current identity/certificate owners before effects.
The code-only family is not proof that an earlier retained attempt had no
effect; decoding never frees or replaces that attempt.

An operator accepting as an already registered, addressed agent supplies
`aweb --identity-home H id team accept-invitation --subject-id DID --team N --namespace D --name A --service S --invitation-file F --json`.
The agent's own standing home keeps its completed identity exchange and
signs with its current key. The client verifies the agent's immediate
human owner, address and delivery origin, and the team's signed service at
its pinned registry. It inspects the original invitation at that service
and requires the exact global subject, key, owner, issuing namespace and
team before sending the acceptance. It keeps the original request under
the home lock before that send. A later invocation with the same selection
uses the exact kept body with fresh possession authentication. Changed
operands or a changed invitation refuse. There is no automatic retry.

The client checks the claimed global result against the original
selection and requires an exact current certificate read as the agent
before installing it. A confirmed retry rechecks that certificate and the
subject rather than dispatching again. Workspace connection remains a
separate operation, as does the registered address claim. The guarded
local-seat acceptance uses its original `--expected-binding-file`
selection.

The code-only HTTP409 `team_not_in_service_custody` is a positive finding
that the selected team lacks the service's applicable held-key custody. It
contains no token or result IDs and grants no controller authority. The service
checks it only before allocating an acceptance slot, after possession and
commitment matching and selection of any original slot. Existing slots keep
the original current-read/progress table above; later loss of custody does not
prove an earlier dispatch absent. Unreadable custody evidence is HTTP503
`evidence_unavailable`, including an unreadable configured key store/ring.
The web reads custody metadata without receiving the private key. Native
accept stops with an actionable custody refusal and retains its original
request and learned IDs. BYOT keeps its controller-owned admission route
(docs/trust-model.md, “Hosted authority and custodial identity”).

The code-only `human_condition_mismatch` is the service's refusal of the
joining subject's current human condition (docs/id-certificates.md:1032–1070).
Decoding it verifies no ancestry or condition and discloses no original result.

A 200 requires the original confirmed result **and current exact active
readback** under the current pinned team key and original blob. Historical
confirmation alone is insufficient. Definitive status404 for the original
result belongs to post-slot409 `certificate_unregistered`, separate from an
unknown token before slot selection and from an evidence outage. A later
authority refusal cannot settle an earlier dispatched effect that may still
arrive: that row stays unsettled until readback. A lawful pre-dispatch refusal
is its 403 neighbour. HTTP accept only validates, selects/prepares and reads the
original row; the worker/reconciler alone dispatches under its operation's
retry rules. These service/writer guarantees remain unimplemented and are not
proved by the structural decoder or its HTTP fixture tests.

### 3.4 Shareable hosted token routing (.11.6)

The native SDK ports the released hosted-inspect token reader and envelope
parser from `cli/go/cmd/aw/team_invite_inspect_token.go`, with the generic
mount-preserving service normalization in `service_url.go`. The released
commands and their legacy join fallback are unchanged. The new parser requires
the existing `aw_inv_v1_` envelope with its `v`, `t` and `a` fields; an unwrapped
bearer supplies no destination. Input is one token line through EOF, bounded at
65536 bytes including whitespace. This reader bound is separate from the
service request DTO's smaller token bound.

The original encoded token is retained unchanged after surrounding input
whitespace is removed. Only `a` is decoded for routing. URL credentials, queries
(including an empty query), fragments, invalid schemes and bearer-reflecting
locators refuse with fixed diagnostics. The generic parser performs no
operator-specific hostname remapping. The selected service comparison keeps
the released origin-versus-`/api` equivalence and every other mount component;
it is not registry-origin normalization, discovery or a team server-record
check. Errors and ordinary formatting/JSON withhold the token; retrieving its
encoded form is explicit.

The caller forwards the **whole original encoded token**, never `t` alone or
a re-encoded envelope, to the new paths in section 3.2. Version 1 is not evidence
of fixed-subject issuance. Only the service's immutable invitation row can
establish that commitment. The caller still owns selected intent, current
identity/membership and team server-record checks, closed request/response
validation and retained recovery. This parser performs no network or home
operation; its HTTP fixture only proves byte-preserving composition with the
new inspect transport, not a real invitation or hosted admission.

### 3.5 Native fixed-subject request construction (.11.6)

The internal native request builder consumes the existing checked
`idexchange.AdmissionSubject`, not another key inferred from a certificate's
issuer or a later registry response. Mint carries only `subject_id`,
`subject_did_key`, `subject_id_chain`, optional `for_human`, `alias_hint`
and `expires_in_seconds`. The authenticated starter's installed chain travels
only in the existing `X-AWID-ID-Chain` header configured on its request signer;
it remains separate from the joining subject's body chain. The new closed mint
DTO must refuse a body `id_chain` as an unknown key. Its live certificate owner
must verify one exact starter identity/key/chain observation and uses that same
positive result for current same-team membership and the verified nearest-human
default. Missing positive proof or an advisory chain result refuses even with
explicit `for_human`; unavailable evidence remains unavailable, never a null
default. An enrolled registered starter may omit the header only when the
existing identity verifier resolves its current chain through the authoritative
enrollment domain and returns a positive current identity verdict for the
certificate-bound ID and key (the [enrolled identity omission
rule](../id-certificates.md)). Omission alone and an ordinary legacy/chainless
authentication success supply no such verdict. The builder itself resolves no human default or current authority.

This header-only carrier supersedes the initial optional body carrier for this
new profile (Protocol `c744dd35`, Pilot `51fb6e87`). Consumer accounting: the
removed `MintOptions.StarterChain` existed only in this internal producer and
its component tests, with no production `BuildMint` caller; Pilot's service
inventory has no implemented new mint handler or consumer. No released spawn
route, request DTO, chain codec or existing signer behavior changes. If a
released consumer is found, it must be accounted for before narrowing its
accepted request.

Inspect carries only the whole original `token`. Accept carries that token,
the prepared subject's three fields, derived `identity_scope`, and exactly one
final `alias` (local) or `name` (global). The constructors take ASCII labels in
the frozen wire alphabet, trim them, and lowercase global names. They are
producers of that supported selection, not replacements for the service's full
input validators. `alias_hint` is never used as the final accept label. The
whole encoded token is bounded at 256 bytes for these request DTOs, separately
from the shareable parser's stdin limit. Explicit `for_human` must be a
canonical registered-ID spelling; that syntax establishes no person's current
authority. Omission is distinct from a supplied empty value. A selected
lifetime is an integer from 60 through 2592000 seconds; omission leaves the
service's 86400-second default unresolved in the body.

Construction returns an immutable operation/body snapshot; explicit body
retrieval clones its bytes and ordinary formatting/JSON withhold them. Invalid
construction returns neither an operation nor a body. Construction neither
dispatches nor persists an attempt. A caller must retain the same original
bytes and operands across uncertain outcomes, join the original selected
service/team/home/key with current evidence before effects, and use only the
new paths. Rebuilding a body alone supplies no retry safety, current starter or
subject/creator/issuer/human authority, or slot/journal recovery. There is no
CLI or hosted-route caller in this component.

### 3.6 Closed mint and inspect claims (.11.6)

Mint and inspect share a required, flat commitment claim: `invite_id`, `team_id`,
`server_url`, `subject_id`, `subject_did_key`, `creator_id`,
`subject_issuer_domain`, `subject_kind` (`agent`), `identity_scope` (`local` or
`global`), `issuer_kind` (`agent` or `person`), `issuer_did_key`,
`issuer_certificate_id`, `issuer_did_aw`, `alias_hint`, `for_human`, and
`expires_at`. All keys are present. Only `issuer_did_aw`, `alias_hint` and the
resolved `for_human` permit null; every string value is nonempty. A person
starter cannot have null `issuer_did_aw`. The subject's scope and issuer context
are separate from the starter's class and team.

`server_url` claims the configured canonical API base with its actual mount;
it is not a universal origin-to-`/api` rewrite. Expiry has this profile's known
UTC spelling: RFC3339 with `Z` or `+00:00`, optional fractional seconds and a
valid calendar time. The original string is preserved. Excluding `-00:00` and
nonzero offsets is the selected producer subset, not a claim that those
spellings are malformed RFC3339. Decoding performs no local-clock expiry or
current-state decision.

Mint HTTP200 adds only `token` and `token_prefix`. The token is the whole
unchanged shareable carrier, at most 256 encoded bytes. The prefix is the eight
characters **after** its inner `aw_inv_` marker and must match that bearer.
Inspect HTTP200 instead adds only `status`: `open`, `accepted`, `revoked` or
`expired`. It returns no bearer or original admission/certificate result IDs.
The serving owner's display precedence is held slot (`accepted`), then revoked,
expired, open. Inspection never decides admission or frees a retained attempt;
accepted means held, not currently a member. Exact-slot recovery follows the
accept contract even after expiry or revocation.

Code-only mint refusals are HTTP400 `malformed`; 401 `request_unauthenticated`;
403 `starter_not_a_current_member`; 409 `commitment_mismatch`,
`human_condition_mismatch`, `invitation_already_outstanding` or
`team_not_in_service_custody`; 503
`evidence_unavailable`. Inspect's code-only
refusals are only HTTP400 `malformed` and 404 `invitation_unknown`. The starter's
same-team gate always needs current valid, unexpired chain evidence, even for
an explicit human condition. Human resolution consumes that same verified
authority; missing proof never means no human. There is no
`starter_human_unproved` wire variant.

The native decoder classifies only unverified claims. Its value snapshots and
default formatting/JSON withhold fields; retrieving fields or the mint token
is explicit. It shares admission's bounded duplicate-aware scalar JSON owner,
with null enabled only for the three listed fields; admission's no-null policy
is unchanged. A code-only refusal or inspection proves no previous uncertain
mint absent. There is no automatic re-mint, new idempotency selector, request
dispatch, current-authority join or persisted recovery in this component.
The serving owner's one-outstanding-invitation rule is per exact canonical team
and intended subject ID: a registered key rotation keeps the subject ID, while
a local key is its identity. The mint-only `invitation_already_outstanding`
refusal is exactly code-only and exposes no token, prefix, invitation ID or
starter. It is not an inspection or an original admission result; inspect's
codes and both closed acceptance code sets remain unchanged. The acceptance
403 gate-code vocabulary remains opaque and open.

This refusal does not recover the earlier bearer or settle an uncertain mint.
Lost-mint recovery is the starter's own list, revoke, then a deliberately
requested new mint, each under current authority. That management flow cannot
undo or repoint an accepted slot, and no automatic retry or re-mint is added by
the decoder. The service's enforcement and native management/caller integration
still require their own implementation and proof.

### 3.7 Hosted team creation (.33)

A person signed in on this machine makes a team with
`aweb id team create --name NAME` alone. They act as their organisation's admin
team; its service, or their own-domain founder home, is found from it; and the
team is private and displayed by its name. The flags below say otherwise.

`aweb id team create --service <B> --team <acting team>`, run by a person
(`--human`, `--human-domain`) who is a member of the acting team, asks the
hosted service B to create a team in that team's namespace. The service keeps
the new team's key; the person's membership authorizes the request and confers
no controller authority.

This deliberately adds one hosted endpoint instance to the private-boundary
baseline: `/api/v1/organisations/teams`, a POST at B's API base, keeping its
mount. The body is the closed `{name, display_name, visibility}`. It is signed
by the existing team request signer with the person's certificate and ID chain,
whose `team_id` is the acting team. The answers are `202 {status: "unsettled",
instruction_id, team_id}` and `200 {status: "registered", instruction_id,
team_id, team_did_key, server_url}`; the refusals are 400 `malformed`, 401
`request_unauthenticated`, 403 `not_a_current_holder` and 409
`organisation_not_active` or `team_exists`, each recording nothing; 503
`evidence_unavailable` leaves the state unknown. The client carries public
identity and team proofs, never a hosted account schema. Implementing the
target is an operator responsibility; its presence in the native client does
not establish service support.

The transport makes one POST attempt with bounded response reads, no
redirects, cookie authority or automatic retry. The client keeps the original
request before sending it and sends only that request again; a 202 is pending.
A 200 counts as created only once the registry confirms it through two
anonymous reads at the acting team's registry pin: the original `create_team`
key act for that team and key, signed by the namespace controller, and the
team's current signed server record under that key naming B. Otherwise the
command reports the team unconfirmed or contradicted.

`aweb org apply` in a hosted organisation asks the same way for the
organisation's next record: a POST to `/api/v1/organisations/record` at the
service that the admin team's verified server record names, as a member of that
team. The body is `{record, base}`, the complete unsigned record and the
complete one it replaces, with `instruction_id` beside them when it only asks
how that instruction stands. The answers are `202 {status: "unsettled",
instruction_id}`, `200 {status: "applied", instruction_id}`, whose
`instruction_id` is null when the record was already the organisation's, and a
refusal `{code}`; `409 apply_refused` adds `reason` and `instruction_id`. The
service signs. The command says applied only once the registry's record,
verified under the domain's controller, is the one it asked for. `base` makes
a repeat safe, so the client keeps nothing: after a lost answer the person
runs the command again.

The plan names what the registry's record holds and what only the file says:
souls, automations, packages, default capabilities, repositories, the soul of a
permanent agent and `report-agents`, compared with the file at the commit that the applied record
names (a record that names none has none of them yet). Where that commit cannot
be read here, they are listed as not compared. What is signed is the plan that
was made, or shown: when the file or its commit is another by then, nothing is
applied (`definition_changed`). Where the applied record names a commit, a file
that is not committed is refused (`definition_not_committed`): the new record
would name none, every automation would stop and no permanent agent would start.

Hosted or own-domain, `aweb org apply` prints the plan before it signs anything,
as `aweb org plan` prints it, each change on one line whatever a name in the
file holds. At a terminal it then asks once: "Apply these changes to acme.com?
[y/N]". A no is `apply_not_confirmed`. Without a terminal it goes on, so that a
person's own script works, unless the file would remove a team, or a machine, an
operation or a permanent agent of one: then it refuses with
`confirmation_required`, naming them. With `--json` it asks about a removal
only. On an own domain, where publishing replaces whatever record is there, a
record that changed while the person answered is `organization_changed`. Each
refusal applies nothing. A file that changes nothing is not asked about.

An agent does not apply the file, whatever it changes. In a
recognised agent runtime `aweb org apply`, and the apply in `aweb spawn
--permanent`, refuse with `definition_not_applied` and give the person the
command. That keeps an agent from doing it by mistake; it is no boundary
against a program that hides where it runs. A script of a person's own, outside
an agent runtime, applies as before.

### 3.8 Inviting a person who holds an ID into one team (.11.6.2)

The product spec's rows 6 and 7 for a person who already holds an ID: the
team key's holder names the person and the team, which signs a team
certificate for that person's ID at the team's registry, and the person
accepts it with the ID they have. The person gets no new ID, and joining
grants no other team, role or organisation standing. An outside-domain ID is
admitted unchanged (`docs/id-certificates.md`:220–222, R3).

`aweb [--identity-home H] team invite <did:aw> --human-domain D --name A
--team N:T [--registry R] [--json]`, or `team invite <domain/name> --team N:T`,
runs in the home that holds team N:T's key, which `id team add-member`
selects, with `--registry` meaning the same. The person is read at their own
issuer: the registry D's `_awid` record names, refused when it names none.
There the ID's current key is read, and its registered chain is verified as a
current human's of D. The ID is never taken from the operands alone, and an
agent's ID is refused as `not_a_person`. An address is read at its namespace's
registry, as add-member reads it, and must name that ID and key; its name is
the alias unless `--name` is given. A person named by their ID is looked up
among that ID's addresses at the team's registry: the address the team's
organisation gave them is carried as the certificate's `member_address`, and
its name is their name in every team of the organisation, so `--name` may be
left out and another name is refused as `member_name_mismatch`. A person the
organisation itself issued who has no address there yet is refused as
`person_address_required`, with nothing signed: their enrolment registers it
(person model, Juan 24 Dec 2026). A person another domain issued, to whom the
organisation gave no address, is admitted with the ID they have under
`--name`, which is then required. The certificate, global and naming exactly
that ID and key, is signed and registered by add-member's path. Answer:
`{status: "invited", team_id, alias, member_did_aw, member_did_key,
member_domain, certificate_id, invitation}`. The invitation
(`aweb_team_invitation_v1_` and base64url JSON `{v, team_id, registry_url,
certificate_id, member_did_aw, member_domain}`) carries no authority: the
registered certificate is the membership. A recipient with `@` that is not a
DID is invited by a person (below); from a home or with `--founder-home` it is
refused as `email_invitation_unavailable`, with nothing read or signed. Outside a hosted team, the email-addressed
invitation that a person without an ID returns to needs an admission-scoped
mailbox binding that is not decided.

`aweb team invite <email> --team T [--name A] [--service S]
[--admission-team M] [--human ID --human-domain D] [--json]` invites an email
address into an ordinary team T that a hosted service holds. `--hosted` is not
needed. The inviting person, through their keychain or selected custody, is
the one `--human` and `--human-domain` select, or the one signed in on this
machine, as in `team join` below. They sign with their membership of M (T's organisation's admin team by
default): its certificate and their chain, in the existing member request
authentication, in the member-invitation mint below with the closed body
`{team: T's bare name, address (trimmed and lowercased), alias_hint?,
replace?, issue_id?}`. S, the service, is the one M's team server record
names, and nothing is sent until that record verifies. A given `--service`
must be S, or the origin whose `/api` mount S is. The answer must be a person's global invitation to T
whose `aw_inv_v1_` token names S. Answer: `{status: "invited", invite_id,
team_id, address, alias_hint?, expires_at, invitation, issues_ids?}`; the invitation is
given to the person privately, who accepts it with `aweb team join`.
The service keeps only the token's digest and does not mint a second
invitation for an outstanding one (`invitation_already_outstanding`). On that
answer alone the client mints once more with `"replace": true`, which revokes
the outstanding one, and says that the earlier invitation no longer works
(`replaced: true`). One already accepted is refused
(`invitation_already_accepted`) and stays. One another admin made is refused
as outstanding again, and stays too. Any other refusal is its code; when its body
also carries the service's sentence (`message`) and the page to act on
(`page`), such as `needs_business` on Free's fourth person (HTTP 402), the
client prints the sentence as written, and the page after it unless the
sentence holds it (aweb-aehl).

<a id="inviting-an-address-that-may-get-an-id"></a>
**When the invited person has no ID.** `"issue_id": true` in that body says
that the inviter was told, before they confirmed, that T's organisation gives
the person an ID when they accept, if they have none. T's organisation is the
domain of T, which is the domain of M; no other organisation issues on this
invitation.
- **Who writes it.** Only a client that showed the inviter that sentence, with
  the organisation's name, before it signed. Where custody signs for a held
  person, the sentence stood on the form that they confirmed.
- **Its form.** It is `true` or absent; any other value makes the request
  malformed. Only the address form takes it: an invitation that names a person
  by their ID needs none. A request with `replace` says it anew; nothing is
  taken from the invitation that it replaces.
- **What it does not do.** It gives no authority: the inviter must hold
  `people.issue` when the ID is issued. It asks for nothing when the person has
  an ID already.
- **Without it** the invitation admits only a person who has an ID. One who has
  none is refused before anything is written (409 `invitation_gives_no_id`),
  and is told to ask for a new invitation.

The rule for the issuer is in
[ID certificates](../id-certificates.md#a-persons-address-at-issuance).

`aweb team invite` always sends `issue_id: true`. Before anything is signed it
prints on stderr, also with `--json`: "If they have no ID yet, <the
organisation's domain> gives them one when they accept." Running the command is
the agreement: there is no second question. The code that writes the member
takes what only printing that sentence gives (`agentinvitation.TellIDIssue`). A
service up to the release of 0.1.10 refuses the member as `malformed`: the
client answers `service_older_than_client`, says that no invitation was made and
where to invite in the browser, and never sends the request without it.

An own-domain founding's admin team is invited into from its founder home:
`aweb team invite <did:aw> --human-domain D --name A --team admin:<domain>
--founder-home HOME`. At their terminal, with no home selected, the signed-in
founder needs neither `--founder-home` nor `--team`: their founding's home is
meant, and its `main` team. The team key and registry come from the founding's
retained admin key and pinned registry, for exactly that team
(`orgcreate.OpenFounderTeamAuthority`, which opens neither the controller nor
the founder's own key). The registry is checked against the team
namespace's `_awid` record before any request, and the certificate goes
through the same issue-and-register owner. `--founder-home` refuses
`--identity-home`, `--registry` and an ambient standing home as usage. No
person or membership supplies team authority, and no key is copied into a
standing home.

A command signing as the own-domain founder holds the founder home's shared
lock while it opens and checks the original identity and subject key. It
releases the lock before returning the signer and rechecks the person's record
at each signature. A long-running command such as `aweb mail sync` can then
run beside an operation that needs the founder home exclusively.
`FounderStatus` keeps the shared lock for its current-founder check.
Only a founder lock that another call holds refuses `founding_in_progress`.
A lock file that cannot be opened or locked for another reason, such as its
mode or its owner, gives that error with the lock's path, since no other
call is there to wait for.

The founder makes another team of the domain from the same home: `aweb id
team create --name N --namespace <domain> --founder-home HOME`. It is the
standing home's create, signed with the founding's retained namespace
controller at its pinned registry, once the domain's `_awid` record names
both. The new team's key is kept in HOME's `team-keys/`, and `--founder-home`
then acts for that team as it does for the admin team: invite, register,
set-server and the hand-off admission. The founder lock is held throughout.
A command that opens a team's key from the home and finds the founder lock
held by another run asks for it again: invite, add-member, remove-member,
register, set-server and the hand-off admission, the service step of `aweb
org create` and of `aweb id team create --founder-home`, and the key holder's
admission (the wake service on the founder's computer, section 2.8). It asks
every 20 milliseconds for up to 15 seconds (`aloneInFounderHome`), since a
person's signed read (`aweb mail threads --human`, the opening of `aweb events
stream --human`) holds the lock shared while it opens its signer. Nothing is
read or kept between two tries. A lock still held after the wait is the
refusal one try gives, `founding_in_progress`, or the guarded admission's
`seat_binding_unavailable`. The wait is half of the 30 seconds for which a
guarded admission's live read may decide, and it ends when the command's own
time ends: in the key holder, with the request that it answers. Every other
use of the home keeps its one try: `aweb org prepare`, the founding step of
`aweb org create`, `aweb id create --founder-home`, and the creation step of
`aweb id team create --founder-home`.
The service the domain's admin team publishes then serves the team too, as
`service_url` says, and the founder, if signed in here, is connected to it;
with none, the team is left unserved. The same command again finishes it.
Beside `--service`, `--registry`, `--identity-home` or an ambient standing
home it is usage.

Own-domain `org create` ends by having a service serve the founding's teams:
for each that publishes no server record it does the two commands below, then
it connects the founder to the first team. The service is `--service BASE`, or
without it the hosted one, `https://dashboard.aweb.ai/api`, for an
organization that the hosted registry records; with another registry and no
`--service` the teams are left unserved. A team already served is left as it
is, and `--service` naming another service refuses as `team_served_elsewhere`.
When the teams are served and the namespace names no delivery origin, the
answer gives `delivery_origin_command`: `aweb org set-delivery-origin
--domain <domain> --origin <the service's origin> --founder-home HOME`, which
the founder runs as its own step. It is not run for them, because the origin
is the route every inheriting address shares. A namespace that names an origin
gets no command. The read is advice: a namespace that cannot be read gives the
command with `delivery_origin_unchecked`, for the case that it names none, and
the founding goes on to connect the founder and start its key holder.

The founding binds a team to its messaging service from the same
founder home: `aweb id team register --team admin:<domain> --service BASE
--founder-home HOME` and `aweb id team set-server --team admin --namespace
<domain> --url BASE --founder-home HOME`. They use the same retained-key
authority as the invite, the founding's pinned registry allowed by the
namespace's `_awid` record. The registry must pin that key, which a team read
the key signs establishes, before any member certificate is issued, service
registration sent or server record published. The registration and the server record are then the
ones the standing home's key would sign, and set-server's readback reads the
team with that key. Beside `--identity-home` or an ambient standing home,
`--founder-home` is usage.

A self-held person's live roster read of a recipient, such as a mail to an
alias of a private team, is signed through the person's session, as their
other member reads are (`RegistryClient.ResolveTeamMemberWithSigner`).

Joining connects the person to the team's service as its last step, with the
passphrase asked for once. JSON says `connected`; a failed connect leaves them
in the team, exits 0 and says on stderr how to try again. Creating a hosted
organisation or team connects its creator the same way.

`aweb team join --human ID --human-domain D [--json]` reads the invitation
from stdin, one line of at most 4096 bytes. A person whose key is in their
keychain joins only at a terminal, checked before stdin is read. A person
whom the retained selection names exactly joins through that selected
custody with no terminal, and a selected custody that cannot open refuses,
never falling back to the keychain (`personCustody`). An invitation for another person is
refused as `member_mismatch` before any signature. The certificate is read at
the invitation's registry, which the team namespace's record must allow. The
fetch requires it current at that registry, under the team's current key and
unrevoked, as `install-cert` decides
(`RegistryClient.CheckCurrentTeamCertificate`), before it is installed into
the person's record, as `fetch-cert --human` installs it; join asks the
registry nothing after that. Join succeeds only
for the person it selected, unchanged, and their record's installed
certificate, which must be the invited one and name that person at their
key. A status of active alone
means only not revoked, so a certificate under a rotated-out team key is
refused `team_key_not_current`. Answer:
`{status: "joined" | "already_joined", team_id, alias, certificate_id,
member_did_aw, member_did_key, member_domain, membership: "active"}`. A revoked
certificate, which the registry does not serve, is refused as
`membership_not_active`. Without `--human` the
person is the one signed in on this machine, who must be at the terminal,
whatever their custody, and not in a recognised agent runtime; and no home may be
selected (section 1.2): an agent's directory signs as the agent.

`aweb team join [--address A] [--human ID --human-domain D] [--name N]
[--auth-home DIR] [--registry R] [--timeout T] [--json]` joins a hosted team's
invitation sent to address A;
the `aw_inv_v1_` invitation says it is one, and `--hosted` is not needed. Without
`--human` it is the person signed in on this machine, at the terminal as above,
and A is the address they signed in with unless one is given.

Somebody with no ID joins with the same one command: nobody is signed in, or
their sign-in has no ID yet, or `--auth-home` or `--registry` names another
sign-in. The join signs them in, or uses the sign-in they have, and
the organisation that invited them issues their ID for that sign-in's own key
(the operation "The invited person's ID" below). They register it at the
registry themselves, as a founder does, their person is the one in use on
the machine unless somebody else is, and the join goes on as for a person who
has an ID: the acceptance registers their address and admits them. There is
one emailed code. While the organisation has not signed the ID, the join
waits as `aweb id enroll` does, up to a minute, and then answers
`identity.status: "pending"`, exit 1. A join that stopped anywhere goes on
with the same command, and asks for no new code while the sign-in's session
lives. An inviter who may not issue IDs is `join_needs_an_id`, which says who
can. Where another person is in use on the machine, the admitted membership
is not installed (`selected_person_conflict`, with the command that
switches). A person whose key the service holds accepts in the browser
(`service_custody`).
The `aw_inv_v1_` invitation is read from stdin as one line, then the
emailed sign-in code from the same input; neither is put in argv or
written to disk. The service is the invitation's API base without its
`/api` mount. The existing person signs
in through their own custody: the session is opened for their ID and
current key with no key generated (`founderauth.OpenSubject`), every session
request is signed by that custody, and the account is bound to them through
`person/bind`. The intent (service, address, and the person's ID and key, or
the sign-in whose key the invited ID is for) is pinned per invitation before
sign-in, in a file named by the token's digest; a resume with any of them
changed refuses as `join_subject_changed`. The file is `join.json`, under
`hosted-join` in the user's state, and it stays there. Only a service that
holds a team's key makes such an invitation, so a start in the team reads
there that it must ask the service to let the agent in. It counts only for the
same person, the same team, and the service that their membership of the team
is connected to (`joinedAtService`). The session inspects the
invitation and accepts it with the person's closed acceptance, through the
inspect and accept operations below, under the scope
`cli.team_accept`. The session's request signature is the proof of the key.
The name is the one the invitation fixes, else `--name`. The same bytes are
sent again while the admission is `unsettled`, and, at least two seconds later,
after an accept that got no answer: only an answer refuses. An admitted
certificate is read back active and installed as the fixed-person join does. A
join whose `--timeout` ends after the acceptance is recorded and before the
membership is installed answers `pending`, exit 1, and the same join goes on
from there. Answer:
`{identity: {status: "registered" | "pending", id?, did_key?, domain?},
admission: {status: "joined" | "already_joined" | "pending" | "refused",
code?, team_id, alias?, certificate_id?, membership?}}`. A registered
identity is kept when the admission is pending or refused.

The hosted invitation and join reach the team's hosted service through a
deliberate operator interface. Its operations are listed here, and each one
is a hosted endpoint instance added to the private-boundary baseline
(`scripts/check-private-boundary.py`). Like section 3.2's fixed-subject
targets and section 3.7's team creation, they carry public identity and team
proofs and never a hosted account schema. Implementing them is an operator
responsibility; their presence in the native client does not establish
service support.

S is the hosted service's API base: its origin with the `/api` mount, such as
`https://host/api`. The invitation's `aw_inv_v1_` token names S, and join
refuses a token whose base is not such a mount (`hostedJoinOrigin`). Below
the origin every path starts with `/api/v1/`, so at S each target is S
followed by `/v1/`.

- **Mint.** `POST /api/v1/organisations/member-invitations` at S
  (`awid.Client.PostAgentInvitation`, `MemberInvitationMint`).
  - **Signing:** the existing member request authentication of the inviter's
    membership of M, meaning its team certificate, their ID chain, and the
    signed payload over the exact method, path and body.
  - **Body:** the closed body above.
  - **Answer:** a 200 is `{invite_id, team_id, subject_kind: "person",
    identity_scope: "global", alias_hint, expires_at, token, issues_ids}`.
    `issues_ids` is in the answer to the address form alone: true when the
    request said `issue_id` and the inviter's team holds `people.issue` now,
    so that a person without an ID gets one when they accept; false otherwise.
    It is told to the inviter and is no promise: the ID is judged again when
    it is issued. A service that predates it leaves it out. Any other
    status is a refusal, whose `code` the client reports, for example
    `invitation_already_outstanding`.
  - **Composition:** the client composes the target from a selected base as
    it does for every invitation target. A base ending in `/api` takes
    `/v1/organisations/member-invitations`, and any other base takes the
    whole path (`TestMemberInvitationMintIsATeamAuthenticatedPost` covers
    both).
  - **Delivery:** one attempt, with no redirect, cookie authority or retry;
    a replacement is a request of its own, with its own signature.
- **Inspect.** `POST /api/v1/cli/sessions/{session_id}/team-invitations/inspect`
  at S's origin, in the person's signed-in session (`founderauth`,
  `InspectTeamInvitation`).
  - **Signing:** as every session request is signed, by the session's
    person, or by the sign-in's key alone for an account with no ID.
  - **Body:** `{token}`, the complete original token.
  - **Answer:** `{invite_id, team_id, server_url, alias_hint, expires_at,
    status}`, given only to a session whose account verified the invited
    address.
- **The invited person's ID.** `POST
  /api/v1/cli/sessions/{session_id}/team-invitations/identity` at S's origin,
  in the same session (`TakeInvitedID`), for an account with no ID.
  - **Signing:** by the sign-in's key alone.
  - **Body:** `{token, request_b64url}`. The request is an ID certificate
    request for the sign-in's key: `kind: human`, `domain` and namespace parent
    the domain of the inspected `team_id`, `invitation_id` the inspected
    `invite_id`. Every retry sends the same bytes.
  - **Answer:** `{state: "issued", response_b64url}`. The client checks it
    against its request and the organisation's controller, as at a founding.
    503 `issuer_pending` with `Retry-After` is an organisation that has not
    signed yet.
  - **Refusals:** after one that means this invitation will not issue the ID
    (`invitation_unknown`, `invitation_revoked`, `invitation_expired`,
    `invitation_already_accepted`, `issuing_team_required`,
    `invitation_gives_no_id`, `request_binding_mismatch`, `request_conflict`, `account_holds_an_id`,
    `founding_another_organisation`) the client drops its request, so another
    organisation can issue the ID.
  - The ID gives no membership and no address: the acceptance does both.
- **Accept.** `POST /api/v1/cli/sessions/{session_id}/team-invitations/accept`
  at S's origin, in the same session (`AcceptTeamInvitation`).
  - **Body:** the closed acceptance `{token, subject_id, subject_did_key,
    subject_id_chain, identity_scope: "global", name}`. `name` is the
    person's `--name`, or the one this join began with, the invitation's
    `alias_hint`, or the part of their address before the @, in that order.
    One another member has is 409 `name_taken`, and the same invitation takes
    another. A service up to the release of 0.1.10 refuses a name other than
    `alias_hint`, 409 `commitment_mismatch`. After either the client forgets
    the acceptance it recorded, so that the next join can send another name.
  - **Answer:** `{status: "unsettled" | "admitted", invite_id, admission_id,
    certificate_id, team_id, server_url, subject_id, subject_did_key,
    identity_scope, name, team_cert, certificate_status,
    retry_after_seconds}`.
  - **Checks:** the client takes an admitted answer only when it names the
    inspected invitation, its team and name, and this session's person, as a
    global membership with `certificate_status` active. It still reads the
    certificate back at the registry before it reports the person joined.
- **List and revoke, named but never sent by the client.** These matter when
  a mint's result is unknown, or when an outstanding invitation blocks a new
  one. The client's message then names the collection's list,
  `GET /api/v1/organisations/member-invitations`, and its revoke,
  `DELETE /api/v1/organisations/member-invitations/{invite_id}`, each made
  as the same person.

The session these operations run in is the sign-in session described in
"Founding an organisation". Every sign-in asks for `cli.team_accept`: it
lets the sign-in accept a team invitation sent to its own address, signed by
the person's own key. A session of a person whose key the service holds is
refused there.

A person whose own registry is not the team's uses the team they joined as
the cross-issuer member does (`docs/team-auth-envelope-v2.md`, "Ordinary
member standing"). Connect carries the person's ID statement alone. That
statement is read through the person's signing session from the
holder-authenticated `GET /v1/did/{did_aw}/full` at their own registry,
which their domain's `_awid` record must allow. Each ordinary request
carries the team statement first and that ID statement second. The person's
currency is checked at their own registry. The team's server record and
certificate are read at the membership's team registry. Recipient
verification of such a sender's key, at a registry other than the
recipient's team registry, is not decided: an addressless sender is
verified only at the recipient's team registry (`awid/received_identity.go`).

A local seat whose nearest registered identity is its machine, at another
registry than its team, carries its machine's ID statement (aweb-adyx.43.3).
Only the machine's key can read that statement, and a seat never holds it, so
the machine keeps it. The wake service (`aweb wake run`) reads the machine's
own statement from `GET /v1/did/{did_aw}/full` at the machine's registry,
signed with the machine's key, when it starts and again once the kept one has
less than 20 minutes left (every 10 minutes). It looks every minute, on the
wall clock, so a computer that slept past that renews within a minute of
waking, and a read that fails is tried again a minute later. It does so only while the
machine's chain verifies up to a person (`aweb who`). It keeps the verified
statement in the machine's home as `id-standing.json`. A home whose nearest
registered identity is another's reads none. The seat reads the kept
statement without writing and signs nothing for it. It carries the statement
second, as any cross-issuer member does, only after verifying it again:
the machine of `~/.config/aw/machine` must be the nearest registered
identity of the seat's own chain; the statement must bind that chain's
certificate and the key the machine's record names, at the seat's pinned
registry, against that registry's key; and it must have more than a minute
left. Otherwise the seat carries none, and a service that checks member
standing refuses it with `standing_invalid`, naming the wake service
(`aweb wake service status`). Connect records the handle of the ID statement
it carries, and a connection that recorded none is refused every request
that needs one (`standing_denied`). So a seat whose machine keeps no usable
statement yet, such as one started just after `aweb machine add`, waits up to
40 seconds at connect (inside the 75 seconds a seat's start gives its connect step) for the wake service to keep one, saying so on stderr,
and connects with it (aweb-adyx.43.3.1). If none is kept by then, it connects
without, since a service that does not check member standing admits it, and
says to check the wake service; its connection then needs a later connect
to record the handle. That connect is automatic: when the service refuses one
of the seat's requests `standing_denied`, and the machine now keeps a
statement the seat can carry, the seat connects again once, through the same
connect and with the credential the request is signed with, and the request
is retried once (`ReconnectForStanding`, aweb-adyx.43.3.1). Once the machine, or its
person, is revoked, the machine's next refresh finds that its chain does not
verify, keeps no new statement and removes the kept one, so its seats are
refused from then on; a chain that cannot be checked keeps the statement
until it lapses. A copy of a kept statement lives out its 30 minutes. That
is a bound: the registry appends the revoked ID's handle to its feed, which
shortens it to the service's next feed read.

`fetch-cert --human` reads a person's certificate at the team's registry: the
one the team namespace's `_awid` record names, else the registry given with
`--registry` (only with `--human`), else the person's pin. A given registry
the record does not name is refused before any signature.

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
  `team connect`, from the team's root.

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

### Public routing before private-team admission (.33.2.2)

`id team show-server` and the shared signed-service reader first use their
existing authorized `GetTeam` read. A typed HTTP 403 whose parsed code is
exactly `team_private` permits an anonymous key-act read at the same checked
registry pin. Free-form diagnostic text and other status/code combinations
never select this path. The friendly private-team diagnosis retains its
underlying registry error for this decision.

The registry's public latest key act must name the exact requested team and
current public key. Verify its original signed bytes as `create_team` or
`rotate_team_key`, with the signer equal to the namespace controller established
from DNS at that pin, including the existing witnessed delegated-child rule.
Then verify the public signed server record for that team under that key.
Where a caller supplies an expected service, its full API base must still
match. See [the registry key-act contract](../awid-sot.md) and
[team-key authority](../trust-model.md#team-key-pins-approved-2026-11-12).
No private metadata, reader credential or signing custody follows from this
routing proof. Private `GetTeam` remains restricted.

Show-server keeps its argv and successful JSON members, including `team_id`,
`server_url` and `registry_url`. Contradictory public team/key/signer/record
proof returns `team_routing_mismatch`, and so does a server record that does
not verify under the key an authorised member or controller read returns;
missing or unreadable key authority returns `team_routing_unavailable`. Guarded seat callers map those to
`seat_binding_mismatch` (exit 2) and `seat_binding_unavailable` (exit 1).
The existing missing-server-record classification is unchanged. A refusal
stops the caller; it cannot select another service or grant admission.

The normal member/controller reader still works without key-act support.
O8's creation confirmation still requires `create_team`, and an in-flight
hosted admission retains its original independently matched public team key;
a later routing rotation cannot replace it. These are different consumers of
the same public registry evidence.
