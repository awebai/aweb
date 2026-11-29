# The clean client for the standing service (B9)

The clean client is a separate binary for the standing service. During the
build it is installed as `aweb`, beside the released `aw`; `aweb` is a working
name only. At the cut the clean client becomes `aw`, and the framework binds to
the name `aw`. It speaks only the standing contract. Until the cut, the
released `aw` stays the client of the frozen aweb.ai service and is not changed
for this one. The protocol is
owned by [standing proof and feed](standing-proof-and-feed.md); this document
owns the client: its framework contract, onboarding, messaging and team
operations.

## 1. Framework contract requirements

Goal 1: let OATS move the cohort to dashboard.aweb.ai using a predictable
executable, identity selection, readiness and recovery path.

The approved baseline is framework contract v1, the text and both vectors, at
`ab3e3052c6`, on `agents/aweb-expert-aw-contract-one-org`
(`docs/cli-integration-contract.md`, `docs/vectors/cli-integration-contract-v1.json`,
`docs/vectors/cli-integration-codes-v1.json`). Pepe's side approved that text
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
  `aw` during the build, because that is the frozen client;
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
  repository where the commit resolves. The binary reports the integer
  `integration_contract: 1` only after it keeps every v1 promise. The
  framework rejects an absent, malformed, older or newer value before any
  effect, and after an upgrade re-probes or keeps the checked executable.
  (contract:21–48, 65–106, 529–540.)
- Identity selection: an explicit absolute `--identity-home`, then
  `AWEB_STANDING_IDENTITY_HOME`, then `./.aweb-standing`, all through one
  resolver. Keep v1's precedence, its rule that an explicit home is absolute,
  and creation into an explicitly selected fresh recipient. Two cases are kept
  apart and each is tested. An inherited `AWEB_IDENTITY_HOME`, or a `./.aw`,
  is never read as a selector: it is ignored, and selection goes on down the
  standing order. A home that one of the three standing selectors chose, but
  that holds `aw` credentials or is linked, mixed or partial with an `aw` home,
  is refused: exit 2, `error.code` `identity_home_not_standing`, no HTTP
  request. Prove the home actually resolved in each case. The clean client
  has its own config, homes, keys, receipts and trust pins, and refuses `aw`
  homes reached through defaults, flags, environment or indirect paths. A
  failure never changes binary, home, issuer, team or protocol. Service and
  registry inputs are scoped and verified, so a legacy default, a locator
  supplied in a response, or an inherited environment cannot send a standing
  identity to the frozen service. Calls use argument arrays; invite and
  registration secrets go on stdin where the contract says so; a flag's value
  may follow it or be joined to it with `=`. (contract:65–86, 140–151;
  `standing-proof-and-feed.md`:365–385, 492–513 at `e2d7b189ad`.)
- The interface is typed stdout and exit status. Success emits one JSON
  document, except v1's exit-only wake registration commands. Exit 0 is
  success, 1 failure, 2 usage error or refusal. A nonzero exit can follow a
  partial write or a retained result. Keep the specified error envelope and the
  command-specific result instead of printing a second document. The framework
  tells apart a process that could not start, its own timeout, malformed
  stdout, a typed error and a retained result. It branches on documented
  fields and codes, with generic handling for unknown ones. Help, stderr, prose
  `next_step` and private home files are outside the interface.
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
(contract:529–540; `standing-proof-and-feed.md`:985–989 at `e2d7b189ad`.)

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
clean client advertises `integration_contract: 1`:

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
