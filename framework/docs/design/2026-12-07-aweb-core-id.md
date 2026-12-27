# The core capability's id becomes `aweb.core`

**Status:** proposal r7, 2026-12-07 (r7: shape II accepted as the implementation's basis; case 7 as it ran, and its stationary-core regression test; r6: the probe's result and the implementation's requirements; r5: the shape-II probe's findings and aweb's review of it: the core is one entry across both ids, the higher level wins and `off` under either id removes either, the `off` warning, the release constant, the post-window upgrade; r4: section 1b's nine cases, alias selection by the declaration's selected source, the upgrade path; r3: no supported journey pairs the old clients with a new-line host; r2 takes aweb's side's frame: both options compared, one effective core shown before a shape is chosen, the alias's cost; the migration pairings out of scope). A contract change: nothing here is built until both
sides agree on this text. It builds on sections 1 and 2 of
`2026-12-07-core-briefings-and-threads.md` (built in #414) and takes up the rename that
record's section 5 deferred. Items marked **FOR PEPE AND JUAN** are not decided.

**Why.** Pepe, 7 December: the core should be `aweb.core`, "a copy of `oats.core` with the
changes we have added", and the new unified framework is used only by the new UI. People see
aweb; the core capability's id is one of the names they see in soul files, workspace files,
previews and errors.

**What it is.** The core capability (operating guidance, the waiting hooks, and since #414
the work briefing) gets the id `aweb.core`. The new kernel reads the old id as the new one,
so one core resolves; for a window, the package also ships the same files under
`oats.core`, for kernels that don't know the new id. No
command, environment name, package id or other capability id changes here (section 5).

## 1. The shape: two options compared

aweb's side's frame (relayed 7 December): look first at one implementation resolving to
one effective core. A second copy can double-supply the briefing, the skills and the spawn,
launch and upgrade hooks when a workspace default selects one id and a soul the other. An
alias has its own cost: an old kernel never learns a new alias. Both options below keep one
source of the core's files; they differ in how many manifests the package ships.

| | **I. One manifest, `aweb.core`; the kernel aliases `oats.core`** | **II. Two manifests over one source; one effective core on every kernel** (recommended) |
|---|---|---|
| What the package ships | `capabilities/aweb-core` only | `capabilities/aweb-core`, and for the window `capabilities/oats-core` with the same files under the old id; `npm run validate` refuses any difference but the id, the description and the floor |
| `aweb.core`'s `compatibility.oats` | the first kernel with the alias | the first kernel with the alias, as `>=0.71.0-0` so its release candidates accept it (an older kernel refuses `aweb.core` with `E_CAPABILITY_INCOMPATIBLE`, naming the range) |
| The `oats.core` copy's floor | (none) | `>=0.49.0`, as today |
| Old kernel + new package, existing `oats.core` pin (option A) | **Broken:** the package no longer provides `oats.core` (`E_PACKAGE_MISSING`); the kernel must move first | Works: the copy resolves, exactly as before |
| Old kernel, a workspace that names `aweb.core` | Refused (the floor) | Refused (the floor): an old kernel never resolves `aweb.core`, so it never resolves both |
| New kernel, default `oats.core` and a soul's `aweb.core` | One core: the alias maps the default | One core: the alias maps the default, and the copy is never resolved |
| Second contract move | none | the copy goes at the window's end |

**What a copy or an alias can't do alone** (aweb's side's owners): two copies resolved
together conflict on the work briefing and on the core's three skills; and a catalog alias
alone can't migrate a hook's absolute path, the waiting-claim producer, the recorded metadata,
an opt-out or the installed module key. So II never lets the two resolve together (the floor
on an old kernel, the declaration-time alias on a new one), and it migrates nothing in an
existing home: the home keeps its module key, hook paths, metadata and producer (section 1a).
The alias lives in the kernel's resolver, before resolution, so it covers opt-outs; the
catalog's renaming alias is only the window's end.

**Recommended: II, provisionally.** Both sides choose the shape only after one effective
core is shown across an old pin, mixed old and new references, restart and upgrade (section
1b): a probe on a scratch branch, before any implementation is specified. It is I plus a
copy that only an old kernel can resolve. On every kernel
one core resolves: the new kernel maps the old id before resolution, and an old kernel can't
resolve `aweb.core` at all. Option A's combination keeps working. I fails option A, which
both sides agreed in #414.

**What a file naming `oats.core` meets on the new kernel** (both options): the kernel reads
`oats.core` wherever a soul, a team default or a workspace default names it, `off`
included, as `aweb.core`, and preview, spawn, `doctor --soul` and `oats doctor` warn:
`capability-renamed: <file> names oats.core, which is now aweb.core; rename it there`. The
alias is chosen per declaration, by the source actually selected for that declaration: the
locked package its `from: package` names (the lock's `capabilities` list), a member, or a
catalog override. It maps only when that source provides `aweb.core`; another source that
advertises `aweb.core` never redirects the declaration. With a source that provides only
`oats.core`, the soul resolves `oats.core` as named (section 4).

**The upgrade path too.** `instance upgrade` composes from the home's recorded modules, not
from new declarations, so mapping declarations alone misses it. The kernel recognizes both
core ids wherever it reads recorded modules for composition and its checks (section 1b,
case 7), and moves a recorded `oats.core` within `oats.core`.

**At the window's end** (a release the release lane names, announced one release before):
the copy leaves the package, and a file that still names `oats.core` is refused:
`E_CAPABILITY_RENAMED: <file> names oats.core, which is now aweb.core. Rename it in
<file>.` The catalog's entry for `oats.core` becomes a renaming alias, the shape it already
supports (`{ "package": "oats.framework", "capability": "aweb.core" }`).

**An existing home keeps what it has.** Its recorded module is `oats.core`, with its copies,
hooks, `AGENTS.md` and record. Starting, restarting, inspecting and reading it change nothing
(the rule #414's successor holds for its refusals holds here too). `instance upgrade` during
the window moves it within `oats.core` (the copy, at the locked version); it never renames a
home's module in place, because the id names the module's directory, its hooks' paths and
its record. After the window the copy has left the package, so such a home has no
`oats.core` to move to: its upgrade plan is refused with `E_CAPABILITY_RENAMED`, naming the
respawn as the remedy, and the home keeps running on what it has.

## 1a. What is persisted, and what reads it

| Record | New homes and files | Old ones | Who reads it |
|---|---|---|---|
| `instance.json` `modules`, `capabilities`, `capabilityRuntime`, `capabilityMeta` | `aweb.core` | `oats.core`, kept | the kernel (start, inspect, status, upgrade, retire): it reads whichever id the home recorded and never compares it with the workspace's |
| The briefing blocks' provenance (`"capability"`, #414) | `aweb.core` | `oats.core`, or absent before #414 | the same |
| `.oats/modules/<id>/` | `aweb.core` | `oats.core` | the hooks the home recorded (their paths name the directory) |
| `oats-lock.json` `capabilities` of `oats.framework` | `aweb.core` and, during the window, `oats.core` | `oats.core` | sync and spawn (`from: package` looks the id up); the alias reads it to decide whether `aweb.core` is there |
| Waiting claims (`--producer`) | `oats.core` (unchanged, section 3) | `oats.core` | status, events, wake holds, the clients: unchanged |
| The workspace default written at onboarding | `aweb.core` | `oats.core` | the resolver, through the alias |

## 1b. What must be demonstrated (a scratch probe first; then the implementation's tests)

Real runs in a scratch deployment, disposable homes and local package pins. Composition may
be shown by a `--no-launch` spawn; hook counts need an actual disposable launch and an
applied upgrade, with each hook's receipt kept. Both sides agreed cases 1 to 5 and the scratch
probe; aweb's side added 6 to 9; the probe's findings added 10.

1. **Mixed names, both directions.** New kernel, workspace default `oats.core` and a soul
   that names `aweb.core`, and the reverse: one core module, one boundary and one mode block,
   and the core's spawn, launch and upgrade hooks each run once.
2. **Opt-out by the existing id.** A soul's `oats.core: off` under a default `aweb.core`:
   no core, `no-work-briefing`.
3. **Option A.** The last released kernel with the new package and an existing `oats.core`
   pin: `AGENTS.md` identical to the same kernel's output with its prior package. The same
   kernel with a workspace that names `aweb.core`: refused by the floor, naming the range.
4. **An old home on the new kernel.** A real old-format home: `inspect --home`, an actual
   restart, `instance upgrade --plan` and apply read and keep `oats.core`; its old module
   path and metadata work; its existing waiting claim clears.
5. **Mixed references in one workspace.** Defaults and souls naming both ids at different
   levels: one core each, precedence as stated; both at one level:
   `E_CAPABILITY_ALIAS_CONFLICT`, refused before any home is created. An old locked package
   that provides only `oats.core` is told apart from the dual-manifest package: the first
   resolves `oats.core` with no alias and no warning.
6. **New kernel, old package.** A pin from before #414 that provides only `oats.core`,
   without `workBriefing`: selecting `oats.core` (by default and explicitly) gives
   `E_CORE_BRIEFING_MISSING` with the pin remedy; selecting `aweb.core` from that package gives
   the existing `E_PACKAGE_MISSING`, saying which package pin supplies the id and how to sync
   it. Neither creates a home. A package that provides only `oats.core` but already carries
   #414's briefing composes normally: the new id's absence alone is no reason to refuse.
7. **An old home, an upgrade of another module.** With a pre-#414 core held fixed: the
   recorded modules are inspected for composition and its warning with both core ids
   recognized; the upgrade plan gives `E_CORE_BRIEFING_MISSING` and keeps the existing
   instructions. With the compatible `oats.core` copy: the upgrade moves the core to it,
   applies, and both briefing blocks come from that copy. Inspecting and restarting the home
   keep #414's behaviour.
8. **A new home.** `inspect` lists exactly one core. The Claude settings the hooks write
   carry one set of entries, with paths in `.oats/modules/aweb.core/`. A waiting claim sets
   and clears under the kept producer `oats.core`. The per-hook receipts of the real spawn,
   launch and applied upgrade are kept.
9. **An old home's status.** While its `oats.core` module matches the lock, status shows it
   current, with no missing-capability or package-drift report caused by the rename.

10. **One core across sources.** Both directions: a workspace default of one id from one
   source and a soul's other id from a different source (a member's own copy, or a catalog
   override to an older package): the soul's declaration wins, one core, from its own source
   under its own id. Both opt-outs: `oats.core: off` over a default `aweb.core`, and
   `aweb.core: off` over an unmapped default `oats.core`: no core. Each source alone resolves
   as it supplies, with no alias and no warning when it provides only `oats.core`. And an
   existing sandboxed home of such a soul restarts with its allowances.

**The probe's result.** Shape II, at scratch `375ded6e` over #414 (`4ec836e5`), is
accepted by aweb's side as the basis for the implementation design: its framework owner
acknowledged the source and its compatibility owner passed the installed review, both against
r5, and the framework owner checked the evidence packet (`03e0c3d6`). A new `aweb.core` home
writes 12 Claude hook entries, the same set as an `oats.core` home, after spawn and after a
start; an upgrade runs its hook once at apply and once per plan computed. The recorded
Notification and Stop commands, run with synthetic events in a live stub session, set the
permission claim under `oats.core` and cleared it.

**Case 7 as it ran.** In the refused plan, the core did not stay put: the probe's package tag
that moved `oats.setup` (1.32.9) carried a byte-identical copy of the pre-#414 core, so the
core moved to that copy with `oats.setup`. The refusal and the intact instructions were
shown; a genuinely stationary core was not.

**For the implementation** (aweb's side's framework review of the probe):
- A same-level conflict survives copying and a JSON round trip of the resolution, without
  changing its revision fingerprints. A regression test round-trips a resolution and shows it
  still refuses the conflict.
- Composition from declarations requires the resolution; it never rebuilds one without the
  conflict.
- `instance upgrade` selects composition from the home's recorded modules explicitly.
- **Regression test, source-reviewed and pending execution:** a home whose pre-#414 core is
  pinned at `oats.framework` 1.32.0 stays there while another module moves (from another
  package, or a member). The upgrade plan gives `E_CORE_BRIEFING_MISSING` naming the recorded
  1.32.0 package, and the home's existing instructions stay intact.

The declaration and upgrade refusals after the window (`E_CAPABILITY_RENAMED`) are tests of
the release that enforces removal; that release is for Juan and Pepe to choose.

## 2. Both ids at once

- The kernel maps the old id at declaration, before resolution, so at most one of the two
  resolves. `E_WORK_BRIEFING_CONFLICT` can't come from the pair on the new kernel.
- **Both named at one level** (a soul file with both keys, or a workspace with both
  defaults): refused, `E_CAPABILITY_ALIAS_CONFLICT: <file> names both oats.core and
  aweb.core; keep aweb.core.` A silent winner would hide which settings apply.
- **At different levels, the core is one entry across both ids.** A declaration of either id
  at a level replaces the core of either id from the levels below, as ordinary precedence
  would if the names were equal; the winning declaration keeps its chosen source and the id
  that source supplies. So a workspace default `aweb.core` from the package and a soul's
  `oats.core` from a member that provides only `oats.core` give one core, the soul's
  `oats.core`, and the reverse gives the soul's `aweb.core`. `off` under either id removes
  the inherited core under either id. An `oats.core` reference, `off` included, gets the
  `capability-renamed` warning when its source provides `aweb.core`.
- **Where these live.** Nothing this adds may be thrown from soul resolution in a way that
  stops an existing home's start (the rule of #414's successor): a refusal lives where a
  soul is composed or validated, and every caller of the function that holds it is checked
  before it is placed.
- **The workspace default is `aweb.core`.** Onboarding and the docs write it
  (`docs/workspaces.md`, `oats-package/README.md`, the onboarding skill), and the standalone
  default (`STANDALONE_DEFAULT_CAPABILITY`) is `aweb.core`. Nothing writes both.
- **On an old kernel** (option II), `aweb.core` is refused by its floor, so the pair never
  resolves together there either.

## 3. Where the id is named, and the order

The consumer accepts the new id before anything produces it: the kernel's alias and the
clients' readers ship in the same release as the package that first exports `aweb.core`.

| Consumer | What it does with the id | Change |
|---|---|---|
| `lib/work-briefing.mjs` `CORE_CAPABILITY` | `E_CORE_BRIEFING_MISSING` judges the core by id | `aweb.core`; an `oats.core` resolved from an old package (below) is judged the same way |
| `lib/workspace.mjs` `STANDALONE_DEFAULT_CAPABILITY` | the standalone default | `aweb.core` |
| `lib/resolve.mjs` (declaration) | none today | the alias and `capability-renamed`, `E_CAPABILITY_ALIAS_CONFLICT`, later `E_CAPABILITY_RENAMED` |
| `lib/core.mjs` (`oatsCoreDeclared`) | whether a soul has operating guidance | either id |
| `bin/oats.mjs` (no-core warning, standalone lines, catalog error) | messages that name the id | name `aweb.core` |
| `lib/workspace-read.mjs` (catalog lookup) | finds the package that provides the core | looks up `aweb.core`, then `oats.core` |
| `package-catalog.json` | `oats.core → oats.framework` | adds `aweb.core → oats.framework`; at the window's end, the renaming alias |
| `oats-package/oats-package.json` | lists `capabilities/oats-core` | lists `capabilities/aweb-core` and, for the window, the copy; `npm run validate` checks the copy equals `aweb.core` but for its id and description |
| `lib/turn-activity.mjs`, `packages/pi/extension` (`failed-turn`, `ui-prompt`) | comments only | the wording |
| Docs and skills (`docs/`, `oats-package/`) | teach the id | name `aweb.core`; one release-notes entry |
| aweb's own souls (`souls/*/soul.yaml`) | comments only | the wording, by aweb's side |

**The hook messages keep the old id during the window.** The files are byte-identical, so a
hook's warnings in an `aweb.core` home still begin `oats.core:` until the copy goes.

**The waiting producer stays `oats.core`.** The core's Claude hooks write
`oats instance waiting set|clear --producer oats.core`. That is an event field, not a
capability id: homes record it, and a person clears a stuck claim with
`--producer oats.core` (`oats-operate`). It moves with the verbs (section 5), not here.

**Readers that stay on the frozen line.** Pepe, 7 December: the new framework is used only
in the new UI; aweb's side agrees, its four owners found no supported journey that pairs a
released Desktop or TUI with a new-line host, and nothing is deleted. So the old Desktop (`packages/desktop`), the TUI (`packages/tui`) and the
readers they share (`packages/client`) are not clients of this change, and this record does
not migrate them: `packages/client/needs-input-reporting-gap.mjs` and the Desktop's context
panel find the core by the id `oats.core`, and `packages/client/instance-name.mjs` names it
in a comment. What that assumes: on a home with `aweb.core`, the old Desktop finds no core,
so it shows no "needs input isn't reported" note for an old core (the note only ever
concerned cores before oats.framework 1.6.0, which an `aweb.core` home never has), and
nothing else in it reads the id. Whether those packages leave the repository is Juan's
side's and Pepe's call; this effort neither deletes nor changes them. The clients held to
this contract are the new app, through the contracts page (revision 6), the CLI's JSON
answers, existing home records, and whatever the new `aw` entry runs.

## 4. Option A's promise: the package before the kernel

- **An old kernel with the new package.** A workspace that names `oats.core` resolves the
  copy, exactly as before (a kernel before #414 ignores `workBriefing` and composes its own
  identical briefing). A workspace that names `aweb.core` (one a new kernel onboarded, or
  one already renamed) is refused by `aweb.core`'s floor, naming the kernel to install: that
  workspace has moved to the new line.
- **A new kernel with an old package** (no `aweb.core` in it): the alias maps only when the
  selected source provides `aweb.core`; otherwise the soul resolves `oats.core` as named.
  If that core lacks the briefing (a package from before #414), #414's
  `E_CORE_BRIEFING_MISSING` names the pin to set; if it carries it, it composes normally.
  A soul that selects `aweb.core` from such a package meets the existing `E_PACKAGE_MISSING`,
  naming the package pin that supplies it and how to sync (section 1b, case 6). That
  release is its own named constant, `CORE_ALIAS_FRAMEWORK_SINCE`: the first `oats.framework`
  package that really provides `aweb.core`. The release sets it; a probe's local tags
  establish no release. It equals #414's `WORK_BRIEFING_FRAMEWORK_SINCE` only if the two ship
  together.
- **Recommended sequencing:** the rename ships in the same release as #414, so
  oats.framework 1.33.0 (#414's `WORK_BRIEFING_FRAMEWORK_SINCE`) is the first framework with
  both the briefing and `aweb.core`, and an operator has one pin to set. The release lane
  decides.

## 5. What it does not do

- The agents' `oats` commands and the `OATS_*` environment names stay. aweb's side is moving
  the verbs into `aw` one at a time; its proposed order is spawn (with preview and team
  selection), then the reads around it (souls, capabilities, inspect, status), then local
  lifecycle (start, stop, retire), then doctor, upgrade and the rest. The instructions are
  swept one verb at a time, only once the installed pair runs the documented invocation,
  labelled by release line so a frozen agent keeps instructions its executable supports.
  That is a later piece, with its own record.
- The waiting producer name (section 3), the package id `oats.framework`, and the other
  `oats.*` capabilities (`oats.setup`, `oats.onboarding` and the rest) keep their ids.
- `aweb.threads` (#413) is born with its aweb id: nothing changes there.
- The old OATS line (`awebai/oats` and its package repositories) is frozen: nothing there.
- The old Desktop, the TUI and `packages/client`: unchanged (section 3).
- **The migration design, not this record:** old and new kernels on one host that share the
  deployments registry, homes and tmux sessions (how the lines select distinct state, or
  refuse a cross-line start, stop or retire); remote hosts in both directions, including a
  bundle-only remote with no `oats` on PATH; and the TUI's exposure in the new release.
  aweb's side's framework and compatibility owners raised these; they belong to the line's
  migration design.

## Open

- **The window: Pepe's side accepted (7 December); Juan's side pending.** `oats.core` stays
  valid, with the `capability-renamed` warning and its documented remedy, through the release
  that introduces `aweb.core` and one complete following release. Removal comes no earlier
  than the release after those two, on the migration evidence and both owners' decision.