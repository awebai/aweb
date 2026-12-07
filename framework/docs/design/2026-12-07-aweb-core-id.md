# The core capability's id becomes `aweb.core`

**Status:** proposal r1, 2026-12-07. A contract change: nothing here is built until both
sides agree on this text. It builds on sections 1 and 2 of
`2026-12-07-core-briefings-and-threads.md` (built in #414) and takes up the rename that
record's section 5 deferred. Items marked **FOR PEPE AND JUAN** are not decided.

**Why.** Pepe, 7 December: the core should be `aweb.core`, "a copy of `oats.core` with the
changes we have added", and the new unified framework is used only by the new UI. People see
aweb; the core capability's id is one of the names they see in soul files, workspace files,
previews and errors.

**What it is.** The core capability (operating guidance, the waiting hooks, and since #414
the work briefing) gets the id `aweb.core`. For a window, the package also ships an
identical copy under `oats.core`, and the new kernel reads the old id as the new one. No
command, environment name, package id or other capability id changes here (section 5).

## 1. The shape

| | What ships | What a file naming `oats.core` meets on the new kernel | Verdict |
|---|---|---|---|
| **A. New capability beside the old one** (a copy, no kernel change) | The package exports `aweb.core` and `oats.core` | `oats.core` keeps resolving as itself. A workspace default of `aweb.core` with a soul's `oats.core: off` does not turn the core off: the soul silently gets the core it opted out of. A soul that names both meets `E_WORK_BRIEFING_CONFLICT`. | Rejected alone: two live ids for one capability, and opt-outs stop working without a word. |
| **B. Rename, no copy** | The package exports `aweb.core` only | The kernel reads `oats.core` as `aweb.core` | Rejected: an old kernel finds no `oats.core` in the new package, so the package can no longer move before the kernel (#414's option A), and every workspace must change in one step. |
| **C. Rename with a copy and an alias** (recommended) | The package exports `aweb.core`, and for the window an identical copy under `oats.core` | The kernel reads `oats.core` wherever a soul, a team default or a workspace default names it (including `off`) as `aweb.core`: one id resolves. Preview, spawn, `doctor --soul` and `oats doctor` warn: `capability-renamed: <file> names oats.core, which is now aweb.core; rename it there`. | Recommended: an old kernel keeps resolving the copy; a new kernel resolves one id; every file keeps working and says what to change. |

Pepe's copy is shape C's package half; the alias is what keeps one id per soul on the new
kernel.

**At the window's end** (a release the release lane names, announced in the release notes
one release before): the copy leaves the package, and a file that still names `oats.core` is
refused: `E_CAPABILITY_RENAMED: <file> names oats.core, which is now aweb.core. Rename it in
<file>.` The catalog's entry for `oats.core` becomes a renaming alias, the shape it already
supports (`{ "package": "oats.framework", "capability": "aweb.core" }`).

**An existing home keeps what it has.** Its recorded module is `oats.core`, with its copies,
its hooks, its `AGENTS.md` and its record; starting, restarting and reading it change
nothing (the rule #414's successor holds for its refusals holds here too). `instance upgrade`
during the window moves it within `oats.core` (the copy, at the locked version); it never
renames a home's module in place, because the id names the module's directory, its hooks'
paths and its record. After the window an upgrade plan of such a home is refused with
`E_CAPABILITY_RENAMED`, and the remedy is a respawn.

## 2. Both ids at once

- The kernel maps the old id at declaration, before resolution, so at most one of the two
  resolves. `E_WORK_BRIEFING_CONFLICT` can't come from the pair on the new kernel.
- **Both named at one level** (a soul file with both keys, or a workspace with both
  defaults): refused, `E_CAPABILITY_ALIAS_CONFLICT: <file> names both oats.core and
  aweb.core; keep aweb.core.` A silent winner would hide which settings apply.
- **At different levels**, ordinary precedence after the mapping: a soul's `oats.core: off`
  turns off a workspace default `aweb.core`.
- **The workspace default is `aweb.core`.** Onboarding and the docs write it
  (`docs/workspaces.md`, `oats-package/README.md`, the onboarding skill), and the standalone
  default (`STANDALONE_DEFAULT_CAPABILITY`) is `aweb.core`. Nothing writes both.
- **On an old kernel**, a workspace that names both resolves both: a kernel before #414
  composes both injects, and #414's kernel refuses with `E_WORK_BRIEFING_CONFLICT`. The
  warning above tells a person to rename, never to add, so a file reaches that state only
  by hand.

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

**The waiting producer stays `oats.core`.** The core's Claude hooks write
`oats instance waiting set|clear --producer oats.core`. That is an event field, not a
capability id: homes record it, and a person clears a stuck claim with
`--producer oats.core` (`oats-operate`). It moves with the verbs (section 5), not here.

**Readers that stay on the frozen line.** Pepe, 7 December: the new framework is used only
in the new UI. So the old Desktop (`packages/desktop`), the TUI (`packages/tui`) and the
readers they share (`packages/client`) are not clients of this change, and this record does
not migrate them: `packages/client/needs-input-reporting-gap.mjs` and the Desktop's context
panel find the core by the id `oats.core`, and `packages/client/instance-name.mjs` names it
in a comment. What that assumes: on a home with `aweb.core`, the old Desktop finds no core,
so it shows no "needs input isn't reported" note for an old core (the note only ever
concerned cores before oats.framework 1.6.0, which an `aweb.core` home never has), and
nothing else in it reads the id. Whether those packages leave the repository is Juan's
side's and Pepe's call; this effort neither deletes nor changes them. The clients held to
this contract are the new app, through the contracts page (revision 6), and whatever the new
`aw` entry runs.

## 4. Option A's promise: the package before the kernel

- **An old kernel with the new package.** A workspace that names `oats.core` resolves the
  copy, exactly as before (a kernel before #414 ignores `workBriefing` and composes its own
  identical briefing). A workspace onboarded by a new kernel names `aweb.core`; an old kernel
  resolves it as an ordinary capability, with the same inject, skills and hooks, and
  composes its own briefing: the `AGENTS.md` text is the same, and only the inject's marker
  names `aweb.core`.
- **A new kernel with an old package** (no `aweb.core` in it): the alias maps only when the
  package provides `aweb.core`; otherwise the soul resolves `oats.core` as named, and
  #414's `E_CORE_BRIEFING_MISSING` names the pin to set. So kernel-first meets the one error
  it already meets.
- **Recommended sequencing:** the rename ships in the same release as #414, so
  oats.framework 1.33.0 (#414's `WORK_BRIEFING_FRAMEWORK_SINCE`) is the first framework with
  both the briefing and `aweb.core`, and an operator has one pin to set. The release lane
  decides.

## 5. What it does not do

- The agents' `oats` commands and the `OATS_*` environment names stay. aweb's side is moving
  the verbs into `aw` one at a time (`spawn` is in); the instruction sweep follows each verb.
  That is the next piece, with its own record.
- The waiting producer name (section 3), the package id `oats.framework`, and the other
  `oats.*` capabilities (`oats.setup`, `oats.onboarding` and the rest) keep their ids.
- `aweb.threads` (#413) is born with its aweb id: nothing changes there.
- The old OATS line (`awebai/oats` and its package repositories) is frozen: nothing there.
- The old Desktop, the TUI and `packages/client`: unchanged (section 3).

## Open

- **FOR PEPE AND JUAN:** how long the window lasts, that is, the release in which the copy
  goes and `oats.core` becomes `E_CAPABILITY_RENAMED`. Recommended: announced in the release
  notes of the release that adds `aweb.core`, enforced no earlier than the next one.
- **FOR PEPE AND JUAN:** whether the old Desktop's assumption in section 3 is acceptable for
  homes viewed there during the window.
