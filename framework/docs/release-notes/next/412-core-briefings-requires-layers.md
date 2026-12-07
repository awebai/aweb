## Upgrade

- **Pin `oats.framework` at the release that ships with this kernel, or
  later.** The kernel no longer composes the instance-boundary and work-mode
  blocks itself: `oats.core` 3.0.0 carries them. A soul whose `oats.core`
  resolves at an earlier version is refused with `E_CORE_BRIEFING_MISSING`,
  which names the version to pin, at spawn, `spawn --preview`,
  `inspect --soul`, `doctor --soul`, `readiness --soul` and
  `instance upgrade` (and `--plan`); set the pin in `oats-workspace.yaml` and
  run `oats sync`. The new `oats.core` keeps its
  `compatibility.oats` range, so the package can move before the kernel: an
  older kernel composes its own copy of the same text. A running or stopped
  home is unchanged: its `AGENTS.md` was composed at spawn, and its start and
  restart (its sandbox allowances included) never meet this refusal, nor the
  two below.

## Added

- **A capability can carry the work briefing.** The manifest field
  `workBriefing: { boundary, modes: { attached, checkout, directory,
  workspace, worktree } }` names the instance-boundary file and one file per
  work mode, every mode required, each inside the capability. A soul composes
  the briefing of the one resolved capability that declares it, last in its
  `AGENTS.md`, with the same text, order and block sources
  (`kernel:instance-boundary`, `work-mode:<mode>`) as before. A new home
  records the carrying capability beside each of the two blocks
  (`"capability": "aweb.core"`); a home spawned before reads as it did. Two
  carriers are refused with `E_WORK_BRIEFING_CONFLICT`; a soul with none (the
  core off) spawns, with the warning `no-work-briefing` in preview, spawn and
  `doctor --soul`. See
  [What an instance receives](../capabilities.md#what-an-instance-receives).
- **A capability can require a core layer.** The manifest field
  `requiresLayers` (`knowledge`, `messaging`, `tasks`) names the slots a
  capability is useless without. A capability the soul names, with that slot
  empty, is refused with `E_CAPABILITY_LAYER_MISSING` wherever the soul is
  composed or checked (an existing home of it still starts); a workspace default is
  left out of that soul instead, with the warning `threads-default-omitted`
  in preview, spawn and `doctor --soul`. A manifest that declares it must
  admit no kernel before 0.71.0 in `compatibility.oats` (a 0.71.0 prerelease
  may be its floor), or it is refused as a manifest error. Both fields are in the
  [manifest schema](../capability-manifest.schema.json); see
  [Manifest](../capabilities.md#manifest).

## Removed

- **The kernel's own `injects/` directory.** Its six files moved, byte for
  byte, into `oats.core` (`oats-package/capabilities/oats-core/injects/`),
  and the npm package no longer ships them.
