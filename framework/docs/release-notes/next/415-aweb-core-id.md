## Upgrade

- **The core capability's id is `aweb.core`.** It was `oats.core`. A file that
  still names `oats.core` keeps working: where the source it selects provides
  `aweb.core` (the `oats.framework` release that ships with this kernel, or
  later), the kernel reads `oats.core` as `aweb.core`, `off` included, and
  preview, spawn, `doctor --soul` and `oats doctor` warn
  `capability-renamed: <file> names oats.core, which is now aweb.core; rename
  it there`. Rename it in `oats-workspace.yaml`, the souls' `soul.yaml`,
  `oats-local.yaml`'s `settings` and any `--provider oats.core` you script.
  How long `oats.core` stays valid is not decided yet: the design record
  proposes this release and one complete release after it, with its removal
  announced one release before. A file that names both ids
  is refused (below), so rename, never add. An existing home is unchanged: it
  keeps its `oats.core` module, its copy and hooks under
  `.oats/modules/oats.core`, and its record; `oats instance upgrade` moves it
  within `oats.core`, and a waiting claim's producer stays `oats.core`. See
  [The core's id](../capabilities.md#the-cores-id).

## Added

- **`aweb.core` in the framework package, with its window copy.**
  `oats.framework` ships the core as `aweb.core` (`compatibility.oats`
  `>=0.71.0-0`) and, for the window, the same files as `oats.core`
  (`>=0.49.0`), so an older kernel with this package resolves `oats.core` as
  before and refuses `aweb.core` by its floor. Both are version 3.1.0. The
  catalog maps `aweb.core` to `oats.framework`.
- **One core across both ids.** A declaration of either id at a level
  replaces the core of either id below it and keeps its own source and id;
  `off` under either id removes the inherited core. One file that names both
  is refused wherever a soul is composed or checked:
  `E_CAPABILITY_ALIAS_CONFLICT: <file> names both oats.core and aweb.core;
  keep aweb.core.` A home's start, restart and reads never meet it.

## Changed

- **The default core is `aweb.core`.** Onboarding and the docs write
  `defaults.capabilities: { aweb.core: { from: package } }`, and a standalone
  view's default is `aweb.core`, read as `oats.core` when the lock's package
  provides only that. A soul that selects `aweb.core` from a lock whose
  packages provide only `oats.core` gets `E_PACKAGE_MISSING`, which names the
  `oats.framework` release that first provides it.
