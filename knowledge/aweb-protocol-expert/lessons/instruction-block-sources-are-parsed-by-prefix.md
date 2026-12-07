---
type: Lesson
title: Instruction block sources are parsed by prefix
description: The OATS kernel tells capability injects from its own AGENTS.md blocks by the "capability:" prefix of the block source, and the released Desktop reads "capability:<rest>" as a capability id; a new block kind never reuses that prefix and carries its provenance in a separate field.
tags: [lesson, oats, agents-md, compatibility, released-clients, naming]
timestamp: 2026-12-07
---

Found on 2026-12-07 in review of a change that gave the kernel's closing
briefing blocks a capability's provenance. One design round proposed renaming
them `capability:<id>:…`. That name would have dropped the blocks silently in
the kernel and mislabelled them in the released Desktop.

# Why

- **The kernel.** Spawn, soul composition and instance upgrade keep the
  kernel's own blocks with `!source.startsWith("capability:")` and treat every
  `capability:` source as a capability inject, which materialization rewrites
  from each module's own inject file. A kernel block named `capability:…` is
  filtered out of the kernel's set and never written back.
- **The released Desktop.** Its instruction view matches
  `/^capability:(.+)$/` first and offers to open whatever follows as a
  capability. A released client is a permanent constraint
  ([released clients are a permanent constraint](/aweb-protocol-expert/decisions/released-clients-are-a-permanent-constraint.md)):
  the Desktop is frozen-line only since December 2026, but the released builds
  stay in the field.

# The rule

- Before agreeing a name for a new block source, grep the kernel and the
  released readers for how they parse source prefixes.
- A new kind uses a prefix those readers treat as "other" (they fall back to a
  raw label). Any extra provenance goes in a separate field. The landed change
  kept `kernel:instance-boundary` and `work-mode:<mode>` and added a
  `capability` field beside `file`.

Verified on aweb one-organisation at 4ec836e5e: the prefix filter is in
`framework/lib/core.mjs`, `framework/lib/soul-composition.mjs` and
`framework/lib/instance-upgrade.mjs`; the regex is in
`framework/packages/desktop/renderer/soul-instructions.mjs`; the two sources are
in `framework/lib/work-briefing.mjs`. That the released Desktop builds carry the
same regex is the source's report. The prefix filter is the check a test
cannot make for a name nobody has chosen yet, so the grep is the route until
the kernel keys on the `capability` field.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry, 2026-12-07; notes/released-readers-key-on-block-source-prefix.md.
