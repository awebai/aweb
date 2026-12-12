---
type: Decision
title: The pair flag is process-local
description: Under the native pair the framework kernel learns it was started by the pair's launcher from a module-level flag the launcher sets before importing the CLI, never from an environment variable a hook or agent could set; an env variable and pointing OATS_CLI_BIN at the launcher were rejected. A nested kernel keeps an inherited OATS_NODE_BIN only when it equals its own process.execPath.
tags: [decision, framework-bundle, interpreter, native-pair, environment]
timestamp: 2026-12-06
---

**Status (verified 2026-12-06):** implemented in `framework/aweb-framework`
and `framework/lib/framework-pair.mjs` on the review branch
`agents/aweb-protocol-expert-bundle-entry` (8f7eaa2f). Neither file was on
`one-organisation` (f1d46ac08). If the branch does not land, or the pair's
interpreter rule changes, this decision is superseded with it.

# Decision

- Under the native pair, the kernel's interpreter is the `ABS_NODE` the pair
  proved, as given: `kernelNode()` and every Node child use it, with no `PATH`
  or opt-link substitution and no "unstable path" warning.
- The kernel learns it runs under the pair **in the process**: the launcher
  calls `enterFrameworkPair()` before it imports `bin/oats.mjs`, and
  `kernelNode()` reads `isFrameworkPair()`. ESM module state is one instance
  per process, so nothing outside the process can set it and no child
  inherits it.
- A nested kernel (one a hook starts, not flagged) keeps an inherited
  `OATS_NODE_BIN` only when it equals its own `process.execPath`, with no swap
  and no warning. An environment variable is acceptable for this one purpose
  because it cannot make the kernel run a different file.

# Rejected

- **An environment variable as the pair signal.** Any hook or agent could set
  it for a child and switch off the interpreter rule.
- **Pointing `OATS_CLI_BIN` at the launcher.** The launcher has no shebang, so
  a consumer that executes `OATS_CLI_BIN` directly (oats.okf) would break.
- **For the nested kernel, "never replace a canonical execPath that passes the
  ownership rule".** It would copy the native side's ownership rule into the
  framework, two implementations in two languages that drift, and it would
  change kernels outside the pair. The chosen rule relies on
  `process.execPath` being canonical, which the source measured on macOS
  through a symlink and through a `PATH` name.

Do not "simplify" the flag into an environment variable.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry,
2026-12-06; notes/pair-signal-is-in-process.md. The rule is the release
maintainer's interpreter rule (40c641b2) as corrected (379fc95b, relayed by the
OATS integration coordinator), and the nested-kernel choice is the
maintainer's; these are agent rulings, **source-reported**, not read by the
harvester. The harvester read `framework/lib/framework-pair.mjs`,
`framework/aweb-framework` and `kernelNode()` in `framework/lib/stable-node.mjs`
at 8f7eaa2f.
