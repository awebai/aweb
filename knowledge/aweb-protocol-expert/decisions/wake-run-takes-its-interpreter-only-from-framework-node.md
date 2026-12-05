---
type: Decision
title: Native wake run takes its interpreter only from --framework-node
description: aweb wake run (standing wake v2) refuses with wake_service_path at step interpreter when no --framework-node is given, in a foreground run as in a managed one; only wake service install selects node from PATH, and it pins that interpreter in the program. A foreground PATH fallback was rejected. Implemented on a review branch, not yet on one-organisation.
tags: [decision, aweb-cli, wake, standing-wake, interpreter, framework-bundle]
timestamp: 2026-12-05
---

**Status (verified 2026-12-05):** implemented in commit `c8151c9e1` ("wake run
v2: run the release's proved framework, never oats or node from PATH",
aweb-adyk.2.2) on the review branch `agents/aweb-protocol-expert-bundle-entry`.
It was not an ancestor of `one-organisation` at `05e372736`, where
`docs/design/aweb-cli.md` section 2.8.1 still carries the heading "proposed
amendment". If the branch does not land, or section 2.8.1 changes how the
interpreter is selected, this decision is superseded with it.

# Decision

- `aweb wake run` with no `--framework-node` refuses before it starts
  anything: code `wake_service_path`, step `interpreter`. It never falls
  back to the `node` on `PATH`, in a foreground run or in a managed one.
- Only `aweb wake service install` selects the interpreter: the `node` on the
  operator's `PATH`, resolved to its real path and checked. It pins that path
  in the program it writes as `--framework-node ABS_NODE`.
- A foreground operator passes the same `--framework-node` argument the unit
  carries, so the foreground program is the managed program.

# Why

Section 2.8.1 gives interpreter selection to `install` alone. It says no
environment variable feeds the interpreter, and that the worker and launcher
run `ABS_NODE` "never through a shebang or a `PATH` lookup". The design says
the argument binds the managed `wake run` and is silent on a foreground run.
This decision closes that gap the strict way: one selection point, and no run
whose interpreter differs from what the managed unit would use.

# Rejected

Selecting the `node` on `PATH` in a foreground run when the flag is absent,
as `install` does. It is a developer `PATH` fallback that the design
excludes: the foreground program would differ from the managed program, and
it would add a second selection point. Do not add it "for development"
because the required flag is inconvenient.

# The neighbour that stays

The launcher keeps a foreground- and test-scoped selector,
`AWEB_WAKE_FRAMEWORK_BIN` (the v2 table in section 2.8.1). It only relocates
a path. The relocated copy still goes through the same proof against the
executable's own binding, so it cannot change which framework runs. The
interpreter has no such selector, and a selector for it would be a new input
outside the design.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry,
2026-12-05; notes/wake-run-requires-pinned-node.md. The source reports an
installed-pair proof on the built pair `b7011ce6`: a run without
`--framework-node` is refused, and a poisoned `node` first on `PATH` never
runs. The harvester did not re-run that proof. It read the refusal in
`cli/go/aweb/cmd/aweb/framework.go` at `c8151c9e1`, and the interpreter rules
of section 2.8.1 in `docs/design/aweb-cli.md` at `05e372736`.
