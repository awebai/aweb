---
type: Lesson
title: A guarded effect keeps its attempt record after completion
description: An effect that must be recoverable after a lost answer writes an attempt record before the effect and keeps it after success; a resume record that is deleted on completion cannot tell this attempt's result from anyone else's, so "already exists" silently becomes adoption.
tags: [lesson, idempotency, recovery, identity, design]
timestamp: 2026-12-06
---

The plain local create's resume record looks like the one a guarded create
should reuse, and it cannot be. It is removed when the create finishes, so a finished
home looks the same whichever run made it. A retry after a lost answer would
take the existing-key fast path and adopt a home it did not make. A plain
"preflight, then effect" wrapper has the same hole.

# The shape that works

- Record the attempt as intended before the first effect, and as done, naming
  what was made, before answering. Keep it after success.
- Key it to everything that makes the attempt this one. The guarded create
  uses the binding, the attempt, the home and a hash of the exact intent bytes.
- Any state the record does not account for refuses and is left untouched.
- The unguarded fast path must be unreachable from the guarded path, and the
  unguarded command must not take over a guarded attempt.

# How to apply

Ask of any new guarded or idempotent effect: after success and a lost answer,
what on disk distinguishes my result from someone else's? Two mutations test
it: write no record before the effect, and adopt an existing result. Both must
go red.

The closed form for the create is in aweb's `docs/design/aweb-cli.md`, "The
guarded local create"; this concept records why the existing record was not
reused. Related:
[recover partial lifecycle actions from receipts](/coordinator/recover-partial-lifecycle-actions.md).

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-10;
notes/guarded-effect-needs-a-record-that-outlives-completion.md.
The record's shape was checked against aweb one-organisation; the mutation results are the source's report.
