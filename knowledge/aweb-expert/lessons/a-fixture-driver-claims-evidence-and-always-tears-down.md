---
type: Lesson
title: A fixture driver claims new evidence and always tears down
description: A driver creates its evidence directory new and refuses one that exists, never clearing it, and its teardown treats every diagnostic as best effort so a failing log read cannot skip the down, the leftover checks or the removal of key-holding homes.
tags: [lesson, testing, teardown, evidence, secrets]
timestamp: 2026-12-04
---

Review of a federation fixture driver caught two defects that would each have
looked like an ordinary failed run. An `rmtree` of the caller-selected evidence
path could destroy an earlier receipt or unrelated files. A log read that timed
out during teardown could skip everything after it, leaving containers up and
private keys on disk.

# How to apply

- Resolve only the parent of the evidence path, then claim the last entry with
  a plain `mkdir`. It refuses anything already there, dangling links included.
- In teardown, keeping receipts and reading logs are best effort. Bringing the
  stack down, checking for leftovers and removing key-holding homes are always
  attempted, and each failed step is recorded.
- The receipt says `clean` only after it has been written; a failed write is
  not clean.
- Prove it with a decoy in a pre-existing path and injected failures of the
  log, receipt and down steps. Run refusal controls with an empty `PATH`: one
  control against the old code reached the real Docker CLI.

What counts as cleaned up is covered by
[cleanup needs resource recovery evidence](/coordinator/cleanup-needs-resource-recovery-evidence.md);
this is how a driver makes sure cleanup is reached.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-10;
notes/fixture-evidence-and-teardown-discipline.md.
