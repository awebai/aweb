---
type: Lesson
title: Keep control-run output as it runs
description: An author's RED, GREEN and guard-removal controls are evidence a reviewer asks for by location; a summary line in a handback is not a receipt and a later rerun at another SHA is different evidence, so tee each control run's full output to a named file, with its SHA and environment, while it runs.
tags: [lesson, testing, review, evidence, tdd]
timestamp: 2026-12-03
---

On a naapp head the author ran the TDD controls locally (the new tests red
before the change, green after it, and red again with only the new guard
removed) and reported them in the handback, but kept only a one-line summary
of one red run. The reviewer asked for the retained control receipts. None
existed, so it could verify CI but not the controls, and it ACKed with the
controls attributed to the author's summaries only.

Running the controls again later does not repair this. A rerun happens at
another SHA, possibly with another interpreter or database, so it is different
evidence, not the missing receipt.

# How to apply

- Tee each control run's full stdout and stderr to a named file under the
  instance's `reports/` at the time it runs: RED, GREEN, and each red with only
  the new guard removed.
- Record in the same file the exact SHA (or working patch), the interpreter
  and its version, and the database and Redis the run used.
- Name those file paths in the handback and in the review request, beside the
  summary counts.
- Quote the failing assertions from those files, as
  [a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md)
  requires, and bind each file to the bytes it ran, as in
  [a test result belongs to the bytes that ran](/aweb-expert/lessons/a-test-result-belongs-to-the-bytes-that-ran.md).

This is how the author meets the evidence rule in
[evidence and reproduction standard](/aweb-expert/decisions/evidence-and-reproduction-standard.md)
(a test at an exact SHA, command and output) for runs a reviewer cannot repeat.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-03;
notes/retain-control-run-output.md. The reviewer's request (1e523874) and its
ACK with the controls attributed to the author's summaries (bcbfd934) were
on naapp#106.
