---
type: Lesson
title: A deleted test leaves its name in scripts
description: Gate scripts and Makefile targets name tests, as go test -run filters and as mutation evidence; a filter whose name is gone passes silently, so a change that deletes tests greps scripts/ and the Makefile for every deleted name and runs the candidate suite's whole checks stage, not a remembered list, before review.
tags: [lesson, removal, testing, gate, go]
timestamp: 2026-11-28
---

Deleting a test does not delete the places that name it. Two of the E1
removals in November 2026 showed both ways that goes wrong.

- **Silent pass.** `scripts/check-setup-surface.sh` ran four named tests through
  one `go test -run` alternation. E1.7 deleted two of them, and the check kept
  passing while running only the other two. `go test -run` gives no failure for
  a name that matches nothing, and inside an alternation that still matches
  something it gives no signal at all.
- **Red gate.** The federation-authority mutation harness names tests as its
  mutation evidence. After E1.4 deleted two of them, the gate's checks stage
  failed on it.

The same E1.4 head had also reached the gate red on the product-table write
check: deleting tests that wrote product tables lowers the measured counts, and
the checker ratchets, refusing a ceiling left above the measured count. The
author's local check set was a remembered list that did not include it.

# How to apply

- Before review of any change that deletes tests, grep `scripts/` and the
  `Makefile` for every deleted test name, and remove or replace each entry in
  the same change. A green run of a named-test check is not evidence that each
  name still exists.
- Run the candidate suite's whole checks stage as the local pre-review check
  set: the `checks()` list in `scripts/candidate-suite.sh`, through the focused
  form `docs/release.md` gives. Skip only the targets that need the gate's
  Docker image, and say which were skipped. Do not rely on a remembered subset.
- Lower the product-table write ceilings in the same head when deleted tests
  wrote product tables.

The elimination route is a check that refuses a named test filter matching no
test. The open coordinator harvest "Hand-back evidence includes the gate's
checks" asks for the checks stage on the exact head from the coordinator's
side; this lesson is the author's side and the removal-specific part. See also
[focused proof includes the contract guards](/aweb-expert/lessons/focused-proof-includes-the-contract-guards.md).

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-e1-removals, 2026-11-28;
notes/removal-checks-include-product-table-ceilings.md. Checked by the
harvester: a606c07a79 on the main-merge branch (not yet on main at a7280d6d6)
drops the two deleted tests from the setup-surface check, and the `checks()`
stage on main lists check-product-table-writes and
test-federation-authority-mutations. The gate failures at 133c3687cd and
d214a414f0 are the source's report and were not rerun.
