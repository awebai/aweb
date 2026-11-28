---
type: Lesson
title: Review a rewritten test suite by its assertions
description: When a change moves a test suite onto new infrastructure, a green run proves only that the new tests pass; diff each test's assertion count between parent and head mechanically, read every test that lost one, and check that host tooling mounted into containers does not tie the suite to the CI runner's platform.
tags: [lesson, review, testing, e2e, ci]
timestamp: 2026-11-28
---

A green run on a rewritten suite shows that the new tests pass. It does not
show that they still assert what the old ones did. Reviewers of large test
moves otherwise accept "N passed" as fidelity evidence.

Observed in the review of an end-to-end rewrite that moved three apps'
journeys onto a Compose lane:

- An AST pass counted, per test, the `assert` statements and `pytest.raises`
  blocks at the parent commit and at the head, across the rewritten
  directories. No test had disappeared; three had fewer assertions.
- Reading only those three took minutes. Most of the drops were fixture
  `is not None` checks. One was a liveness assert: without it an immediate
  failure became a 30-second timeout. The author restored it.
- One invariant had changed how it observed the system, from a recording proxy
  to the app's own access log. That needed a side-by-side read to show the new
  form was at least as strong; it also gained a positive control.
- The new infrastructure mounted a host-built `node` into a Linux container. It
  passed only because the CI runner matched the image's OS and architecture.
  The author switched to the image's own Node, confirmed on an arm64 host.

# How to apply

- For a test move or rewrite, diff per-test assertion counts (asserts plus
  `pytest.raises`) at parent and head, and list lost and renamed tests. Read
  every test whose count fell; the count turns a thousand-line review into a
  handful of targeted reads.
- A count that held is not proof either: where an assertion changed how it
  observes, compare old and new side by side for strength.
- When the rewrite mounts host tooling into containers, ask which OS and
  architecture each mounted binary was built for, and prefer the image's own
  toolchain.
- The elimination route is a checked-in assertion-count diff that a review or
  CI job can run on test moves; until one exists, this is a review habit.

This complements
[review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md),
which covers a change's existing callers and old-contract tests, and
[a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md),
which covers whether a passing check can fail at all. Neither covers a
rewrite's own lost assertions.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-split-review, 2026-11-28;
notes/review-a-rewritten-test-suite-by-its-assertions.md. One review; the
restored liveness assert and the arm64 confirmation are source-reported.
