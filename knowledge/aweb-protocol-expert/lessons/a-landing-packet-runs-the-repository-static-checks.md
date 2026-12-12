---
type: Lesson
title: A landing packet runs the repository's static checks
description: Before an aweb head goes to the coordinator, run the repository's Makefile check targets that CI runs, not only the package tests and the landing scanner; a client call to a new hosted endpoint needs its design section and exactly one baseline entry in check-private-boundary, and test fixtures must not mint endpoint-shaped literals.
tags: [lesson, landing, ci, static-checks, private-boundary, review]
timestamp: 2026-12-06
---

The O8 hosted team create head had both area ACKs, a green package run and a
landing scanner output identical to the base. The coordinator still returned
it at landing, which cost a review round. `make check-private-boundary`
refused the new hosted endpoint literal, and also a test's synthetic redirect
target under the same path. The author had read the team rule's "the
repository's static checks pass" as the landing scanner. It means the
repository's own check targets, the ones CI runs.

# How to apply

- **Run the CI check targets before the packet.** CI's test workflow runs
  `make check-private-boundary` and `make check-product-table-writes`. The
  source also ran `check-aw-frozen`, `check-generated-copies` and
  `check-awid-site-docs`. If a check fails on something the head does not
  touch, show that the base fails it too.
- **A new hosted endpoint goes through the boundary in the same review.** Any
  head that adds a client call to a hosted `/api/v1` route needs two things.
  First, a section in `docs/design/aweb-cli.md` that documents the exact
  dependency: route, closed body, signer, answers, refusals, one attempt,
  confirmation and operator responsibility. Second, exactly that one literal
  in the `check-private-boundary` baseline, with a comment citing the section.
  The precedent is a4b2ab7b99. The baseline lists exact routes, never a
  prefix.
- **Fixtures use ordinary paths.** Point test redirect targets and other
  synthetic URLs at paths that are not endpoint-shaped, so a test never adds a
  literal the boundary check has to account for.

The check already runs in CI, so the lesson is about when to run it: before
the packet, not after the coordinator returns the head. It is one instance of
[focused proof includes the contract guards](/aweb-expert/lessons/focused-proof-includes-the-contract-guards.md).

**Status (verified 2026-12-06):** f1d46ac087 added the design section and the
`/api/v1/organisations/teams` baseline entry and moved the fixture. It is on
aweb `one-organisation`.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-06; notes/landing-packet-runs-the-repository-static-checks.md.
