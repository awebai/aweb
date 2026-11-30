---
type: Lesson
title: A lane witness gets past request validation and is red on the parent for the lane reason
description: A test that shows a route moved from one authentication lane to another must send a body the route accepts and assert that route's own post-authentication outcome; a route that validates its body before it authenticates gives a malformed body the same 422 on both lanes, so the witness is green on the parent, and a list of acceptable statuses hides it. Show the red on the parent by its refusal code.
tags: [lesson, testing, authentication, standing, review]
timestamp: 2026-11-30
---

When install-admin acts (app-request decline, app reverify, app uninstall)
moved from the standing lane to the live certificate lane, their witnesses
sent an empty body `{}` and accepted any of 400, 403, 404, 409 or 422. The
reverify and uninstall handlers read and validate their `ExpectedGeneration`
body before they authenticate the caller, so `{}` got the same 422 on both
lanes. The witnesses passed on the parent, before the move, and proved
nothing; the broad status list made that invisible.

# How to apply

- **Send a body that passes the route's own validation.** Read the route and
  find where it validates input relative to where it authenticates; do not
  assume authentication runs first. Here the fix sent
  `{"expected_generation": 1}`.
- **Assert the route's specific post-authentication outcome**, status and
  code: here the decline's missing-request 404 and reverify and uninstall's
  403 `admin_required` for a non-admin member. Never a list of acceptable
  statuses, which accepts the pre-authentication failure too.
- **Show the red on the parent for the lane reason.** Run the witness on the
  commit before the move and check that it fails with the old lane's refusal
  code (here 401 `standing_required` for all three), not merely that it fails.
  A red for any other reason does not show the move.

This is a case of [a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md)
(a red is evidence only if its failure names the property) and of
[tests exercise the real authority](/aweb-protocol-expert/decisions/tests-exercise-the-real-authority.md):
a request stopped by validation never reaches the authority the test is
about.

**Limit:** one observed case, on routes whose handlers validate the body
before authenticating. The source attributed the order to FastAPI resolving
the body before the authenticating dependency; on these routes authentication
is a call inside the handler, after the body is parsed, so the order is the
route's, and each route must be read.

**Status (verified 2026-11-30):** the fix is commit ea8f2244c0 on aweb
`one-organisation`, in `server/tests/test_standing_gate_http.py`
(`test_install_admin_acts_keep_their_live_lane_without_a_statement`). Its
review ACK is source-reported.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-11-30; notes/lane-witness-must-pass-validation.md.
