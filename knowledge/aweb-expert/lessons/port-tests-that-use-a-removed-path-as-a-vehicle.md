---
type: Lesson
title: When removing a feature, port the tests that only used it as a vehicle
description: A test that reaches a general property (retirement, locking, serialisation) through the feature being removed is moved onto a surviving path with its expected outcome re-derived there, not deleted with the feature's own tests; name the ported tests in the review request.
tags: [lesson, testing, removal, review]
timestamp: 2026-11-29
---

The team's rule "remove what nobody uses: delete it with its tests and docs"
reads naturally as "delete every test that mentions it". Some of those tests
are not about the feature. They reach a general property through it because
it was a convenient way in. Deleting them drops real coverage silently, and
the rule never to delete a failing test does not catch it, because these tests
pass.

In one removal of an approvals presentation path, eleven tests mentioned the
path. Eight tested the path itself and went with it. Three tested retirement
against a decision: a retired candidate stays out after re-designation, a
retirement during the ceremony stops the decision, and a decision waits for a
retirement in flight. They used the removed path only because it named the
candidate directly, and they were the only coverage of retirement serialising
with a decision. They were ported to the surviving link path. The expected
refusal changed, from an approver-retired refusal to a link-unavailable one:
on links, retirement revokes the link in the same transaction, and the link
is rechecked under the row lock before the candidate is. The property they
protect stayed asserted: the approval stays pending and the other candidate
stays live.

# How to apply

- Sort every test that mentions the removed feature into two kinds: tests
  about the feature, which go with it, and tests that reach something else
  through it, which are ported.
- Port each vehicle test to a surviving path that reaches the same property,
  and re-derive its expected outcome there from that path's code. Do not copy
  the old expectation; the refusal may legitimately come from a different
  layer.
- Name the ported tests and their changed expectations in the review request,
  so the reviewer checks that the property is still asserted.

Related: [review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md),
[lock order in authority and approval transactions](/aweb-expert/lessons/lock-order-in-authority-and-approval-transactions.md).

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-11-29;
notes/port-tests-that-use-a-removed-path-as-a-vehicle.md. Observed in naapp
#97 (head 68adb575a); the passing approvals suite and the test counts are
source-reported, and the review of that change was pending when the lesson
was proposed. One observed case.
