---
type: Lesson
title: A harness must be shown to fail
description: A red is evidence only if its failure text names the property; a zero is evidence only if the detector was shown positive on the real pattern in a separate invocation; a validated detector is still not a valid experiment until removing the fix makes the harness go red.
tags: [lesson, verification, review, testing]
timestamp: 2026-12-05
---

Recorded by the OSS coordinator role on 2026-07-26 as the durable output of a
security-remediation epic: a handful of real code defects were found, and in the
same period nine failures in the team's own measuring instruments — each of
which would have produced a confident wrong answer, none caught by inspection.

# The rules

- A red is evidence only if its failure text names the property. Environmental
  failures present as timeouts and killed processes and cannot name a property.
  Quote the assertion text, never a pass/fail count.
- A zero is evidence only if the detector was shown positive on the actual
  pattern, repeatably, in a separate invocation; a control in the same
  invocation puts the literal into the searcher's own arguments.
- A validated detector is not a valid experiment. A passing control proves the
  instrument can see; only removing the fix proves the harness can produce the
  condition.
- The control you need depends on the claim's direction: an absence claim needs
  a known positive; a presence claim needs a known negative.
- A partial red is evidence; widening the mutation until everything reds
  destroys the information. Classify every non-red after predicting the
  sensitivity set: expected-sensitive-but-passed is a vacuous guard.
- The harnesses most likely to lack all of this are the ones that are not tests:
  log greps, process counts, exit-code checks, read-backs, roster queries.

# Review standard

Any verdict citing a harness carries one of two lines: "the fix was removed and
it redded, at these assertions" or "I did not check whether this harness can
fail." Silence is not acceptable.

# An expectation needs a producer

Added 2026-12-05. A federation probe expected rows in
`federated_message_deliveries`. The table existed in the server's schema, but
no server code wrote it, and the one test that read it asserted zero rows. Two
review rounds accepted the expectation and a gate run was spent failing on it.
Asserting the table empty would have been worse: it passes and judges nothing.

- Before a probe asserts that a store holds, or does not hold, something, find
  the runtime code that writes it in the exact source under test, migrations
  excluded. Cite that file and line in the review request.

# A case that did not run proves nothing

The same journey stopped at its first failure, so the other direction never ran
and the run said nothing about it.

- Make independent directions of a journey independent: each needs only its own
  provisioning, keeps its facts as soon as its sends answer, and reads after
  the sends.
- A direction that sends nothing records that it was not attempted, and why.
  Order cases by their data dependencies, not by list position.

# Provenance

Evidence for the two sections added 2026-12-05: OKF proposal from
aweb-expert/aweb-expert-naapp-egress, 2026-12-10;
notes/assert-only-what-the-product-writes.md. That only the migration named the
table was checked at server-v1.27.56; the runs are the source's report.
