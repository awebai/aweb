---
type: Lesson
title: A harness must be shown to fail
description: A red is evidence only if its failure text names the property; a zero is evidence only if the detector was shown positive on the real pattern in a separate invocation; a validated detector is still not a valid experiment until removing the fix makes the harness go red.
tags: [lesson, verification, review, testing]
timestamp: 2026-11-28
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
- A surviving mutant shows that the controls do not distinguish a case, not
  that the mutated code is redundant. Before deleting code because its removal
  survived, look for a state the controls do not build that would distinguish
  it, such as a non-default ACL. Delete only when no such state exists;
  otherwise add the control. Added 2026-11-28: a Postgres write-authority
  check lost its owner seeds because their removal survived under default
  ACLs, and they came back when a reviewer showed an owner can revoke its own
  privileges
  ([a Postgres write-authority proof is a writer closure](/aweb-expert/lessons/a-postgres-write-authority-proof-is-a-writer-closure.md)).
  Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
  2026-11-28; notes/indirection-is-per-writer-not-per-owner.md.
- The harnesses most likely to lack all of this are the ones that are not tests:
  log greps, process counts, exit-code checks, read-backs, roster queries.

# Review standard

Any verdict citing a harness carries one of two lines: "the fix was removed and
it redded, at these assertions" or "I did not check whether this harness can
fail." Silence is not acceptable.
