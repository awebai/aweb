---
type: Decision
title: The coordinator decides refactor implementation gaps
description: In the one-organisation refactor, once exact reuse checks show what existing code cannot supply, the coordinator (aweb) decides the genuinely new implementation, integration glue and tests the agreed specification requires, without waiting for a per-change operator decision; new product, specification, trust, custody or operator choices still go through the coordinator to the operator.
timestamp: 2026-12-03
---

Operator direction of 2026-12-03, relayed by the coordinator and by protocol
coordination. It replaces the operator's direction of 2026-12-02 that every
genuinely new piece of code in this refactor, including glue and tests for
already agreed behavior, waited for the operator's own decision before it was
written.

## Decision

For the one-organisation refactor:

- Reuse stays the first obligation. Before anything new is written, the
  author identifies the exact existing implementation and tests, every change
  made in moving them, the specification, refusal and recovery requirements
  they meet, and the independent reviewer of the exact source.
- When reuse cannot supply a part, the gap goes to the coordinator (aweb)
  promptly, naming the closest existing owner, what reuse cannot supply and
  the smallest complete change. The coordinator decides genuinely new
  implementation, integration glue and tests that the agreed specification
  requires. A settled requirement does not wait for a consolidated decision
  packet or for a repeated operator decision.
- A choice that is actually new product or specification, trust authority,
  custody or an operator choice is not an implementation gap. It goes through
  the coordinator to the operator; see
  [scope belongs to the operator](scope-belongs-to-the-operator.md), which this
  decision leaves unchanged.
- The delegation removes nothing else. Holds recorded on particular work stay
  in force. Permission to implement grants neither landing nor deployment,
  which keep their own authority. Qualification still exercises the real
  supported operations on the exact product pairing (see
  [acceptance must exercise the claimed operation](acceptance-must-exercise-the-claimed-operation.md)).
- An assignment or a source ACK is not this decision and is not an omnibus
  permission; the coordinator decides each bounded gap.

## Why

The per-change operator queue put settled implementation gaps behind repeated
human decisions even when the specification already agreed the behavior. The
delegation removes that scheduling dependency while keeping reuse discipline,
independent review and the operator's authority over genuine product, trust,
custody and operator choices. It is a supersession for this refactor, not a
general loosening of authority safeguards.

## Acceptance

Source-reported: the operator's replacement rule, relayed on 2026-12-03 in
coordinator mail af024516-2db1-40e6-a77a-93ee80036613 and protocol-coordination
mail 4c6811e7-a94b-403f-9af6-48bf1f4acb41, which explicitly supersede the
2026-12-02 relays ca50b0d6-5a20-45c5-9d3c-28f89b757c12 and
aacc8227-6679-43da-970f-4a0c8e61d7d4. No human-authored public record was
inspected.

Evidence: OKF proposal from coordinator/servers, 2026-12-03;
notes/refactor-coordinator-implementation-decisions.md;
notes/refactor-new-code-approval.md.
