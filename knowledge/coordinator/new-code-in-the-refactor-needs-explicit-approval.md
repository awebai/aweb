---
type: Decision
title: New code in the one-organisation refactor needs explicit approval
description: In the one-organisation refactor and the representative pilot, exact existing source is inventoried, reused and independently reviewed; any genuinely new implementation, integration glue or test code needs the operator's explicit decision, routed through the coordinator, before it is written, even when its behavior is already specified, and no task, design, review or source ACK supplies that approval.
timestamp: 2026-12-02
---

Operator direction of 2026-12-02, relayed by the coordinator and reinforced by
protocol coordination. It supersedes earlier, broader lane instructions for
this refactor.

## Decision

For the one-organisation refactor and the representative pilot:

- Locate the exact existing implementation before writing anything. Reuse or
  copy it, and inventory its original source, every change made in moving it,
  and the matching specification, refusal and recovery requirements. The
  resulting bytes are independently reviewed, and qualification exercises the
  real supported operation on the exact executed bytes (see
  [acceptance must exercise the claimed operation](acceptance-must-exercise-the-claimed-operation.md)).
- When reuse cannot supply a part, stop before writing it and return the gap
  through the coordinator to the operator. The hand-back names the
  requirement, the existing implementations and tests inspected, where reuse
  stops, the smallest necessary change, and the current approval status.
- This covers integration glue and new test code too, including for behavior
  the specification already agrees.
- A task assignment, design decision, review finding or source ACK is not this
  approval, and approval is never granted retrospectively. In-flight work is
  preserved, and the portions still needing the decision are named.

## Why

Permission to deliver a behavior is not permission to invent an implementation
of it during this refactor. An agreed behavior or an implementation assignment
authorizes the source-reuse work; it does not stretch to new adapters or new
tests. Independent review judges a change once presented; it does not replace
the operator's boundary on what may be written in the first place.
Inventories, already-authorized copies, reuse of existing tests and review stay
productive while a genuine new-code choice waits.

## Scope

This holds for the one-organisation refactor and representative pilot only. It
is not a general approval rule for unrelated work. Who decides scope is
[scope belongs to the operator](scope-belongs-to-the-operator.md); this
decision adds the before-writing boundary for new code within agreed scope.

## Acceptance

Source-reported: the operator's direction relayed on 2026-12-02 in coordinator
mail ca50b0d6-5a20-45c5-9d3c-28f89b757c12 and reinforced by protocol
coordination mail aacc8227-6679-43da-970f-4a0c8e61d7d4. No human-authored
public record was inspected.

Evidence: OKF proposal from coordinator/servers, 2026-12-02;
notes/refactor-new-code-approval.md.
