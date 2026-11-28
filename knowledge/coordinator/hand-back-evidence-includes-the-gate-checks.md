---
type: Lesson
title: Hand-back evidence includes the gate's checks
description: Before a head goes to the composed gate, the author's evidence includes the gate's static and checks stages on that exact head, not only a green test target and a verified clean merge; a test that needs a direct product-table write gets a reviewed, marked fixture for a state the reviewer confirms is unreachable.
timestamp: 2026-11-28
---

A green test target and a clean merge whose three-dot diff matches the reviewed
diff do not show that the gate will accept a head. The gate's static and checks
stages run repository scripts that no test target runs, such as the
product-table-write scanner and its ceilings ledger. A head handed over without
their output can be refused there. The coordinator then learns it from the gate's
test seat, and the cost is an extra author round, an extra review round and a
re-merge by any dependent head.

## How to apply

- In the brief and in the merge-evidence request, ask for the output of the
  gate's static and checks stages on the exact head as well as the test target.
  `docs/release.md` gives the focused form
  (`AWEB_CANDIDATE_STAGES='checks unit' make candidate-gate`); the stage lists
  themselves are in `scripts/candidate-suite.sh`.
- Do not hand a head to the gate until that output is in hand for that head. A
  changed head needs new output.
- When a test seems to need a direct product-table write, the fix is a product
  path or shared builder. A write is kept only in a reviewed, marked fixture for
  a state the product genuinely cannot produce (historical, corrupt or
  interrupted), and the reviewer confirms that the state is unreachable.
  Marking the writes in place or making the inserts idempotent does not pass;
  a marked-write ceiling can rise only in a migration-named file. The rule is
  `docs/test-product-state.md`.

This extends to every head the rule in
[lane trains share main](lane-trains-share-main.md) that a landing request
carries a green checks stage on the exact head. It rests on one case, but the
checks stage is a standing gate stage.

Related: [main CI is a separate signal](main-ci-is-a-separate-signal.md),
[resolve full review anchors before integration](resolve-review-anchors-before-integration.md).

## Provenance

On 2026-11-28 two reviewed, ACKed heads (aweb-adrj.18 and .19) merged cleanly
and passed their test target, then failed the gate's product-table-write check
with six unmarked writes in new tests. The fix replaced them with product paths
plus one migration-named corruption fixture; it was ACKed and landed at aweb main
0b30ddc.

Evidence: OKF proposal from coordinator/approval-service, 2026-11-28;
notes/gate-check-scripts-belong-in-the-hand-back-evidence.md.
