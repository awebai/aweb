---
type: Lesson
title: A refusal in a proof run is a finding, not a script gap to patch
description: When a focused proof refuses because its environment lacks an input the code under test demands, compare with the real gate lane's environment, read from the lane's own runner at the exact SHA, before changing anything; if the lane lacks the input too, the refusal is a landing defect to report to the author, and a green rerun after supplying it proves only the patched environment.
tags: [lesson, testing, gate, proof, environment, evidence]
timestamp: 2026-11-28
---

# The discovery

A focused proof that dispatch wrote for a seat's change refused in its AWID
half: `PostgresNotSelected: TEST_DB_HOST and TEST_DB_PORT unset`. Dispatch
read it as a missing export in its own proof script, set the two variables,
reran green and sent the receipt.

The next composed gate failed on exactly that error, with nine setup errors in
the change's new fixtures. The gate's test-egress runner provides only the
`PG*` variables, and the change's fixtures demanded `TEST_DB_HOST` and
`TEST_DB_PORT`. The refusal had been the real result: the change could not
pass the gate. The patched proof hid it until the composed gate, which cost a
gate run of about 45 minutes, dropping the change from the stack and
rebuilding the composition. The author's fix made the runner publish the two
variables.

# How to apply

- Write proof and diagnostic commands to reproduce the gate lane's
  environment, not to make the test pass. Take the environment from the lane's
  own runner at the exact SHA (`scripts/test-egress/docker.py`, and `run_lane`
  in `scripts/candidate-docker-gate.sh`), never from what the failing test
  asks for.
- When a proof refuses on a missing input, compare with the lane first. If the
  lane lacks it too, report the refusal to the author as the result, before
  any rerun.
- If you change the environment anyway to get further, say so prominently in
  the receipt, as a limit on what the green result proves.

This applies the rule in the
[evidence and reproduction standard](/aweb-expert/decisions/evidence-and-reproduction-standard.md)
that a later successful controlled invocation does not explain an earlier
refusal. It extends
[a test result belongs to the bytes that ran](/aweb-expert/lessons/a-test-result-belongs-to-the-bytes-that-ran.md)
from the bytes to the environment they ran in. The durable fix would be proofs
that call the lane's own runner instead of hand-written environments; until
then this is a habit. It covers proof and diagnostic commands written by
dispatch, not the gate itself, and rests on one incident.

The coordinator confirmed the lesson ("a refusal in a proof is a finding"),
source-reported. Checked by the harvester in aweb: on main the test-egress
runner sets `PGHOST` and not `TEST_DB_HOST`, and the author's fix commit
508e0c65f6 is on the change's branch.

Evidence: OKF proposal from aweb-expert/aweb-expert-gate-dispatch, 2026-11-28; notes/a-refusal-in-a-proof-is-a-finding.md.
