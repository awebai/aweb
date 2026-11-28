---
type: Lesson
title: A timeout traceback cannot tell a blocked event loop from a silent server
description: An asyncio timeout on a Postgres wait is cancelled in the same awaiting frame whether the server was silent or the event loop was blocked; per-interval container CPU at the failing second (runner user CPU high, Postgres quiet) separates them, and suite averages hide it.
tags: [lesson, debugging, asyncio, flaky-tests, gates, measurement]
timestamp: 2026-11-28
---

Learned on 2026-11-23 from a one-off timeout in `test_team_key_pinning` on a
gate run (receipt d987519f, at eeb7fb71ee). The traceback showed a cancelled
wait on Postgres, which reads as a silent server. A Python 3.12 experiment
showed that the frame is the same in both cases: a timeout that fires while
the server is silent, and one that fires late because the loop was blocked,
are cancelled in the same awaiting frame.

# What separates them

- **Time the failure to the second.** The signed request headers in the
  traceback carry a wall-clock time.
- **Read per-container CPU at that second.** The gate VM samples each
  container's resources every 5 s (`memory.jsonl` in the run's evidence). A
  runner burning user CPU with almost no system time while its Postgres is
  quiet points at the test process, not the server.
- **Do not use averages.** Averaged over a suite, the spike disappears.

Later evidence (577ee949, the same day) found a 4.434 s generation-2 garbage
collection in the same test function, so a full collection is the likely
cause of that stall. A synthetic benchmark (0.28 s for 12 million objects) had
earlier argued against it. Measure a collection on the real heap before
ruling it out. The cause was not confirmed further.

The traceback still names the step that waited, which is worth logging (see
[equal nested timeouts hide the step that waited](/aweb-expert/lessons/equal-nested-timeouts-hide-the-step-that-waited.md));
it cannot say whether the loop was free to run it.

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-11-28;
notes/timeout-trace-cannot-tell-blocked-loop-from-silent-server.md. The
experiment and measurements are source-reported.
