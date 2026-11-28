---
type: Lesson
title: Equal nested timeouts hide the step that waited
description: When every bound on a read path is the same and the refusal is mapped to a status without a log line, a one-off CI stall leaves nothing to diagnose; log each refusal at its source with its code and elapsed time, and attach the traceback for timeouts and unreachable servers only, since it runs down to the await that was waiting.
tags: [lesson, debugging, logging, timeouts, flaky-tests, ci]
timestamp: 2026-11-28
---

Learned on 2026-11-28 in aweb-aebn (naapp CI runs 46164486031 and
46182551677, local diagnostics at naapp main 5f222fcfe). Two one-off CI
failures returned 503 "authority unavailable" from an app's grant read and
hook read. On that path the outer `wait_for`, the freshness-cache refresh,
the resolver's request timeout and the egress guard's connect bound were all
5 s, so the outer bound always fired first and hid which inner step had
waited. The refusal code became a 503 with no log line. The CI logs held only
the 503. The stall's cause was not found before the work was frozen.

# What narrowed it cheaply

- **Test durations from the JUnit artifact.** The failing tests took about 5 s
  longer than normal (7.27 s against about 4.5 s, and 7.0 s against 1.4 s),
  and no other test in the run was slow. One bound fired; general slowness
  and a too-tight test window are ruled out.
- **A scratch pytest plugin timing each layer of the read** (directory, DNS,
  send, reach). It turned local reproduction attempts into evidence: no read
  over 0.8 s in 946 tests.
- **pytest captures stderr.** The first version of that plugin wrote to stderr
  and reported nothing. Write diagnostics to a file, and check that the plugin
  fires on a known-failing test before trusting a clean run
  ([a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md)).

# How to apply

- Log a refusal where it is decided, with the team, the code and the elapsed
  time, before it is mapped to a status.
- For timeouts and unreachable servers, add the traceback (`exc_info`). The
  exception chain of a `wait_for` or cache-refresh timeout keeps the cancelled
  task's frames down to the exact await, for example the TLS receive of the
  response headers, even through `asyncio.shield`.
- Attach the traceback to those codes only. A parse error can quote parts of
  an answer, which must not reach the log.
- Nested bounds that are all equal cannot say which step ran out. Prefer an
  outer bound that leaves the inner one room to fire and name itself.

The elimination route is the logging itself, in the code that maps refusals
to statuses; this lesson stands until that lands. The traceback names the
step that waited, not whether the event loop was free: see
[a timeout traceback cannot tell a blocked loop from a silent server](/aweb-expert/lessons/a-timeout-traceback-cannot-tell-a-blocked-loop-from-a-silent-server.md).
Where [elapsed time is a test input](/aweb-expert/lessons/elapsed-time-is-a-test-input.md)
injects latency to reproduce a timing flake, this makes a stall observable
when it cannot be reproduced.

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-11-28;
notes/equal-nested-bounds-hide-the-waiting-step.md. Timings and run counts are
source-reported.
