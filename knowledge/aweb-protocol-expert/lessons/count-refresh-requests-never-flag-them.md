---
type: Lesson
title: Count refresh requests, never flag them
description: A "please refresh" signal served by a bounded background loop is a counter, not a boolean; a read serves only the requests made before it started, because a flag cleared after an await loses a signal raised during the read, and one cleared before a cooldown check loses a signal raised during the cooldown.
tags: [lesson, concurrency, asyncio, background-refresh, fail-closed]
timestamp: 2026-11-29
---

A request path that finds its cached evidence wrong (for example a signature
that fails under the cached key) asks a background follower to refresh. The
follower reads at most once per cooldown. A boolean "refresh requested" flag
loses requests in two ways, and both pass every happy-path test.

# How a flag loses a request

- **Cleared after an await.** The loop reads the flag, awaits the read, then
  clears the flag. A request raised while the read was in flight is cleared
  with it, though the read started before the request existed and cannot
  answer it.
- **Cleared before the cooldown check.** The loop takes and clears the flag,
  then finds the cooldown has not passed and skips the read. The request is
  gone, and nothing reads until the next request.

In both cases the verifier keeps refusing on stale evidence until something
unrelated raises the signal again. The protocol reviewer found each one with
an exact probe, after the tests passed.

# How to apply

- Keep two counters: requests made, and requests served.
- Before a read, note the requests count. When the read actually runs,
  advance served to that noted value only, never to the current count.
- A read skipped by the cooldown serves nothing. A failed read leaves the
  requests pending.
- Test it: raise a request while a read is held in flight, and one during
  the cooldown, then check that a further read runs for each.

The same consumer's clock follows the companion rule in
[a clock fault stays latched until requalified](/aweb-protocol-expert/lessons/a-clock-fault-stays-latched-until-requalified.md).

Found in the B5(d) member-standing consumer (aweb-aeal.5.4) and fixed in
57b30ba496 (the cooldown) and acba0535d9 (the counter). On 2026-11-29 both
commits were on the source's review branch, not on aweb main.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-11-29; notes/latch-clock-faults-and-count-refresh-requests.md.
