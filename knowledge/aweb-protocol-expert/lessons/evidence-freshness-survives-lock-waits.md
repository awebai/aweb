---
type: Lesson
title: Evidence freshness must survive lock waits
description: Moving a remote authority lookup out of a transaction must not move the freshness decision before the wait; carry the producer's original expiry across the lock wait and check it after acquiring the lock, never restarting a window on receipt, cache hit or lock acquisition. Recheck after the last write, just before commit, and in the test confirm the request is blocked on the lock before changing the evidence.
tags: [lesson, authority, freshness, concurrency, naapp]
timestamp: 2026-11-29
---

Moving a remote authority lookup outside a transaction solves network work
under a row lock, but opens a gap between observing the evidence and using it.
A queued row lock can consume the whole freshness window. The two-phase check
ruled for capability links on 2026-10-21 came with binding conditions from the
security reviewer: freshness comes from the facts' own expiry, never from call
time plus a fixed window, or a cache hit could stretch staleness to twice the
window; and the second phase reads the clock after acquiring the lock, through
an injectable clock.

# How to apply

- Carry the producer's original, scoped evidence and its expiry across the wait.
  Check it locally at the point of locked use.
- Never start a fresh window on receipt, cache hit or lock acquisition; that
  silently extends evidence the producer never renewed.
- The test must show the operation really waited on the database lock, advance
  the evidence clock during that wait, and check that it refuses afterwards. An
  already-expired input misses the ordering question, and sleeping without
  proving the lock wait leaves it ambiguous.
- **Confirm the wait before changing anything.** Hold the effect lock in
  another transaction, start the request, then poll `pg_stat_activity` until
  a backend in the test's database shows `wait_event_type = 'Lock'`, and fail
  the test if none does. Only then apply the change under test (expire the
  evidence, apply the deny) and release the lock. A sleep-then-assert test
  can pass while the request is still in admission, before the lock, and the
  protocol reviewer refused that shape.
- **Put the recheck after the last write, just before commit.** A refusal
  there rolls the whole effect back, and the check covers every wait in the
  transaction, including ones nobody listed: an insert into a unique index
  waits on a conflicting uncommitted insert just as a `FOR UPDATE` waits on a
  row. A recheck placed after one named lock misses the waits that follow it.

The mechanisms are in `docs/page-links.md` and `docs/app-registry.md`; this
records the design rule. The same gap appears in
[lock order in authority and approval transactions](/aweb-expert/lessons/lock-order-in-authority-and-approval-transactions.md)
("recheck after every blocking wait").

# Provenance

Harvested 2026-10-25 from seat `aweb-protocol-expert-pages-design` (note
`authority-proof-ages-while-waiting.md`; security reviewer 68e1e1d0).

The two rules on confirming the wait and placing the recheck come from the
member-standing consumer (B5(d), aweb-aeal.5.4), where the protocol reviewer
found both after the happy-path tests passed. The fixes recheck standing
before commit in reservation acquire and the room post (9b71ff3d51), and the
test waits for the `Lock` wait (7f0d1bb866). On 2026-11-29 both commits were
on the source's review branch, not on aweb main.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-11-29; notes/held-lock-test-confirm-the-wait.md.
