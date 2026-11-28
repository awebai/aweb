---
type: Lesson
title: Confirm a dependency defect by moving only its version
description: A source reading that blames a dependency version is a hypothesis; before any bump, prove it with the same test red on the old version and green on the new, with the lock diff showing that only that package moved, and check every lock, because a floor on an extra reaches only the packages that request the extra.
tags: [lesson, debugging, dependencies, uv, evidence]
timestamp: 2026-11-28
---

Learned on 2026-11-20 in aweb-adji. Reading asyncpg 0.31.0 against 0.32.0
pointed at `PoolConnectionHolder.release`, and that reading turned out to be
right. But the first run on a development lease seemed to show the hang on
0.32.0 too. The cause was a fault in the test's own relay, not in the fix (see
[a relay that holds the server's close](/aweb-expert/lessons/a-relay-that-holds-the-close-makes-network-order-deterministic.md)).

Only a paired run settled it. On a disposable copy, `uv lock -P
asyncpg==0.31.0` gave 5 of 5 red; the committed lock at 0.32.0 gave 5 of 5
green; and the lock diff moved only asyncpg's block. The coordinator made
"nothing is bumped before that" a condition of the change, and it was the
right one.

# How to apply

- Treat a source reading that blames a dependency as a hypothesis
  ([evidence and reproduction standard](/aweb-expert/decisions/evidence-and-reproduction-standard.md)).
- Before bumping, run the same failing test on two locks that differ only in
  that package: red on the old version, green on the new. Read the lock diff
  and confirm nothing else moved.
- A floor set on an extra reaches only the packages that request that extra.
  Check each package's lock after the bump. Here the server picked up the new
  asyncpg through `aweb-naapp-testing` and `aweb-naapp[runtime]`, while a
  package that declares plain `aweb-naapp` did not move at all.

Related: [reproduce and read the first error before attributing a regression](/aweb-expert/lessons/reproduce-before-attributing-a-regression.md),
which makes the same point for a bisected commit.

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-11-28;
notes/confirm-dependency-cause-by-changing-only-the-version.md. Run counts
are source-reported (aweb-adji head 4eeef4d743).
