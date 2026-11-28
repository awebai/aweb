---
type: Lesson
title: Time a locked query on the target server, and check JIT first
description: Do not promise how long a query holds locks until it has been timed on the target server; a catalogue query with recursive CTEs gets wild row estimates, crosses the JIT thresholds and can spend its whole runtime compiling on a managed PostgreSQL, which a host PostgreSQL without LLVM cannot reproduce and a pgdbm app hides by defaulting jit off.
tags: [lesson, postgres, sql, performance, locks, verification]
timestamp: 2026-11-28
---

Learned on 2026-11-28 in the Tasks board move's writer check, on
PostgreSQL 17. The coordinator was told the lock hold would be "well under a
second" without a timing on the target. The operator's rehearsal on the
managed database measured 36 s, the whole time with the seven dataset tables
locked.

# What happened

- The check's recursive writer set was estimated at 33M rows against 5
  actual, so the plan's total cost was about 13M. That is far above
  `jit_above_cost` (100k) and the inlining and optimization thresholds
  (500k).
- On the managed PostgreSQL, `EXPLAIN (ANALYZE, BUFFERS)` showed JIT compiling
  589 functions: 36.1 s of a 36.5 s run. With `SET LOCAL jit = off` the same
  check ran in 318 ms.
- On the host, the same plan (estimated cost 13.1M) executed in 20 ms. The host
  PostgreSQL was built without LLVM, so `pg_jit_available()` is false and the
  query never compiles. Host tests cannot show this failure at all.
- pgdbm sets `jit = off` on every connection by default
  (`setdefault("jit", "off")` in its server settings). The same SQL run through
  a pgdbm app was fast; only the psql forms (preflight and full check) were
  slow.

# How to apply

- Before promising a duration for anything that runs under locks, time it on
  the target server. At the least, read `pg_jit_available()` and the plan's
  estimated cost there.
- Expect a large catalogue query with recursive CTEs to get wild row
  estimates, and so to cross the JIT thresholds.
- When host and production timings disagree by orders of magnitude, check JIT
  first.
- Put the setting in the SQL the check itself runs (`SET LOCAL jit = off` in
  its own transaction, including any psql form), not in a library default that
  only some callers get. The writer check now does this, with a test that the
  setting is off inside the transaction and restored after it.

# Limits

- Observed on one managed provider, PostgreSQL 17.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-11-28; notes/pgdbm-defaults-jit-off-psql-does-not.md.
