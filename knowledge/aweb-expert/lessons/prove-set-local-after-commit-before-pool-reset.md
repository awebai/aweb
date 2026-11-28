---
type: Lesson
title: Prove SET LOCAL after a commit, before the pool resets the session
description: A test that a setting is transaction-local must read it on the production path's own connection after a commit and before the pool's reset; asyncpg's RESET ALL on release and ROLLBACK both hide a plain SET, and a library default at connect can hide the code's own effect, so the mutant to try is the near-miss SET, not only the removal.
tags: [lesson, postgres, asyncpg, pgdbm, testing, verification]
timestamp: 2026-11-28
---

Learned on 2026-11-28 while making a catalogue check run with
`SET LOCAL jit = off` on PostgreSQL 17. The first test of the setting passed
with a plain `SET jit = off` in its place. The reviewer showed it by trying
that mutant, and the review returned the change.

# Why the obvious tests are vacuous

- asyncpg's pool runs `RESET ALL` when a connection is released. Any read
  through the pool after release sees the default, so a session-wide `SET`
  looks transaction-local.
- `ROLLBACK` reverts a `SET` made inside the transaction. A probe that rolls
  back cannot tell `SET` from `SET LOCAL` either.
- A library may already force the setting at connect: pgdbm defaults
  `jit = off` on every connection. Reading "off" then proves nothing about
  the code's own statement.

Only a committed transaction separates the two: after `COMMIT`, `SET LOCAL`
has reverted and a plain `SET` has not.

# How to apply

- Force the setting the other way at connect, so the code's own statement is
  the only thing that can turn it to the value under test.
- Observe the production code path's own connection, not a second one:
  read the setting inside the transaction when the code's statement runs, and
  again after the commit and before the pool resets the session.
- Use pass-through observers, each calling the original, rather than replacing
  behaviour: wrap the library's connect-time settings, the transaction's fetch,
  and `Pool.release`.
- Try the near-miss mutant as well as the removal. With the corrected test,
  removing the statement failed three tests and a plain `SET` failed exactly
  the one that reads after commit. This applies to any change that scopes a
  setting to a transaction: `jit`, `lock_timeout`, `statement_timeout`,
  `search_path`.

This extends [a harness must be shown to fail](a-harness-must-be-shown-to-fail.md):
removing the fix shows a harness can go red, but only the near-miss shows it
tells the fix from its closest wrong form.

# Limits

- asyncpg and pgdbm specifics; another pool or driver may reset differently,
  or not at all, on release. Check what it does before relying on the
  after-commit read.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-11-28 (naapp review cycle, host PostgreSQL 17.12);
notes/pgdbm-defaults-jit-off-psql-does-not.md.
