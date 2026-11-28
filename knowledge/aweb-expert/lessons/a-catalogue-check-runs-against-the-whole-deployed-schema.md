---
type: Lesson
title: A catalogue check runs against the whole deployed schema
description: A PostgreSQL catalogue check's permitted control must run under the deployed app's complete migrations, every library included, or it ships a check that refuses in production; and a structural pg_depend rule beats a namespace allowance, because PostgreSQL records no dependency on pinned core objects but does record user functions, operators, collations and regclass constants.
tags: [lesson, postgres, sql, testing, review]
timestamp: 2026-11-28
---

Learned on 2026-11-28 in stage 2 of the Tasks board move's writer check
(naapp PR #73), on PostgreSQL 17.12. It cost a review round.

# What happened

A ruled shape rule refused every partial or expression index on a
writer-owned relation. It passed on the Tasks app's own migrations. The
board-move fixture also ran the shared runtime library's migrations, whose
tables carry partial indexes with core predicates, and there the rule
refused. It would have refused on the production database. Only the full
deployed schema showed it.

# The structural rule that worked

An expression or partial index is allowed only if every one of its
`pg_depend` rows references its own table or a column of it, or its parent
index attachment. One level is enough because:

- PostgreSQL records no dependency on pinned core objects, so `IS NULL`,
  `IN (...)`, `=` and `lower()` record only the table's columns;
- a user function, a user operator (recorded as the operator, not its
  function), a user collation and a regclass constant naming another relation
  are all recorded, and refuse. That includes an unpinned system relation such
  as `information_schema.tables`.

"In `pg_catalog`" is not "shipped by PostgreSQL": a superuser or an
extension can add objects there, and system relations outside the pinned set
are recorded like user ones. A namespace allowance trusts the wrong thing; the pinned-object
behaviour of `pg_depend` is the structural signal.

Expression statistics accept volatile expressions, so no immutability
premise covers them; the rule refuses every expression statistics object on a
writer-owned relation.

# How to apply

- Run a catalogue check's permitted control under the deployed app's complete
  migrations: every library that adds tables to the schema, not only the
  app's own.
- Prefer a structural shape over a namespace allowance, and check the shape
  against what `pg_depend` actually records for core-only and user-object
  expressions before relying on it.
- Why such a rule is needed at all:
  [autovacuum runs a table owner's code with no principal](/aweb-expert/lessons/autovacuum-runs-owner-code-with-no-principal.md).

# Limits

- Verified on PostgreSQL 17 only.
- Objects in the system schemas stay a trust assumption.

# Provenance

Source-reported: the over-refusal was found by the board-move fixture running
the deployment's full migrations, and the `pg_depend` rows of core-only and
user-object indexes were inspected directly. The operator-dependency and
volatile-statistics findings came from the protocol-coordination reviewer.
The harvester reproduced on a private PostgreSQL 17.12 cluster that a partial
index on `b IS NULL AND a IN (1,2) AND lower(b) = 'x'` records only the
table's columns, that a `'pg_class'::regclass` predicate records nothing
beyond the table, that `'information_schema.tables'::regclass` and a user
function are recorded, and that a volatile statistics expression is accepted.

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-11-28; notes/test-a-check-against-the-whole-deployed-schema.md.
