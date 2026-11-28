---
type: Lesson
title: Autovacuum runs a table owner's code with no principal
description: ANALYZE, which autovacuum starts at any time, runs index expressions, partial-index predicates, statistics expressions and type analyze support as the relation's owner, and that code may write; so a PostgreSQL write-authority proof must also restrict what a writer-owned relation's maintenance can run. A non-superuser check can recognise an autovacuum worker in pg_stat_activity only structurally, as a database row with no role id.
tags: [lesson, security, authorization, postgres, sql, review]
timestamp: 2026-11-28
---

Learned on 2026-11-28 in stage 2 of the Tasks board move's "only the dataset
owner can write these tables" check (naapp PR #73), on PostgreSQL 17.12. It
cost a review round: reasoning per role never finds this path, because no
role is involved.

# The rule

"No principal can act as a writer" is not enough. ANALYZE switches to each
relation's owner inside a security-restricted operation, and a
security-restricted operation still allows DML. As that owner it evaluates:

- expression-index expressions and partial-index predicates;
- extended-statistics expressions;
- a column type's analyze support, such as a range type's `subtype_diff`;
- the collations, operator classes and access-method callbacks those use, and
  a foreign table's sampling.

Autovacuum runs ANALYZE whenever it decides to, after any check has
committed, with no principal behind it. So the proof must also restrict what
maintenance of a writer-owned relation can run, or name the gap.

Expression statistics accept volatile expressions; index expressions and
predicates must be IMMUTABLE, but an IMMUTABLE plpgsql function can still call
a volatile one. So no immutability premise makes these expressions safe.

# Attributing an autovacuum worker

A non-superuser owner reading `pg_stat_activity` sees an autovacuum worker in
its database with `datid` set, `usesysid` NULL and `backend_xmin` visible,
while `backend_type`, `query`, `state` and the start times are hidden.
`pg_locks` also shows its virtualxid and its ShareUpdateExclusiveLock.

So the only attribution available to such a check is structural. In
PostgreSQL 17, `pgstat_bestart` gives a role id to every client backend, WAL
sender and background worker, and to no other backend. A row with a database
and no role id is therefore an autovacuum worker on a primary, or the
slot-sync worker on a standby. A parallel worker, a logical apply worker or an
extension's background worker carries a role id and is checked as that role.

# How to apply

- When designing or reviewing an "only X can write this" check, list what
  maintenance runs as each writer, not only who can act as each writer, and
  restrict the shapes a writer-owned relation may carry (see
  [a catalogue check runs against the whole deployed schema](/aweb-expert/lessons/a-catalogue-check-runs-against-the-whole-deployed-schema.md)).
- Each control first shows the write going through, for example a superuser
  ANALYZE that makes an expression index, a predicate, a statistics expression
  or a `subtype_diff` write as the owner.
- A session check that must tolerate concurrent autovacuum accepts only the
  structural shape above, and checks any row that carries a role id as that
  role.

This refines the writer-closure lesson ("a Postgres write-authority proof is
a writer closure", proposed from the same checker), which covers REINDEX and
materialized-view refresh run by a role that can maintain a writer-owned
relation; here the maintenance has no principal at all.

# Limits

- Verified on PostgreSQL 17 only; which backends get a role id is version
  specific.
- Objects in the system schemas stay a trust assumption.

# Provenance

Source-reported probes on host PostgreSQL 17.12: a slowed autovacuum read as
superuser and as the owner, and superuser ANALYZE making the owner write
through an expression index, a predicate, a statistics expression and
`subtype_diff`. The harvester reproduced on a private PostgreSQL 17.12
cluster that a volatile statistics expression is accepted and that superuser
ANALYZE ran it, and an IMMUTABLE expression-index function calling a volatile
one, as the owner, inserting rows. The access-method, foreign-sampling and
volatile-statistics findings came from the protocol-coordination reviewer's
source reading.

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-11-28; notes/owner-sees-autovacuum-as-a-null-user-row.md.
