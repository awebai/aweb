---
type: Lesson
title: A Postgres write-authority proof is a writer closure, not a per-login check
description: To prove that no role but an owner can write a set of PostgreSQL tables, compute the writers as a fixed point (owner seeds, write and TRIGGER grantees, members, and every role that can maintain a writer-owned relation, through MAINTAIN, partition ancestors or schema and database ownership), forbid any writer to own a view, SECURITY DEFINER routine or rule, and refuse any principal that reaches a writer; each path needs a control that first shows the write going through.
tags: [lesson, security, authorization, postgres, sql, review, testing]
timestamp: 2026-11-28
---

Learned on 2026-11-27 and 2026-11-28 writing the "only the dataset owner can
write these tables" check for the Tasks board move (naapp PR #68, merged as
e1d3124d). Every path below was found by a reviewer, one round at a time, in
four rounds: owner-only indirection, then materialized views and MAINTAIN, then
owner seeds and scope owners, then partition ancestors. A future check of this
kind should start from the whole list.

# The rule

Checking what each login role can write is not enough. Many PostgreSQL
mechanisms act with an object owner's rights, so a role that no login reaches
directly can still write through what it owns. The proof is in two steps.

**1. The writers are a fixed point.**

- **Seeds:** the owner, each guarded table's owner and the database's owner,
  whatever their ACLs show. An owner can revoke its own privileges and grant
  them back, so `has_table_privilege` can be false for a real writer.
- **Grantees:** every role with a write privilege or TRIGGER on a guarded
  table, table-level or column-level. A trigger runs with the rights of
  whoever next writes. Superusers are included, since `has_table_privilege` is
  true for them.
- **Repeat until nothing changes, adding:**
  - every member of a writer, in any mode, NOINHERIT and NOLOGIN included;
  - every role that can maintain a relation a writer owns: MAINTAIN on it or
    on a partition ancestor of it, ownership of such an ancestor, or ownership
    of its schema, an ancestor's schema or the database.

**2. Indirection and principals.**

- No writer may own a view or materialized view, a SECURITY DEFINER function
  or procedure, or any rule but a view's `_RETURN`, outside `pg_catalog` and
  `information_schema`. Each lets whoever can use it act with its owner's
  rights. Excluding the system schemas is a stated trust assumption, not a
  proof. An extension's objects elsewhere are checked.
- A principal refuses if any role it reaches through membership, in any mode,
  is a writer or holds one of the authorities above. In the board move, the
  principals are every login role and every subscription owner, since a
  subscription's apply worker runs as its owner.

# Why each maintenance path writes (verified on PostgreSQL 17.12)

- REINDEX, a materialized-view refresh and other maintenance run index
  functions and view queries as the relation's owner. An IMMUTABLE plpgsql
  index function that calls a volatile function can write. This was shown by
  recording `current_user` from the index function and deleting a row during
  REINDEX.
- A schema's or database's owner may REINDEX every table in it without
  MAINTAIN, so scope ownership is maintenance authority over every relation in
  the scope.
- MAINTAIN is checked on a partitioned parent and not on the partitions the
  operation reaches. REINDEX TABLE on a parent, run by a role holding MAINTAIN
  only on the parent, ran the leaf's index function as the leaf's owner.

General form: when an operation checks permission once on a container
(a partitioned parent, a schema, a database) and then acts on its members, the
container's authority holders reach every member owner's code.

# How to apply

- Write or review an "only X can write this" check per writer, never per
  login: enumerate every mechanism that acts as an owner and apply it to
  every role in the closure.
- Every test control first shows the write going through the path, for
  example an index function recording `current_user` during REINDEX and
  deleting a row, and only then asserts the refusal code. A refusal with no
  demonstrated path proves nothing; see
  [a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md).
- Build controls in non-default ACL states too, such as an owner that revoked
  its own privileges. Under default ACLs the owner seeds look redundant, and
  removing them survived a mutation pass until a reviewer built that state.
- Write-authority checks are query authorization, like
  [a projection governs the whole query and the whole result](/aweb-expert/lessons/a-projection-governs-the-whole-query-and-result.md):
  the miss is a path nobody enumerated.

# Limits

- Verified on PostgreSQL 17 only. MAINTAIN and `pg_maintain` do not exist
  before 17, and the rules for maintenance there differ.
- Objects in `pg_catalog` and `information_schema` are excluded by the trust
  assumption above.
- Roles and objects created after the check runs are out of scope. That is an
  operational fence, not part of the proof.

# Provenance

The final head had 52 tests on host PostgreSQL 17.12, each path with a control
that first shows the write. A hand mutation pass caught 44 of 44 mutants. The
reviewer ACKed the exact head after running the tests. These results are
source-reported. The harvester confirmed that naapp PR #68 is merged as
e1d3124d24 and read `naapp/tasks/src/aweb_tasks/board_move/writer_authority.sql`
at that commit: its header and writer closure state the seeds, the grantee,
membership, MAINTAIN, partition-ancestor and scope paths, the indirection
refusals and the system-schema trust assumption described here.

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-11-28; notes/indirection-is-per-writer-not-per-owner.md.
