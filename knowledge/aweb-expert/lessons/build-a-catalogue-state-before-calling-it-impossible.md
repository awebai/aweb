---
type: Lesson
title: Build a catalogue state before calling it impossible
description: Before a README or a review says PostgreSQL cannot hold some catalogue state, try to create it as a superuser in a throwaway database; a superuser can put domains, arrays of them, ranges and multiranges over user types into pg_catalog, so a type check must walk the whole type chain, while a composite there is refused.
tags: [lesson, postgres, sql, review, verification]
timestamp: 2026-11-28
---

Learned on 2026-11-28 in the Tasks board move's writer check (naapp PR #73),
on PostgreSQL 17.12. A claim that "a type in `pg_catalog` can only be built
from `pg_catalog` types, so checking a column's own type is enough" was
written into a README and a review mail with confidence. It cost a review
round: the reviewer built the counterexample in minutes.

# What PostgreSQL allows

As a superuser, without `allow_system_table_mods`:

- `CREATE DOMAIN pg_catalog.d AS other_schema.some_enum` succeeds, and
  PostgreSQL creates its array type `pg_catalog._d` with it;
- a column can then be declared `pg_catalog.d[]`;
- `CREATE TYPE pg_catalog.r AS RANGE (subtype = other_schema.some_enum,
  multirange_type_name = pg_catalog.mr)` succeeds, so a range and a
  multirange in `pg_catalog` can rest on a user subtype;
- `CREATE TYPE pg_catalog.c AS (x other_schema.some_enum)` is refused:
  "System catalog modifications are currently disallowed".

So a check over a column's type that stops at the outer type's namespace is
not a check over what the type is made of. Walk the chain: `typelem`,
`typbasetype`, a range's `rngsubtype`, and a multirange's range.

# How to apply

- Before arguing that a catalogue state is impossible, try to build it as a
  superuser in a throwaway database. Write the claim down only after the
  attempt fails, and cite the error.
- A namespace is not a trust boundary for catalogue checks: "in
  `pg_catalog`" does not mean "shipped by PostgreSQL".
- The same habit applies to a surviving mutant: look for the state that
  would distinguish the case before asserting there is none (the
  mutation-survivor rule proposed for
  [a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md)).
- The lock half of the same review is in
  [lock order in authority and approval transactions](/aweb-expert/lessons/lock-order-in-authority-and-approval-transactions.md):
  a lock taken by name binds nothing a later statement resolves.

# Limits

- Verified on PostgreSQL 17 only.

# Provenance

Source-reported: the reviewer's counterexamples and the fixed check's
refusing controls (a `pg_catalog` domain over a user enum, an array of it, a
`pg_catalog` multirange over a user subtype). The harvester reproduced on a
private PostgreSQL 17.12 cluster that the domain, its array as a column type,
and the range with its multirange over a user enum are created in
`pg_catalog`, and that the composite is refused with the error above.

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-11-28; notes/catalogue-claims-need-a-built-counterexample.md.
