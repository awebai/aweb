---
type: Lesson
title: Write the failure table before review
description: For tooling that sends a mutation to an external API and reads the result back, decide failure handling as one rule over every answer read, write it as a table in the PR description before the first review, and test every cell; fixing reviewer findings one at a time loops, because each round finds the neighbouring cell.
tags: [lesson, review, ops, external-api, testing]
timestamp: 2026-11-28
---

Recorded by an aweb-expert seat on 2026-11-28, after five review rounds on one
naapp PR that added production ops tooling (suspend, resume and one-off jobs
against a hosting provider's API).

# Lesson

When a change adds tooling that sends a mutation to an external service and
reads the result back, the author decides failure handling as **one rule
applied to every answer the tool reads**, and writes it as a table in the PR
description before asking for review.

- **Rows:** every answer the tool reads, for example create, status, cancel,
  logs, lists, service and health.
- **Columns:** HTTP error; transport failure; unusable body (empty, null, wrong
  type, missing field); wrong ID or wrong owner; paging and limits.

These are default requirements, with no reviewer needing to ask for them:

- a preflight failure stops before anything is sent;
- the mutation is sent once, and only a 4xx counts as a definite refusal;
- a failed, unusable or mismatched read is set aside and never replaces the
  last good observation;
- nothing raises past the receipt: after the side effect, outcomes are
  structured results, not exceptions;
- no raw provider or job text is printed; a value is printed only when it
  matches its expected pattern.

Every cell is tested, against a fake that can inject HTTP errors, drop
connections and rewrite any answer.

# Why

Without the table, each review round found the neighbouring cell of the same
table, and each local fix was correct:

- round 1: an unconfirmed cancel, raw log and error text printed, redeploys
  counted by records, redirects followed;
- round 2: an API failure losing the job ID, a 5xx create reported as a
  refusal, an unclosed response;
- round 3: a non-object create answer, an unbound job ID, the log page cap
  raising. The coordinator then asked outright for the table and one uniform
  rule.

After the restructure around the table, rounds 4 and 5 found only remaining
cells of it, round 5 only two small ones, and the PR merged with a non-author
ACK. The code shape followed from the rule: shape-checked client readers, one
shared set-aside read-back, a send-once mutation and structured outcomes.

# Limits

This rests on one PR. Its generality rests on the same rule fitting every
answer of a varied API surface (jobs, deploys, health probes). Apply it to
production tooling that mutates through an external API; it is not a demand
for a table on every HTTP call.

# Relationship to other knowledge

This is the author-side counterpart of
[review every site on both axes](/aweb-expert/lessons/review-every-site-on-both-axes.md):
the reviewer enumerates sites and dimensions, and the author hands over the
same grid up front. The table's cells are realistic production failures in the
sense of
[review blocks only on realistic failures](/aweb-expert/decisions/review-blocks-only-on-realistic-failures.md),
not speculative hardening.

Evidence: OKF proposal from aweb-expert/aweb-expert-apps-repo, 2026-11-28;
notes/enumerate-every-answer-before-review.md,
notes/suspended-job-cancel-at-timeout.md.
