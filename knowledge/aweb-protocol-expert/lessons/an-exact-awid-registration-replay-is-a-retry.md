---
type: Lesson
title: An exact AWID registration replay is a retry
description: AWID answers a registration whose leaf certificate digest is already registered with the stored receipt, before the head check, and certificates carry second-precision issued_at, so a harness that registers "again" within one second gets 200 instead of 409 head_conflict; a test that means a second registration must sign a distinct certificate.
tags: [lesson, awid, registration, idempotency, testing, model]
timestamp: 2026-11-28
---

`POST /v1/id-certificates/register` answers an exact repeat as a retry. When
the leaf certificate's digest already has a receipt, the rule returns the
stored receipt and writes nothing (an `invitation_conflict` 409 if the
invitation differs). It does this before the subject checks and the
`head_conflict` check (the `RECEIPT` step in
`awid/src/awid_service/id_registration.py`, verified on aweb main at
f355fd379).

A certificate's `issued_at` has second precision. A harness that builds the
"same" second registration twice within one second therefore signs the same
bytes, and gets 200 instead of the 409 it expected. The result depends on
timing, so it looks like a missing freshness or head check when it is not.

- In the trust-web model-case run of 2026-11-27, both Fresh cases came back
  allowed for this reason. Once each registration signed a distinct
  certificate, both gave 409 (source-reported).

# How to apply

- Any test or client that means a second registration must sign a distinct
  certificate, for example with an `issued_at` strictly later than the
  subject's previous one. The trust-web runner does this through one issue-time
  helper; a new harness should do the same in its certificate builder rather
  than rely on wall-clock gaps.
- In a model comparison, an exact replay is the same act, not a new one.
  Compare it with the first act's answer, never as a refusal case. See
  [a model refusal compares with the wire only across its route and as a single fault](/aweb-protocol-expert/lessons/a-model-refusal-compares-with-the-wire-only-on-its-route.md).
- A 200 from a repeated registration is not evidence of a missing check until
  the two certificates are shown to differ.

The receiver-side placement of exact-retry answers for mail is a separate
lesson: [an exact-retry answer sits after validation](/aweb-protocol-expert/lessons/exact-retry-answers-after-validation.md).

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-model-cases, 2026-11-28; notes/awid-registration-replay-is-idempotent.md.
