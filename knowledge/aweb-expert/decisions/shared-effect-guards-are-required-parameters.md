---
type: Decision
title: A shared write seam's effect guard is a required parameter
description: When a shared naapp-lib write path gains a pre-commit check, such as re-deciding member standing after lock waits, the check is a required parameter wired explicitly from every production constructor and proven per caller by a red that removes only that call; an optional do-nothing default was rejected because it lets a second app ship the same gap unnoticed.
tags: [decision, naapp, naapp-lib, member-standing, review, testing]
timestamp: 2026-12-02
---

Ruled by the naapps coordinator on 2026-12-02 (ruling bb40ed71) while the Logs
app's member writes were being made to re-decide standing before they commit
(task adyx.23.3). The ruling is **source-reported**: it came by mail the
harvester cannot read.

# Decision

- A pre-commit check added to a shared write seam (a naapp-lib helper that
  several apps construct) is a **required** parameter of that helper.
- List every production constructor of the helper and wire the check
  explicitly from each one. An app whose check is a no-op today (for example
  standing before the cutover) still passes its real guard, so behaviour
  changes only when the guard itself turns on.
- Tests that build the helper without an app runtime pass a **named**
  pre-cutover guard from the testing package, so the choice is visible at
  every call site.
- Prove each production caller with its own red: remove only that caller's
  guard call and watch that caller's test fail.
- If wiring one caller needs more than the one parameter, stop and ask before
  widening the change.

# Rejected

An optional guard that defaults to "do nothing", wired only from the app that
prompted it. With that default the other production constructor kept the same
post-wait gap, and nothing (no type error, no test) would have flagged it. A
required parameter turns the next unwired caller into a failure at
construction instead of a silent hole.

# Related

- Why the check sits after the last lock wait:
  [lock order in authority and approval transactions](/aweb-expert/lessons/lock-order-in-authority-and-approval-transactions.md)
  and
  [evidence freshness must survive lock waits](/aweb-protocol-expert/lessons/evidence-freshness-survives-lock-waits.md).
- Verifying a change at every site, not only the one that prompted it:
  [review every site on both axes](/aweb-expert/lessons/review-every-site-on-both-axes.md).

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-02;
notes/shared-effect-guards-are-required-parameters.md. Source-reported: the
shared ConsoleHandoffs helper took a required standing guard, Logs and Secrets
both wire it, and reds with only the guard calls removed returned 200/201/201
(Logs) and 201/201 (Secrets) where refusals were expected. Checked by the
harvester: awebai/naapp#106 is open at head 95c4087a46.
