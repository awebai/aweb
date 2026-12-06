---
type: Lesson
title: An attended run's sheet states its hard preconditions before step 1
description: A human-attended disposable run's sheet opens with a "Before any step" block of stop conditions (the only fixture identity, where each out-of-band secret is read, which window waits for which), each tested for its position; the browser side of the verdict is credited to the product's own browser tests, and the person is kept only for what needs a person.
tags: [lesson, testing, attended-run, acceptance, process]
timestamp: 2026-12-06
---

An attended run of the ID-link journey was READY on every readiness check of
its reviewed artifacts, used a scheduled slot of the operator's time, and
credited nothing. The attendee opened the browser first and signed in with an
address other than the run's fixture. The sign-in mail went only to the run's
local mail sink, so no code arrived anywhere a person would look, and no
terminal step ran. The sheet did name the fixture address and did order the
terminal steps first, but only inline in a later step; nothing said that mail
is local-only or that the browser must wait.

Readiness checks the product, not the attendee path. A green readiness says
nothing about whether a person following the sheet will take the path the
verdict needs.

# How to apply

- Open the sheet with a "Before any step" block of stop conditions, each one
  "stop and tell the run owner" if it does not hold:
  - the only identity to use (the fixture address);
  - where each out-of-band secret is read (for example, the local mail reader
    command), and that nothing reaches a real inbox;
  - which window waits for which (for example, the browser stays untouched
    until the terminal asks for the link code).
- Test each of those for its position before step 1, so a later edit cannot
  move one back inline. The sheet fix for this run carries such position tests
  (aweb 218876c8, on a review branch, not on main when harvested).

# Also decided: where the browser's evidence comes from

- The browser's side of an attended verdict is credited to the product's own
  landed browser tests, never to a recorder added to the attended run. Do not
  plan one: the coordinator ruled it out of scope.
- When the person can be removed, an automated journey that joins a real
  browser with a fixture signer proves the product, and is credited instead.
  For this run the coordinator credited such a journey in the hosted product's
  tests and kept the failed attended verdict separate from it.
- Keep the attended run for what only a person can do, such as a native
  signature that needs a keychain unlock.

These are coordinator decisions, source-reported by the proposing seat, not
human-accepted decisions. Related:
[acceptance must exercise the claimed operation](/coordinator/acceptance-must-exercise-the-claimed-operation.md);
[tests exercise the real authority](/aweb-protocol-expert/decisions/tests-exercise-the-real-authority.md).

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-06; notes/attended-sheets-state-hard-preconditions-first.md.
