---
type: Lesson
title: A replaced read keeps every caller's mode
description: When a change swaps a read path that several callers share, the new path must keep every mode the old one honoured for a particular caller, not only match the main path's result; a startup check that runs before the app's stores exist needs a "check, not load" mode (no pin, no cache, no write to a database-backed store), tested by asserting startup leaves those stores empty and reviewed by running real application startup.
tags: [lesson, review, contracts, startup, testing]
timestamp: 2026-12-02
---

A consumer of a shared read can differ from the others by a mode flag, not by
the result it expects. Grepping for assertions on the old result does not find
it: its difference is an argument it passes, and the replacement silently
lacks that argument.

In naapp-lib, the member-credential startup check moved from a
certificate-history read to a per-certificate status read. The history read
took `store=False`, which the startup check passed because it runs before the
app's database exists. The status read had no such mode and pinned the served
team key in a database-backed pin store. Every app configured with a member
credential then failed at startup with the database not yet initialised. The
change matched the main path's result, and request-path tests stayed green.
The verifier returned the head as not qualified, with six suite failures
reproduced there.

# How to apply

- **Authoring.** Before replacing a shared read, list the old function's
  parameters and, for each, the callers that set it. Carry each mode into the
  new path, or remove it deliberately and say so in the review request.
- **Startup checks.** A check that runs before the app's database or other
  stores exist checks, it does not load: no pinning, no caching, no write to a
  database-backed store. The elimination route is a test at the read: assert
  that startup leaves every such store (the cache and the pin store) empty.
  That test makes the mode part of the contract, so a later replacement fails
  it instead of relying on this lesson.
- **Review.** Run real application startup with each supported configuration,
  not only request paths. A path that only runs at boot is invisible to
  request-level tests.

This refines
[review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md):
a caller's mode is part of the old contract, and a consumer is found by the
arguments it passes as well as by the results it asserts.

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-12-02; notes/a-check-before-the-database-must-not-pin.md. naapp
cold-key-act branch: head 4d29473c returned as not qualified (coordinator
message 69905fca, 2026-12-01), fixed in 5a20ccef, whose test asserts startup
leaves the certificate cache and the pin store empty; the full naapp-lib suite
green at 8ff58a40 (2026-12-02). These commits are not on the GitHub naapp
repository the harvester can read, so the incident and its counts are
source-reported. One incident in one repository; the mechanism is general to
any shared read that some callers use before their stores exist.
