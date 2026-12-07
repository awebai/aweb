---
type: Lesson
title: A retained original is released only by an answer to its sole send, and moves only under its own identity
description: A client that keeps an original request across uncertain sends needs three rules at once; a later no-effect refusal releases the original only when it answers the sole send, every locked write or release compares the original's local identity and not only request equality, and a record missing its send history or identity is refused while kept.
tags: [lesson, idempotency, retries, concurrency, native-client, hosted]
timestamp: 2026-12-06
---

The native client keeps an original request on disk when a send's outcome is
uncertain, so that a retry can only repeat it, never change it. Invitation
accept, link and hosted team create all have this shape. Building the hosted
team create (O8), each of the three rules below was missed once and found in
review, not by the author. Design all three transitions together.

# How to apply

- **A no-effect refusal proves only its own send.** A 502 or a lost answer
  leaves no kept instruction, yet that send may have had an effect. A later
  refusal (400/401/403/409, for example a 403 raised before any slot lookup)
  says nothing about it. Count every send in the kept record, under the lock
  and before the send starts. Release on a refusal only when, under the lock,
  the record is the same request, holds no instruction, and records exactly
  one send. Treat a missing (null) send count as unknown history, never as
  zero.
- **Every locked transition compares identity, not only the request.** Two
  runs may keep identical originals one after the other, and request equality
  cannot tell them apart. Give each kept original a local identity. Compare it
  under the lock in all three places: when writing a 202/200 instruction, when
  releasing on success, and when releasing on refusal. Without the check, a
  late completion from an earlier run deletes a later run's original, or a
  late answer writes into it.
- **Refuse incomplete records while kept.** A record without its send history
  or its identity cannot be proved to be this run's, so the client refuses it
  instead of guessing.
- **Test the window deterministically.** Wrapping the TXT resolver so that it
  acts at its first lookup after the POST gave a fixed scheduling point inside
  the registry confirmation, with no product hook. Show each test red before
  its fix, and kill each compared field with a mutant.

This is the client side of the effect-path family in
[an exact-retry answer sits after validation](/aweb-protocol-expert/lessons/exact-retry-answers-after-validation.md):
the server answers retries only after validation, and the client releases
what it kept only on evidence about the send it kept it for.

**Status (verified 2026-12-06):** the fixes 706fed0309 and d4b9713537 (send
history), 1c9702c566 (identity on both releases) and dd2b645e5e (identity on
the instruction write) are on aweb `one-organisation`, landed with the O8
hosted team create at f1d46ac087. The source reports red-before-fix tests
and mutants; the harvester did not re-run them. Not yet covered: an installed
run against a hosted child, and a real-stack test of the delegated-child
success case.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-06; notes/a-no-effect-refusal-proves-only-its-own-send.md.
