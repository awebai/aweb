---
type: Lesson
title: Fetch sockets left by one test corrupt the next test's mocked clock
description: Node's built-in fetch (undici) keeps timers on its sockets, created under whatever t.mock.timers is active, and a socket that finishes closing after its test clears them under the next test's mock, which on Node 22 strands a later timer; release a test session only after every client socket it opened has closed, and reproduce on the gate's exact Node before calling a failure load.
tags: [lesson, testing, node, mock-timers, undici, debugging]
timestamp: 2026-11-30
---

Learned on 2026-11-29/30 (aweb-adzj.9), when a Pi stream freshness test in
`scripts/typescript-dist/pi_bundle.test.mts` was red on the one-organisation
gate.

# The mechanism

The stream tests run in one process, each mocking `setTimeout` and `Date` with
`t.mock.timers`. undici, Node's built-in fetch, keeps a timer on each socket,
created through the mocked global. When a test session's client sockets finish
closing after the test has ended, undici's `Parser.destroy` clears those timers
while the **next** test's mock is active. On Node 22 that corrupts the next
test's timer queue: a later timer (here the backoff sleep) is left overdue and
never fires, however far the clock is ticked, and `runAll()` refuses a negative
time.

How to recognize it:

- it fails only in a test that follows one that opened a real fetch
  connection;
- it fails on the gate's Node 22 and passes on a newer local Node;
- ticking the clock further doesn't help.

How to find it: wrap the mocked `setTimeout`/`clearTimeout` right after
`enable` and log every clear of a timer the test didn't create, with a stack.
Here they came from `node:internal/deps/undici` `Parser.destroy`.

# The fix that holds

Release a test session only after every client socket it opened has closed.
Record the sockets through `diagnostics_channel` `net.client.socket` and wait
for each one's `close`; undici's own close listener is registered first, so its
timer clears have run by then. On Node v22.23.5 the previous head (48f0b99c6c)
failed 120 of 128 runs at 64-way concurrency and the socket-wait fix
(58a45ad6ea) passed 128 of 128; the reviewer ACKed it (6af17058).

Adding timing slack does not fix this, and neither does more ticking.

# The general lesson

- **Reproduce on the gate's exact runtime before calling a failure load.** The
  gate log names the Node version, and CI pins Node 22. This failure was first
  diagnosed as a real-time budget problem; that fix passed on Node 26 and
  failed on the gate's Node 22.
- **A load reproduction that never fails is evidence against the load
  hypothesis**, not a reason to add more load.

This extends [reproduce and read the first error before attributing a regression](/aweb-expert/lessons/reproduce-before-attributing-a-regression.md)
to the runtime: a reproduction on another Node version is a different
experiment.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-11-30;
notes/mocked-timers-and-shared-fetch-sockets.md. The run counts, SHAs and the
reviewer ACK are source-reported.
