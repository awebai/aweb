---
type: Lesson
title: A bridge knows its own mail before the send returns
description: A bridge that reads a shared conversation can read its own sent mail before the send returns a message id, so it must recognise its output by what it knew before sending (conversation, subject and body) and keep that for the thread's lifetime, including when the send receipt is lost.
tags: [lesson, a2a-gateway, mail, concurrency, testing]
timestamp: 2026-11-29
---

# The discovery

A managed mail provider can return a message in a conversation read before
the send that stored it has returned its message id. In the a2a gateway, a
correction mail sent into a shared (reused) conversation was read by another
task's poller in that window, and the poller parsed the correction's fenced
forms as a malformed target reply. Any "skip what I sent" rule keyed on the
send's returned id has this gap.

The provider can also store a message and still fail the send. A rule that
drops its record of the pending message when the send errors then lets the
stored message in later as foreign input.

# The rule

- Identify the bridge's own output by a property known before the send: the
  conversation, subject and body of the row it is sending. Skip only a read
  row that matches one of these records; once the receipt arrives, also
  record the message id as seen.
- Keep that record for the thread's lifetime, not only until the receipt
  arrives. When the receipt is lost, the stored message is still the
  bridge's own output.

Rejected on the way:
- Pausing every poller's whole batch while any send's receipt is pending.
  A valid reply in another conversation, or next to the bridge's own mail in
  the same batch, then misses its task.
- Dropping the pending record when the send fails. A reviewer returned that
  version, because a stored message whose receipt was lost then enters reply
  parsing.

# How to reproduce it

Force the order through test seams; no sleep is needed:
- hold the provider's send receipt until a read has returned the message
  and a later read follows;
- fail the receipt (for example with a 502) while the message is stored, and
  show it both during the send and only after the failure.

The gate flake first showed up after an unrelated build change that only
moved the timing; stress runs on a Mac did not reproduce it. The forced-order
test was red before each fix.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1,
2026-11-29; notes/own-mail-visible-before-its-send-returns.md. The fixes
4e54548a93, 83572a54f6 and 171fda6c7e are on aweb one-organisation
(checked by the harvester at 2026-11-29). The red counts before each fix are
source-reported.

Related: [elapsed time is a test input](/aweb-expert/lessons/elapsed-time-is-a-test-input.md), another case where stress runs did not reproduce a timing failure and a forced order did.
