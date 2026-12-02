---
type: Lesson
title: A scripted wake broker in a test needs a 0600 socket
description: The wake client refuses a control socket that isn't private to the user before it sends anything, and for the managed stop that refusal is also E_WAKE_STOP_UNKNOWN, so a test broker listening with default permissions makes lost-answer and malformed-answer tests pass without any exchange; chmod the listener to 0600 right after Listen and first prove the scripted broker's happy path succeeds.
tags: [lesson, testing, wake, sockets, verification]
timestamp: 2026-11-30
---

Learned on 2026-11-30 (aweb-adyx.25). A live-status test kept reporting
`daemon_unavailable`. The cause: the wake client's `checkControlSocket` refuses
a socket that has any group or other permission bits, or that the user doesn't
own, before any request is sent. `net.Listen("unix", ...)` creates the socket
with the umask's mode. So a test that scripts a broker on such a socket only
exercises the client's preflight.

For the managed stop, that preflight refusal maps to `E_WAKE_STOP_UNKNOWN`, the
same code the lost-answer and malformed-answer tests expected. Two guarded-stop
tests had passed without any exchange with the scripted broker. They were fixed
with a private socket (484fcad9bb), and the reviewer recorded the correction
(75ccc923).

# How to apply

- Chmod the test socket to 0600 right after Listen, as the real broker does.
- Before trusting a scripted broker's failure-path tests, show its happy path
  succeeds, for example a fresh live status read as ready.

This is a case of [a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md):
a red that expects a refusal code is evidence only if the refusal came from
the step the test names. A shared test helper that creates scripted broker
listeners already private would remove the trap.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-11-30;
notes/wake-test-broker-needs-private-socket.md. The harvester confirmed that
`checkControlSocket` exists in the wake packages on `origin/one-organisation`;
the test history is source-reported.
