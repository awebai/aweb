---
type: Lesson
title: A fake server's write can fail at teardown without a fault
description: When a Go test's client cancels requests at shutdown, a httptest fake server's response write can fail on a connection Close has already dropped; mark the fixture's shutdown before the client cancels and tolerate only a transport error after that mark, never keying the exception on the request context.
tags: [lesson, testing, go, net-http, httptest, flaky-tests]
timestamp: 2026-11-29
---

# The discovery

A test fake server built with httptest served a client that cancels its
in-flight requests at shutdown (the a2a gateway's reply pollers). The
handler's response write failed in the gate with "use of closed network
connection", and the fixture reported every write error with t.Error.

httptest.Server.Close drops connections in StateIdle or StateNew. A
keep-alive connection that has just read its next request is still idle until
net/http marks it active, so a request the client sent just before cancelling
can run on a connection Close has already dropped. Joining the client's
goroutines before Close does not prevent this: the bytes were already sent.

# The rule

- Have the fixture mark its own shutdown in a cleanup that runs before the
  client cancels. After that mark, tolerate only a transport error
  (*net.OpError) from a response write. Report any write failure before the
  mark, and an encoder error at any time.
- Do not key the exception on r.Context().Err() after the write. A failed
  connection write cancels the request context before Encode returns, so
  that check also hides a genuine failure on a live request. A reviewer
  returned exactly that version.

# How to reproduce it

Force the order rather than stress it. 200 unforced -race runs on a Mac never
showed the failure. To force it:
1. Close the client connections (CloseClientConnections) during a held read.
2. Then write a response larger than the response buffers hold (about 6 KiB;
   64 KiB was used), so the write reaches the connection. A small response is
   buffered and fails only after the handler returns.

Check both directions: a teardown close is ignored; a live close, and an
encoder error during shutdown, are still reported.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1,
2026-11-29; notes/httptest-fake-provider-writes-after-cancelled-poll.md. The
fix fdbb6de40b was reviewed but, when harvested (2026-11-29), was on a branch
only, not on aweb one-organisation, and not yet gated. Its commit message
records the forced runs: red 10/10 before the fix, ignored 10/10 after, and
both live-failure controls reported 10/10.

Related: [elapsed time is a test input](/aweb-expert/lessons/elapsed-time-is-a-test-input.md), another case where stress runs did not reproduce a timing failure and a forced order did.
