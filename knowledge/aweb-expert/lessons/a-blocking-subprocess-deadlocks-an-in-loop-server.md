---
type: Lesson
title: A blocking subprocess deadlocks an in-loop server
description: In the server suite the app and fixture registry answer from the test's own event loop, so a subprocess.run of a real CLI blocks the server it is calling and times out looking like a client hang; run CLI children with asyncio.
tags: [lesson, testing, asyncio, pytest, cli]
timestamp: 2026-12-05
---

The server suite serves the app and the fixture registry from the test's own
asyncio loop. A blocking `subprocess.run` stops that loop, so the child's
request is never answered. The failure reads "mail inbox timed out after 30 s",
which points at the client. The same call through asyncio passed in under a
second.

# How to apply

- A real CLI that hangs in a server test: check how it was started before
  debugging the client.
- Start CLI children with `asyncio.create_subprocess_exec` and
  `await asyncio.wait_for(process.communicate(), T)`. A synchronous helper
  called from an async test has the same fault.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-10;
notes/blocking-subprocess-deadlocks-in-loop-fixtures.md.
