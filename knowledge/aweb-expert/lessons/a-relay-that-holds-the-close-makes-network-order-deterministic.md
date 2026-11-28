---
type: Lesson
title: A relay that holds the server's close makes a network-order fault a deterministic real-database test
description: To reproduce a fault that depends on the client reading a backend's FATAL before it sees the connection close, put a TCP relay in front of the real PostgreSQL that forwards every byte at once but holds the close until the client's next write, only for the connections being terminated, with TLS disabled.
tags: [lesson, testing, postgres, asyncpg, flaky-tests, reproduction]
timestamp: 2026-11-28
---

Learned on 2026-11-20 in aweb-adji, on a development gate VM with PostgreSQL
16.15. The asyncpg 0.31.0 pool shutdown hang needs the client to process a
terminated backend's FATAL while idle, before it reads the EOF. On a real
network the two arrive in either order, so the hang was intermittent (6 of 7
runs). A TCP relay in front of the real database fixed the order: it forwards
every byte immediately, but keeps the client side open after the server
closes, until the client's next write. With the relay the hang reproduced
5 of 5.

The hold is released by the client's own progress, not by a timer. That is
why this gives a test that is red on the old version and green on the fix,
where a held delay usually hangs a fix that correctly waits.

# What the first version got wrong

Both were found only on a real run:

- **TLS defeats the hold.** asyncpg negotiates TLS when it can. The server's
  `close_notify` then travels inside the stream the relay forwards, so the
  client sees the close at once. Relay with `sslmode=disable`.
- **Hold only the connections being terminated.** A connection the pool opens
  later sends Terminate on shutdown and waits for the server's close. A relay
  that holds every close deadlocks it, and the test then appears to reproduce
  the bug on the fixed version too. Mark the connections that are open at
  termination time, select their backends by `pg_stat_activity.client_port`,
  and pass every other close straight through.
- **Terminate only the relayed backends.** The test database fixture's own
  connection is not relayed; counting it leaves the test waiting for a close
  that never comes.

# Why it matters

The [evidence and reproduction standard](/aweb-expert/decisions/evidence-and-reproduction-standard.md)
asks for a red test first, deterministic, on a real database. This meets it
for a network-order fault without mocking the driver. The relay's own faults
look like the product's, so prove the relay passes a correct client before
trusting a red ([a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md)).

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-11-28;
notes/relay-forces-network-order-in-real-db-tests.md. Run counts are
source-reported (aweb-adji head 4eeef4d743).
