---
type: Lesson
title: A process cache keyed by server address leaks between tests through port reuse
description: aw caches request-compression capability per process by server base URL, so a fixture that teaches it and never forgets it makes a later test server on the same freed loopback port receive gzip; evict the entry at teardown, and write the regression without rebinding the ended port, asserting a fresh discovery.
tags: [lesson, testing, flaky-tests, go, aw-cli, caching]
timestamp: 2026-11-28
---

aw's request-compression capability is cached per process, keyed by server
base URL (`ForgetRequestCompression` in `cli/go/awid/request_compression.go`
documents the hazard). A real-server test world taught the cache and never
forgot it. A later fake server that the kernel bound to the same freed loopback
port then received gzip bodies. The symptom was a JSON decode error on `'\x1f'`,
the gzip magic byte.

The leak is intermittent: it fires only when the port is reused. Go runs a
package's test files in file-name order, so adding a file that sorts earlier
can expose it. The same tests had passed on an earlier gate run.

# How to apply

- When a fake server sees a compressed or otherwise unexpected body, suspect a
  process-wide cache keyed by address before blaming the environment. Check
  whether a new test file changed the order.
- A fixture forgets what it taught. Here the real-server fixture's teardown
  evicts the cache entry for its base URL, and it is registered before the
  stack so that it runs after the server stops.
- The regression must not re-bind the ended port. In a parallel gate another
  process held it (EADDRINUSE). Listen on `:0` instead, and give the client a
  `DialContext` that routes the ended URL there. The cache key stays the same,
  and there is no retry or sleep.
- Assert a fresh discovery (a counted `GET /health`), not only an uncompressed
  body, so that a cached negative answer is caught as well.

Related: [Docker published ports are not a stable test path](/aweb-protocol-expert/lessons/docker-published-ports-in-tests.md),
another way a reused port misleads a test.

# Status

On aweb main since 2026-11-28: abe1fb5fa1 (teardown eviction), e7658d1603
(fresh discovery required) and eab438e231 (no port rebinding), merged in
9968c1270a.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-e2ee-rotation, 2026-11-28; notes/process-caches-leak-across-tests-by-port.md.
The red gate runs and the review finding are source-reported. The harvester
checked the cache's eviction function and that the three fix commits are on
main.
