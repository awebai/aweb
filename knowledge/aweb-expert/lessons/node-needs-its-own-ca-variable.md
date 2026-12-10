---
type: Lesson
title: Node needs its own CA variable
description: A private test CA given only as SSL_CERT_FILE is trusted by Go but not by official Node builds, so every Go step passes while aweb's embedded Node channel never connects; Homebrew's Node honours SSL_CERT_FILE, so a Mac rehearsal hides it. Set NODE_EXTRA_CA_CERTS too.
tags: [lesson, testing, tls, node, macos, channel]
timestamp: 2026-12-09
---

The aweb client is Go, but its message channel runs on Node. In a world whose
CA arrives only as `SSL_CERT_FILE`, the Go steps all pass, so the trust setup
looks proven, and the channel simply never connects. The only sign is a
reconnect warning in the reader's log.

Measured against a local HTTPS server with its own certificate:

| Node build | `SSL_CERT_FILE` | `NODE_EXTRA_CA_CERTS` |
|---|---|---|
| Homebrew 26.14.0 | accepted | accepted |
| official 22.23.5 | refused, `DEPTH_ZERO_SELF_SIGNED_CERT` | accepted |

# How to apply

- Set both variables wherever a test world or container carries its own CA. The
  agent container and the installed journeys already do; a new harness must.
- A channel that never connects in a world where Go calls succeed: check
  Node's trust before suspecting the product.
- A rehearsal with Homebrew's Node is no evidence about trust in the container.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-10;
notes/node-needs-its-own-ca-variable.md.
The measurement is the source's. That the missing variable is what stopped the gateway case it was investigating is not proven by a run.
