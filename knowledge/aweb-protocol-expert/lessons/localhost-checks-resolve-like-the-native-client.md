---
type: Lesson
title: A readiness check for a *.localhost origin resolves like the native client, not like curl
description: curl sends any *.localhost name to its own loopback (RFC 6761) without asking DNS, while the CGO_ENABLED=0 aweb client resolves through the system resolver and asks DNS, so a curl probe inside a disposable stack reports a false failure for a service the native client reaches; a check standing for the client shares its resolution and TLS path, and a non-loopback control proves it.
tags: [lesson, readiness, dns, localhost, tls, e2e]
timestamp: 2026-12-06
---

Disposable stacks name their services `*.localhost` so that a host browser
treats them as loopback. Inside the stack, the stack's DNS gives the same
name the service container's address. Two resolvers then disagree:

- **curl** takes any `*.localhost` name to its own loopback (RFC 6761) and
  never asks DNS. In the readiness run that failed, only the origin piece was
  red: curl exited 7 in 0 ms.
- **The native aweb client** is built with `CGO_ENABLED=0` in the candidate
  gate image, so it uses Go's pure resolver. Read from Go's `net/conf.go`, the
  localhost check there only decides whether to hand an nsswitch
  `myhostname` source to cgo; a local `PreferGo` lookup of the name asked
  DNS. Python's system resolver (`getaddrinfo`, glibc `files dns`) took the
  same path and reached the service through the system trust store.

So a curl probe measured curl, not the client it stood for.

# How to apply

- A check that stands for the native client's reachability uses the same
  resolution and TLS path: the language's system resolver and a verified
  default context (for example Python `http.client` with
  `ssl.create_default_context()`). Never curl for `*.localhost` or any other
  RFC 6761 special-use name.
- Add a control that resolves the name to a **non-loopback** address where the
  server listens. It reproduces a loopback shortcut; a fixture that serves
  only on 127.0.0.1 cannot tell the two resolvers apart.
- If the client's toolchain or build flags change (cgo on, another Go
  release), re-check the resolver path from source before trusting the check.
- When a readiness helper's signature changes, find its callers in the
  composed entry, not only on your own branch: in this case two other seats'
  reviews found the composed readiness still passing the old argument.

# Limits

The loopback destination curl dialled in the failing run was not measured,
and the native client's request was observed only in the attended run. The
fix does not depend on either: the check now uses the path the failing run
showed reaching the service, and the next run was ready on every piece.

Related: [acceptance must exercise the claimed operation](/coordinator/acceptance-must-exercise-the-claimed-operation.md)
and [Docker published ports are not a stable test path](docker-published-ports-in-tests.md).

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-06; notes/localhost-checks-resolve-like-the-native-client.md.
The proposal cites readiness run-2 (dispatch 3921df15, failing only at the
origin), the fix fa88c49a and its composed caller cd1629bcee, and run-3 ready
on 11 of 11 pieces (c7199a09).
