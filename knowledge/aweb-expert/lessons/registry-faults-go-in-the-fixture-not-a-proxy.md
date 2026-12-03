---
type: Lesson
title: Fault-inject registry writes inside the fixture, not through a proxy
description: AWID controller writes are signed for the registry's own public origin as their audience, so a forwarding proxy in front of the real registry gets every write refused ("AWID controller audience is not allowed"); a real-stack control that needs a registry write to fail, lose its answer or stop between writes adds an env-switched middleware to the registry app in the test fixture instead.
tags: [lesson, testing, fault-injection, awid, registry]
timestamp: 2026-12-03
---

Partial-write and lost-response controls are a standing requirement for
identity paths. Against the aweb server a forwarding proxy works for this: a
grant test drops a revocation response through one. The same pattern does not
work against the AWID registry, and reaching for it costs a probe.

# Why the proxy fails

A controller write to AWID is signed with the registry's public origin as its
audience, and the registry accepts only its own public origins. A write sent
through any other origin, such as a test proxy, is refused with "AWID controller
audience is not allowed" (401) before it does anything. So a proxy cannot make a
registry write fail, slow down or lose its response: every write through it
fails the same way, which proves nothing about the path under test.

# What to do instead

- Add an env-switched middleware to the registry app in the real-stack fixture
  (`scripts/test-egress/aweb_fixture.py`, on the `one-organisation` branch), in
  the shape of the switches already there for failing after a certificate
  registration or losing a grant-revoke response.
- Start the real stack with that variable set, so the fault happens inside the
  registry that signs and checks the audience.

# Related: an unregistered namespace is not a partial registration

A namespace root's approval of a person's first certificate reads the namespace
from the registry. With the namespace not registered, approval fails with
`evidence_unavailable`. Leaving the namespace unregistered therefore tests the
missing-evidence path, not a registration that stopped halfway; a partial
registration needs a fixture switch.

Related: [a harness must be shown to fail](a-harness-must-be-shown-to-fail.md).

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-12-03;
notes/registry-faults-go-in-the-fixture-not-a-proxy.md (task aweb-adyx.11.1.1).
A throwaway probe sent a person's registrations through a Go reverse proxy and
got 401 audience refusals, and showed root approval failing with
`evidence_unavailable` without a registered namespace; the control approved for
that task added the fixture switch `AW_COMMAND_ID_CERTIFICATE_REFUSAL` (aweb
942a268360, on the source's branch and not on `one-organisation` at harvest).
The harvester ran neither probe; these are the source's recorded results. The
audience refusal text was checked in AWID's controller request code on `main`
and `one-organisation`.
