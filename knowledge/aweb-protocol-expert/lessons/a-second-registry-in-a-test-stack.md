---
type: Lesson
title: A second registry in a test stack
description: A test stack with two real AWID registries cannot serve the second at localhost, because the _awid record validator refuses localhost registry origins; serve it under a test name and let Go clients reach it through a process-wide HTTPS_PROXY set in TestMain. A server given an injected AWID transport reads every domain from its configured registry, so the stack must also pass an explicit per-domain registry resolver; without it a team at the second registry answers 401 unknown_team.
tags: [lesson, testing, awid, registry, federation, cross-issuer]
timestamp: 2026-12-03
---

Any cross-issuer or federation test needs two real registries. Both traps
below looked like protocol refusals (an `_awid` rejection, then
`unknown_team`), and each cost a debugging round before it was traced to the
test stack rather than the product.

# The second registry needs a non-localhost name

AWID's registry-origin validator refuses `localhost` and `*.localhost`
(`awid/src/awid/dns_verify.py`, "registry URL must not target localhost"), so
the `_awid` record that routes a team's domain to a second registry on a
localhost name is rejected. Serve the second registry under a test name (for
example `team-registry.test`) with a certificate whose SAN is that name.

Go clients, including the command's own production registry clients, then
reach it without a product seam: the AWID HTTP transport uses
`http.ProxyFromEnvironment`, Go reads the proxy environment once per process
and never proxies loopback. So `TestMain` sets `HTTPS_PROXY`, before any client
runs, to an in-test CONNECT proxy that maps only the test name to loopback.

Rejected:

- A package-level HTTP-client hook in production code: it has no UX, security
  or scale reason, which is what a change to existing code needs.
- Setting the proxy inside one test: an earlier request in the process has
  already read the environment, so the setting is ignored.
- Editing the host's `/etc/hosts`: that is a host action, not a test fixture.

Limit: a separately built binary still cannot read the fixture's DNS zone (the
TXT resolver uses system DNS), so binary tests of DNS-checked commands remain
unsolved.

# An injected transport turns off per-domain registry discovery

`RegistryClient._registry_url_for_domain` discovers a domain's registry from
its `_awid` record only when no resolver and no transport are injected and the
registry URL is the default (`_uses_dns_registry_discovery`). Embedded and test
servers pass `awid_transport`, so they silently read every domain from their
configured registry. A stack that serves a domain from another registry must
inject a `domain_registry_resolver` that applies the same discovery. Symptom
when it is missing: the server answers `401 unknown_team` for a team at the
second registry.

# Status

Both mechanisms are on the source's review branch for adyx.10.6
(`agents/aweb-protocol-expert-aw-tests-1-adyx106`, 472b269d4), under review and
not on `one-organisation` at harvest: the `TestMain` proxy in
`cli/go/aweb/cmd/aweb/stack_test.go`, and `domain_registry_resolver` on the
server's `create_app`/`running_server`, library mode only, beside
`domain_verifier`. The resolver field of the AWID registry client and the
localhost refusal are on both `main` and `one-organisation`. Once the branch
lands, the fixture and `TestMain` are the mechanism; this lesson keeps why
they are shaped that way.

Related: [tests exercise the real authority](/aweb-protocol-expert/decisions/tests-exercise-the-real-authority.md),
[Docker published ports are not a stable test path](/aweb-protocol-expert/lessons/docker-published-ports-in-tests.md).

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-12-03; notes/second-registry-test-reach.md, notes/injected-transport-disables-registry-discovery.md. Checked by the harvester with `git grep` on aweb `main` (8a93651be), `one-organisation` and the source branch; the source's test runs were not re-run.
