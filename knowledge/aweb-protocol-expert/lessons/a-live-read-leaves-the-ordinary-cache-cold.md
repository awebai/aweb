---
type: Lesson
title: A live read leaves the ordinary cache cold for its neighbours
description: Switching an act from a cached registry read to a live one stops it warming the ordinary cache, which other tests and harnesses may have relied on without saying so, and a test that replaces the dependency can lack the evidence only the live path carries; run the whole neighbourhood on the exact head before asking for review, and fix a neighbour by warming the cache through the production client, never by making live reads write the ordinary cache.
tags: [lesson, testing, review, cache, registry, live-evidence, revocation]
timestamp: 2026-12-02
---

In aweb-adzf.10, signed connect moved from a cached registry read to a live
one (6b43daca9a). The AWID SDK's fresh read stores nothing:
`get_team_revocations_fresh` calls the uncached `RegistryClient` read
directly. So after a live connect the ordinary revocation cache is cold. Before
the change, connect had warmed that cache for every later request, and several
tests depended on that without saying so:

- federated reply tests asserted that an ordinary request made zero registry
  calls after connect;
- a registration-read count assumed a revoked member's connect reached a
  second point read;
- the trust-web runner observed a removed member's grant with that member's
  own certificate, which only worked from a stale cache;
- grant unit tests replaced `get_live_team_identity` with a root built through
  `get_team_identity`, which carries no live evidence, so mint's final check
  met nothing.

None of these were in the packages the change touched. Of 53 failures on
bda00f54bd, 35 came from the change and 18 were already on the base. They
showed up only in a 112-file neighbourhood run made after the first ACK. A
"trust-web 56 passed" claim had been measured before the connect change and
had to be withdrawn.

# How to apply

- When a change moves an act between a cached and a live read, or adds
  evidence that only the live path carries, the neighbourhood is every test
  file that touches the routes, the dependencies and the SDK reads involved,
  not just the packages you edited. Run it on the exact head before asking for
  review, and compare its failures with the base's.
- Attribute each result to the SHA it was measured on. A result from before
  the change is not evidence for the head
  ([a test result belongs to the bytes that ran](/aweb-expert/lessons/a-test-result-belongs-to-the-bytes-that-ran.md)).
- Where a test's intent is about something else (for example, that a reply
  rediscovers nothing), warm the ordinary cache explicitly with an ordinary
  cached read through the production client, as any earlier request would.
  `_warm_team_revocations` in `server/tests/test_messages_http.py` does this.
- Where a test only passed because the cache was stale, do not recreate the
  staleness. The live read is now right; record the disagreement it exposes.
  The trust-web mint-after-removal case stays a filed disagreement (b3f3241323).
- A test that replaces a live dependency builds its value through the real
  live dependency on the same signed request, as production does, or it lacks
  the new evidence.
- Do not make live reads write the ordinary cache to keep neighbours green.
  That changes existing SDK behaviour, and the team's rules allow that only
  for a UX, security or scale reason.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-12-02; notes/live-read-skips-the-ordinary-cache.md.
The harvester checked on aweb one-organisation at 365c950b31: the fresh read in
`awid/src/awid/registry.py`; the connect change 6b43daca9a; the test fixes
cd117bbc3 (grant routes through the real live dependency) and a23d2e3bd
(neighbours of the live connect read, including the warming helper); and
b3f3241323 (trust-web case kept filed). All four are on one-organisation. The
failure counts, the 112-file run and the coordination re-ACK are
source-reported. One episode in one codebase.
