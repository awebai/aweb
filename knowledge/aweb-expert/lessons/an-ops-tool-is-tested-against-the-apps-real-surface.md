---
type: Lesson
title: An ops tool is tested against the app's real surface
description: When a deploy, verify or rollback tool judges an app's surface (health, manifest), keep the judgment a pure function of the answer and give each app a contract test that starts the real app under the platform's deployment metadata and feeds its own answer through that function; fixtures written beside the tool let both sides stay green while production refuses the release.
tags: [lesson, testing, contracts, deploy, operations, review]
timestamp: 2026-11-28
---

The Library app's port changed its `/health` answer to the runtime's shape,
with checks and details. Its deploy tool accepted only an exact key set, and
the tool's tests used hand-built health payloads. The app's tests and the
tool's tests were each green against themselves. The production deploy went
live, and then the tool refused the release's own health answer.

# How to apply

- Keep the tool's acceptance of the surface a pure function of the answer,
  separate from the HTTP calls and the platform API, so it can be fed any
  answer.
- Give each app a contract test. It starts the real app the way that app's own
  tests start it, under the deployment metadata the platform injects (for
  example the hosting service's environment variables), and passes the app's
  own answer through the tool's function.
- Show the test red against a planted drift on each side: change the app's
  answer, then tighten the tool's rule. If neither plant reds the test, it is
  not checking the contract.
- In review, when a tool parses another component's output, ask where the
  payloads in its tests came from. A payload written beside the tool is the
  tool's own assumption, not evidence.
- The same function can later judge the deployed app's live answer in a
  release lane, so the test and production apply one rule.

This is the consumer-side face of
[review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md),
which reviews a producer's change against its callers. Here the tool is the
consumer, and its tests have to read the producer's live surface. It is the
operations case of the testing direction in
[tests exercise the real authority](/aweb-protocol-expert/decisions/tests-exercise-the-real-authority.md),
and the same gap as client-signed payloads in
[identity and routing review needs the real client](/aweb-expert/lessons/identity-and-routing-review-needs-the-real-client.md).

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-folio-links,
2026-11-28; notes/deploy-tool-health-contract.md. The production refusal
happened in the Library port deploy at naapp 681ad969 and was relayed by the
naapps coordinator. The fix and the contract tests are in naapp PR #53, which
was unmerged when this was harvested. Each contract test was shown red
against a planted drift, and an independent reviewer repeated the plants. The
lesson does not depend on that PR landing.
