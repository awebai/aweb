---
type: Lesson
title: An SDK pin move needs the lane's server and client to move too
description: Local suites test a moved client SDK against its own in-process registry at the pin and go green, while the real-stack lane still runs the registry image and CLI binary it pins; a pin move is qualified only when the lane runs the server and client that match it, so plan the lane move with the pin.
tags: [lesson, testing, e2e, registry, sdk, ci, compose]
timestamp: 2026-12-02
---

When a consumer moves its client SDK to a new registry contract, the local
suites that use the SDK's in-process registry test the client against the
server at the pin, and they go green. The consumer's real-stack lane runs the
registry server image and the CLI binary it pins, and those can be from an
older line. Until the lane runs the contract the pin names, the move is not
qualified.

In the observed case each mismatch showed up only in CI, one red round per
layer:

- the lane's published registry served the new route but never recorded what
  the new client relied on, so a journey failed with `team_unknown` and then
  503 `authority_unavailable`;
- once the lane's registry was built from the pin, the pinned CLI's signed
  create request was refused with 401, because the new registry verifies a
  wider signed envelope before it checks for a conflict;
- `compose up --build <app>` rebuilt and recreated the git-built registry
  under a dependent, whose startup check then failed to connect.

# How to apply

- Before moving an SDK pin, check which registry server and which client the
  lane runs, and plan the lane move in the same change, not after CI fails.
- Build the lane's registry from the pinned commit, and guard it with a test
  that compares the lane's registry source with the SDK pin. That test is the
  elimination route: it turns the next drift into a local red.
- When the pinned CLI cannot make a setup write the new server requires, make
  that write through the SDK's signed path. Keep the real CLI command in the
  test, assert its exact refusal, and read the resulting record back.
- Give a git-built lane service a healthcheck, and make dependents wait on
  `service_healthy`: `compose up --build <app>` rebuilds and recreates it.
- When two server builds can no longer share a schema (an applied migration
  differs), give each its own schema, seed only the rows the test's witness
  needs, and prove the witness through each server's own API.

This refines
[review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md)
for the case where the existing consumer is the deployment lane's server
rather than code, and is the lane-side face of
[identity and routing review needs the real client](/aweb-expert/lessons/identity-and-routing-review-needs-the-real-client.md):
the client and server that matter are the ones the lane actually runs.

**Limit:** one repository and one registry family.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-12-02; notes/an-sdk-pin-move-needs-the-lanes-server-to-move-too.md.
Checked by the harvester: awebai/naapp #101 is merged as d09d861a8b; CI runs
46972551908 (49ee1230), 46975711837 (8152dd16) and 46983039384 (ecfe577f)
concluded failure and 46985797698 (7eb5a25d) success. The failure texts, the
registry and CLI versions, the separate-schema fix and the review ACK are
source-reported.
