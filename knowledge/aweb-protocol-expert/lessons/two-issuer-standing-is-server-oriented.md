---
type: Lesson
title: Two-issuer standing is server-oriented
description: The aweb server attributes a member's did:aw to its own configured registry, so a cross-issuer member gets reusable standing only with the identity at the server's registry and the team at another; "team at the server's registry, identity elsewhere" falls back to no covering issuer, and supporting it is a key-authority decision, not a test or fixture fix.
tags: [lesson, identity, did-aw, registry, cross-issuer, standing]
timestamp: 2026-12-02
---

On a live connect the server verifies the member's `did:aw` key with its
configured registry client and records that fact as issued by the configured
registry (`_verified_standing_identity` in `server/src/aweb/routes/connect.py`
on `one-organisation`; the address and chain facts come from their domain's
registry). Reusable identity evidence is kept only when one registry covers
every fact (`covering_issuer`, the commit rule in `docs/awid-sot.md`).

So the two orientations of a two-issuer member are not symmetric:

- **Identity at the server's registry, team at another:** supported.
- **Team at the server's registry, identity at another:** the key lookup at the
  server's registry answers 404, the identity binding falls back with its global
  claim withheld, the evidence has no covering issuer, and ordinary requests are
  then refused as if no ID statement had been sent.

Observed 2026-12-02 on the real two-registry fixture with the identity at the
second registry: registry `GET /v1/did/<id>/key` 404, `POST /api/v1/connect`
200, then an ordinary request 401 `standing_invalid` ("standing must be an
array of one team statement").

# How to apply

Asked to "prove two-issuer" in a given orientation, first check which registry
the server resolves the identity at. If it is the unsupported orientation,
stop and take it as a decision: resolving a foreign `did:aw` at the registry
its domain selects changes the server's identity path and key authority, which
is trust work that needs its design and review before code. Do not widen the
team's visibility, replicate credentials across registries or patch the
fixture to make the test green; that proves an orientation the product does not
implement.

Consistent with [identity and routing review needs the real client](/aweb-expert/lessons/identity-and-routing-review-needs-the-real-client.md):
an unverified `did:aw` never reaches policy.

Related: [tests exercise the real authority](/aweb-protocol-expert/decisions/tests-exercise-the-real-authority.md),
[accepted guarantees change only by ruling](/aweb-protocol-expert/lessons/accepted-guarantees-change-only-by-ruling.md).

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-12-02; notes/server-resolves-did-aw-only-at-home.md. Task aweb-adyx.10.6. The harvester checked `_verified_standing_identity`, `covering_issuer`, the withheld global claim in `server/src/aweb/identity_binding.py` and the 401 message in `server/src/aweb/standing_admission.py` on `one-organisation` (cd7850247); none of this is on `main`. The fixture run is the source's and was not re-run.
