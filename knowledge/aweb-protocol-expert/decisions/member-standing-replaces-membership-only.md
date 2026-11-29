---
type: Decision
title: Member standing replaces membership checks only
description: A member-standing statement replaces team-key resolution and certificate standing for ordinary admission, but never identity binding or the creator chain, which keep their owners and use only local evidence; streams and after-lock-wait checks re-decide on the same applied view, and activation waits for a qualified local identity-evidence owner. Ruled; implementation in review, not landed.
tags: [decision, member-standing, identity, creator-chain, streams]
timestamp: 2026-11-29
---

Ruled by protocol coordination, the spec owner, on 2026-11-29 (mails
46377053 and 2baf80da), for the B5(d) consumer. Binding until superseded on
the record. The consumer's other rulings are in
[member-standing consumer rulings](/aweb-protocol-expert/decisions/member-standing-consumer-rulings.md).

**Status (2026-11-29):** ruled. The implementation is in review and is not on
aweb one-organisation.

# Decision

- **Replaced by the statement:** team-key resolution and certificate standing.
  - Verify the complete certificate with the accepted team key of the matching
    live-connect row.
  - Match its fingerprint and signer to the statement, and use the complete,
    fresh applied feed.
  - For that ordinary effect there is no signature-failure registry refresh
    and no old certificate-standing lookup. A new credential needs a live
    connect.
- **Not replaced:** identity binding (did:aw, address, current key) and the
  creator chain. The statement attests membership only. The row cannot make a
  changed mapping or chain current.
  - Their owners keep the existing semantics, from local evidence only,
    refreshed outside request verification.
  - On a cold or expired cache a route may keep its allowed reduced
    attribution. A route that requires the evidence refuses before the effect.
  - The gate never makes a live fallback. PREFER_LIVE may consume local
    evidence, but the current identity-binding helper does network I/O on a
    miss, so it cannot be used inside the gate as it is.
- **Streams:** opening, and each existing authorization boundary, decide on
  the same statement and applied feed. A deny, a stale feed, an invalid row or
  an expired statement ends the stream. A room keeps its own binding and chain
  check, and an ID-grant stream keeps its grant checks.
- **After the writer's last lock wait:** re-check membership on the applied
  view with the qualified clock. This is not a creator-chain recheck. It is
  the rule in
  [evidence freshness must survive lock waits](/aweb-protocol-expert/lessons/evidence-freshness-survives-lock-waits.md)
  applied to standing.
- **Activation is held** until a local identity-evidence owner exists. It must
  be refreshed outside admission and bounded for enrollment, the exact subject
  and key, and chain authority. A warm cache or a copy of the connect marker
  does not qualify. The common gate and the after-wait check are built now.
- Before changing any route's semantics, list every ordinary route whose
  required identity evidence has no suitable local source, with its exact
  effect and refusal.

# Effects that keep their own checks

- **Messaging:** an enrolled sender keeps the verified creator chain. A
  presented chain that has not been verified cannot fill the field, and
  missing evidence does not make a sender unenrolled. An effect that needs the
  chain refuses transiently before acceptance, fanout or insert, in the
  existing typed evidence-unavailable shape.
- **inbound-mode and E2E key publication:** keep a current identity-authority
  check scoped to the effect. The last observed key plus standing is not
  enough. If the check is unavailable, refuse and write nothing; the existing
  409 stays.
- Recipient resolution and namespace suggestions keep their owners. Issuer
  validity for delegated grants stays a separate check.
- Tasks answer, hook-binding owner acts, app install and approval stay live.
  Ordinary app calls, and grant list, status and revoke, use standing for
  admission. A stored `subject_did_aw` is a record field, never proof.

# Rejected

- Letting reconnect-free standing validate a stale creator chain or grant a
  human role (docs/id-certificates.md).
- A live identity lookup inside the standing gate as the fallback for missing
  local evidence.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-11-29; notes/b5d-consumer-rulings.md.
The rulings are source-reported, from mail the harvester cannot read.
