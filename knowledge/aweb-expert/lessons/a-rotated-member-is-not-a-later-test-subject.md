---
type: Lesson
title: A rotated member is not a later test subject
description: After aw id rotate-key, a global member's team certificate and its aweb runtime projection keep the old did:key, so its fresh sends are refused inside the CLI before any request while continuations still work; no documented operation re-projects it, so never make a rotated member the subject of a later fresh-send or revocation check.
tags: [lesson, identity, key-rotation, revocation, testing, journeys]
timestamp: 2026-11-28
---

# The discovery

`docs/aweb-sot.md` (Certificate reissuance) says that after `aw id rotate-key`
the team controller issues a new certificate for the new did:key. Until that
happens, the member's team certificate still names the old key. On
2026-11-28 the OSS user journey rotated a global member's key in one phase and
used the same member for later checks:

- **Continuations still pass.** Replies in an existing conversation are signed
  with the global identity credential, so they keep working after rotation.
- **Fresh sends are refused locally.** Every fresh send fails inside the CLI,
  before any request reaches the server, with "signing key did:key ... does
  not match certificate member_did_key ...".
- **Reissuing the certificate is not enough.** Removing the old certificate
  and admitting the rotated key through AWID moves the registry and the local
  certificate to the new key. The aweb runtime projection (the member's agent
  row) still holds the old did:key. The same document says revocation does not
  change that projection, and no documented lifecycle operation re-projects a
  rotated global member.

Re-projecting a rotated global member is product work. The OSS coordinator
ruled so on 2026-11-28 and is filing it. This lesson's rule holds until that
work lands; whoever lands it should update this concept.

# How to apply

- In a journey or test that rotates a member's key, never make that member the
  subject of a later fresh-send, membership or revocation check. Give the later
  check a member whose key never rotates, created and joined the same way.
- Do not add certificate reissue steps to a test to "repair" a rotated member.
  They move AWID and the local certificate but not the projection, so the
  member still does not work.
- A revocation proof has two parts. First a positive control: the same
  credential is accepted just before the removal. Then an exact refusal: the
  status and reason the server returns for a revoked certificate
  (`401 certificate_revoked`), never a match on a word such as "certificate".
  The general rule is in
  [a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md).

# How it showed

The journey's revocation phase used to accept any refusal output containing
"revoked", "unauthorized", "401" or "certificate". For the rotated member, the
CLI's local key-mismatch refusal contains "certificate", so the phase passed
without any request reaching the server, and so without proving revocation. A
positive-control phase added to the journey failed first, because the rotated
member's "accepted" send was refused. That exposed the problem. The fix moved
the positive control and the revocation to a never-rotated member and kept the
exact `401 certificate_revoked` assertion. The rotation and continuation
checks stayed as they were.

# Provenance

Composed gate run on 2026-11-28 at cadc2abb84 went red in the positive-control
and revocation phases. The fix is 0bcd44e00b, on aweb main at 0b30ddc808,
whose gate passed those phases. The harvester checked that 0bcd44e00b is on
main and that its message names the projection as the reason the reissue steps
were removed. It also checked the CLI refusal text in `cli/go/awid/client.go`
and the old word-match refusal check in `scripts/e2e-oss-user-journey.sh` at
d4c3f3720.

Evidence: OKF proposal from aweb-expert/aweb-expert-contracts, 2026-11-28;
notes/rotated-global-member-needs-certificate-reissue.md.
