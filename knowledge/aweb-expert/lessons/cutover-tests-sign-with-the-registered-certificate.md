---
type: Lesson
title: Cutover tests sign with the certificate the registry holds
description: Past the member-standing cutover a standing statement attests the exact registered certificate, so an app test fixture that changes a member's certificate after registering it, which pre-cutover team auth accepted, is refused standing_invalid; fix the fixture to register the certificate the member signs with, never weaken the check.
tags: [lesson, naapp, member-standing, certificates, testing]
timestamp: 2026-12-02
---

Learned on 2026-12-02 while moving the Secrets app's production-root tests
past the member-standing cutover (task adyx.23.3).

# What happens

Pre-cutover team auth checks the certificate's team signature and looks up
revocation and publication by certificate id. A fixture that registers a
member's certificate and then adds fields to it (here, the member's did:aw)
still authenticates. Past the cutover the standing statement is bound to the
checked certificate's fingerprint and signer, so the same request is refused
`standing_invalid` ("does not attest this certificate and signer"). The test
looks like a regression in the app; the fixture was presenting a certificate
the registry never held.

# How to apply

- When an app's tests turn red at the cutover with `standing_invalid`, first
  compare the certificate the member signs with against the one registered.
- Fix the fixture so the member signs with a registered certificate: register
  the did:aw first, revoke the first certificate (one active alias), add the
  full certificate, then enrol. Do not relax the fingerprint binding to make
  the old fixture pass.
- Expect the same failure in every other app's fixtures as they move past the
  cutover.

The binding itself is a protocol rule owned by the protocol node; this lesson
covers only what it means for app test fixtures.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-02;
notes/standing-statement-attests-the-registered-certificate.md.
Source-reported: the Secrets production-root fixture added the member's did:aw
after the certificate was registered, and the statement was refused until the
owner was re-certified with the full certificate.
