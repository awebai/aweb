---
type: Decision
title: Own-domain issuance - the key holder signs, a separate verifier proves the mailbox
description: For an own-domain organisation, self-hosted or hosted, the domain's key holder signs the next person's ID and hosting gives the hosted service no custody; the inviting person authorises one exact invitation once and the holder finishes later after rechecking, resuming the same pending request if it was unavailable; mailbox evidence is a signed statement from a verifier that is not the signer, bound to the issuer, invitation and exact signed request. Ruled, not yet landed.
tags: [decision, identity, issuance, key-holder, custody, invitations, mailbox-verification]
timestamp: 2026-12-08
---

**Status:** ruled by the coordinator on 2026-12-08 (task aweb-adyx.11.1.4.1;
source-reported). Implemented on the source's branch at `04f8e0ad6d`, which was
handed over for review and is on neither `main` nor `one-organisation`
(harvester check). The mailbox verifier interface has no implementation yet,
and the cross-service end-to-end run has not happened.

# Decision

**Who signs.** For an own-domain organisation, the authorised issuer of the next
person's ID is the domain's key holder, in both the self-hosted and the hosted
profile. Running the infrastructure gives the hosted service no custody, so the
hosted operator never signs. Founder keys stay where they are. Importing them into
a holder and rotating is a separate, optional custody migration, never a
step of issuance.

**One authorisation.** The inviting person authorises one exact invitation,
once. The holder completes it later, while that person is away, after rechecking
their current issuance standing, the invitation's policy and the recipient's
evidence. If the signer is unavailable, the original request stays pending. The
recipient is told what it waits for, and issuance resumes against the same
signer while the invitation is valid. There is no second approval and no
replacement request. A retry reuses the original.

**Who proves the mailbox.** Mailbox evidence is a signed mailbox-verification
statement from a verifier that is not the signer. The organisation chooses and
pins its verifier (see
[the mailbox check is an account-free verifier interface](mailbox-check-is-an-account-free-verifier-interface.md)).
The statement binds the verified address and the verifier's audience to the
exact issuer, the invitation and the recipient's signed request (identity and
subject key). The issuer checks that binding and the statement's validity
before it signs. A generic login token, or the fact that a link was delivered,
is not mailbox evidence.

**What it does not do.** The recipient registers with their own key. Issuance
grants no team access and carries no human-presence evidence. Where policy
applies, the independent fingerprint-comparison path stays available.

# Rejected

- **The hosted operator signs because it runs the infrastructure.** That
  invents custody by hosting. The custody table in
  `docs/human-approval-architecture.md` (at `04f8e0ad6d`) keeps an own-domain
  organisation's keys with the organisation even when aweb runs the servers.
  Only a hosted child under aweb.ai has the hosted service as holder.
- **The signer also verifies the mailbox.** The ruling keeps them separate, so
  mailbox control is an independent input the signer checks. It is not a fact
  the signer asserts about its own act.
- **A second approval when the signer comes back.** The inviting person's one
  authorisation covers that exact invitation. The holder's recheck at
  completion handles standing that changed in between, so a second prompt
  would add nothing. It would also make an unavailable signer a reason to
  re-ask the human.

This applies [owner binding needs independent authorities](owner-binding-needs-independent-authorities.md)
to issuance: who authorises, who signs and who proves the mailbox are
independent inputs that must agree at the moment of signing.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof,
2026-12-08; notes/bob-issuance-signer-and-verifier-decision.md. That note's
original verifier line was superseded the same day by the account-free
interface ruling, and only its signer half is used here. The source reports
real-stack tests (real holder process, registry, Postgres and DNS) for issuance,
resume after an unavailable signer, and refusal of evidence for another request
or from an untrusted verifier. The harvester did not run them.
