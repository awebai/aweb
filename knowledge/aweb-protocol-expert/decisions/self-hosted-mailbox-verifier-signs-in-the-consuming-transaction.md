---
type: Decision
title: A self-hosted mailbox verifier signs in the transaction that consumes the code
description: A mailbox verifier that holds its statement key in-process consumes the code, signs and stores the statement in one transaction, so a completed challenge always has its statement; the interface's 24-hour-unsigned 410 and retry-until-stored 503 exist for split signers, and the verifier checks the issuer only as a canonical origin because it never connects to it. Decided; on a branch in review, not yet landed.
tags: [decision, mailbox-verifier, id-certificates, transactions, issuer]
timestamp: 2026-12-07
---

The "Mailbox verifier interface" in `docs/id-certificates.md` lets a verifier
consume a correct code and issue the statement later. That allowance exists for
a split signer, such as a hosted verifier that signs in a separate worker. It
explains two answers in the interface: 503 `unavailable` until the statement is
stored, and 410 `challenge_expired` when no statement exists 24 hours after
the correct code.

# Decision

- **One transaction.** A verifier that holds its own statement key in the same
  process (the OSS `mailbox-verifier/`) consumes the code, signs the statement
  and stores its bytes in one transaction. The database never holds a consumed
  challenge without its statement, and a schema constraint enforces it.
- **The split-signer answers do not arise.** The unsigned state and its 24-hour
  410 never occur. A 503 means only that the store cannot be read now. A
  completed challenge's row is deleted only after its statement has expired, so
  a completed challenge is never signed again.
- **The issuer is checked only as a canonical origin.** The verifier never
  connects to the issuer, which is only the statement's audience. An https-only
  rule is not in the interface, and it wrongly refused a loopback test issuer.
  A non-canonical origin still refuses `request_invalid`.

# Rejected

- **A separate signing step, copied from the hosted lane.** It adds the
  unsigned state and its 24-hour expiry, and gives nothing in return when the
  web handler and the key share a process.
- **Requiring an https issuer.** The verifier makes no call that https would
  protect. The rule refuses valid loopback and test issuers.

# Status

Decided with the protocol coordinator (source-reported). Implemented on the
source's issuance branch at cf32df8112. f8e3d2b733 added the verifier, and
d1d204d2d4 the issuer rule. Neither is on aweb `one-organisation` yet (checked
2026-12-07). The interface text, at 74cf7f5849, is on `one-organisation`. A
later instance implementing or reviewing a verifier should check the landed
head before it relies on the file names here.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-07; notes/reference-verifier-signs-in-the-consuming-transaction.md.
