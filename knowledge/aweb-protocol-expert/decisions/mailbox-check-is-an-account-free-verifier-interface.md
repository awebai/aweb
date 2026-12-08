---
type: Decision
title: The mailbox check is an account-free verifier interface, never a hosted sign-in
description: An own-domain issuer proves the recipient's mailbox through a public, account-free verifier interface specified in the OSS repository and pinned by canonical base URL and statement key; reusing a hosted product's CLI sign-in was rejected because completing it verifies an account and issues a session, which the identity operation never authorises, and a self-hosted organisation has no hosted account. Ruled; specified on a branch, not yet implemented.
tags: [decision, identity, issuance, mailbox-verification, boundary, self-hosting]
timestamp: 2026-12-08
---

**Status:** ruled by the coordinator on 2026-12-08 (task aweb-adyx.11.1.4.1;
source-reported). The source reports that the interface was agreed with the
hosted service's owner. It is specified in `docs/id-certificates.md`
("Mailbox-verification statement" and "Mailbox verifier interface") on the
source's branch at `04f8e0ad6d`, which is on neither `main` nor
`one-organisation` (harvester check). The native client, the reference verifier
and the hosted adapter are not yet implemented.

# Decision

The mailbox check in [own-domain issuance](own-domain-issuance-holder-signs-verifier-proves-mailbox.md)
goes through a small public verifier interface. It needs no account and no
session.

- **Specified in the open repository** with conformance cases. The protocol
  documents, not any one deployment, define it.
- **Pinned by the issuer** by canonical base URL (the team-server URL rule)
  and statement key. The invitation and the statement carry that same base.
- **Self-hostable.** A self-hosted organisation runs a reference verifier with
  no private checkout and no aweb account.
- **The hosted service is an adapter.** It implements the same interface over
  its own mail delivery, throttles and expiry, and never enters its account
  sign-in.
- **The boundary does not move.** The private-boundary baseline is not widened
  to admit a hosted route into this path.

The wire shapes, limits and refusals are in the document above. This concept
records why the interface exists.

# Rejected

Reusing the hosted product's email-code CLI sign-in as the verifier. It was the
first design, and the private-boundary check flagged its hosted routes in the
OSS client. That client was removed completely. The coordinator then ruled the
approach out on substance:

- completing that sign-in marks an account verified and issues an account
  session, and the identity operation authorises neither;
- a self-hosted organisation has no hosted account to sign in with;
- it makes the open issuance path depend on one operator's deployment.

A working hosted login is the tempting shortcut. Any "proof of mailbox" built on
it brings account and session authority into an identity operation that never
granted it. A boundary-check failure on this path is a signal to fix the design,
not to widen the baseline.

Related: [owner binding needs independent authorities](owner-binding-needs-independent-authorities.md),
which likewise refuses to let an account or session stand in for a different
authority.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof,
2026-12-08; notes/mailbox-verifier-is-a-public-account-free-interface.md. Harvester
check: both sections are present in `docs/id-certificates.md` at `04f8e0ad6d`.
