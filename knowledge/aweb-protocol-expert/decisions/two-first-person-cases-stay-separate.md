---
type: Decision
title: The two first-person cases stay separate
description: A holder-issued first person (created by the operator with issue-person) registers with `aweb id human register FILE`, ported unchanged from aw, and the issued file is never pushed through `id parent import` by manufacturing a CSR; a founder-created person (org create, local controller) gets no extra register step, no second identity and no key move into a holder, and if founder custody cannot authorise an invitation that gap stays visible. Ruled, not yet landed.
tags: [decision, identity, issuance, key-holder, custody, aweb-cli]
timestamp: 2026-12-08
---

**Status:** ruled by the coordinator on 2026-12-08 (task aweb-adyx.11.1.4.1;
source-reported). `aweb id human register` is implemented on the source's
branch at `04f8e0ad6d`, which is on neither `main` nor `one-organisation`
(harvester check).

# Decision

Before [own-domain issuance](own-domain-issuance-holder-signs-verifier-proves-mailbox.md)
can run, the inviting person must be a current person known to the issuer. That
first person arrives in one of two ways, and the two are never merged.

1. **Holder-issued.** The key holder already owns the issuer key, and its
   operator creates the person with `issue-person`. The person completes
   registration with their own key using `aweb id human register FILE`, which is
   aw's command ported to aweb with its behaviour unchanged.
2. **Founder-created.** `org prepare` / `org create` registers the founder and
   their admin membership with a local controller. The founder goes straight on
   to inviting. There is no extra register step, no second identity, and no move
   of the founder's keys into a holder. If founder custody cannot yet authorise
   an invitation as that same person, the gap stays visible to the teams that
   own it. It is not worked around.

# Rejected

Each rejected road invents an authority path the spec does not have.

- **Routing the issued file through `id parent import` by manufacturing a
  CSR.** An operator-issued certificate has a different binding from a
  retained request/response pair. A fabricated request would claim an exchange
  that never happened.
- **Giving the founder a register step or a second identity.** That makes two
  identities for one person.
- **Moving the founder's keys into a holder so the holder-based flow or a test
  passes.** That is a custody change made for convenience. Import-and-rotate
  is a separate, optional migration.

Isolated Go tests may register the first person with a helper. The holder
integration must exercise the real issued file with the native command and check
the registered ID at the selected registry. This follows
[tests exercise the real authority](tests-exercise-the-real-authority.md).

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof,
2026-12-08; notes/bob-issuance-two-alice-cases.md. Harvester check:
`cli/go/aweb/cmd/aweb/id_human_register.go` exists at `04f8e0ad6d`.
