---
type: Decision
title: A hosted read of encrypted mail goes through the process that holds the keys
description: When a custodial deployment keeps receiving keys out of the process that renders mail, that process asks the key holder, which authorises each read from authoritative state and returns plaintext sealed to an ephemeral key bound to one expiring read; the guarantee is no offline decryption with a stolen long-lived key, never that nothing leaks, and "not readable here" is only for mail the operator cannot decrypt. Ruled, not yet built.
tags: [decision, e2ee, custody, hosted-custodial, decryption, guarantees]
timestamp: 2026-11-28
---

A hosted custody operator can decrypt through a hosted recipient's wrap, and
the contract scopes that authority to the authenticated custodial identity
(`docs/e2e-messaging-contract.md`, "Hosted-custody interoperability"). Any
hosted surface that shows such mail must choose where decryption happens: a
key in the rendering process, reads routed to the key holder, or no plaintext
at all. This decision is for the deployment that keeps every receiving private
key in a separate key-holding process and never builds a key ring in the
process that renders mail.

**Status:** agreed by protocol coordination on 2026-11-28 as a ruling on a
custodial deployment's design, after one return that corrected the guarantee
(below). The design is in review and nothing is built.

# Decision

- **The renderer asks the key holder.** It records a read request carrying an
  ephemeral X25519 public key that it holds only in memory.
- **The key holder authorises the read from authoritative state.** It checks:
  - the session;
  - the account's current right to act as the identity;
  - that the message's recipient is that identity;
  - that the wrap is addressed to that identity's receiving key, active or
    archived.

  It verifies the envelope before it selects the wrap, and an archived key
  opens history.
- **The reply is sealed and bound.** The key holder returns only ciphertext
  sealed to the ephemeral key, through a short-lived channel, so nothing at
  rest can be opened. Each sealed reply binds the ephemeral key to:
  - one expiring read;
  - the authenticated session;
  - the exact acting identity;
  - the requested message, or a bounded page.

  The tests a builder needs cover a changed recipient, a substituted response
  key and a stale session.
- **Reads are accounted for, content is not kept.** Each read is journalled
  without its content and rate-limited. The plaintext is never stored, logged
  or cached.

# The guarantee, stated correctly

What keeping keys in the key holder prevents is **offline decryption with a
stolen long-lived key**. Do not claim more:

- a compromised renderer keeps any plaintext it saw;
- a stolen session keeps making the reads it authorises until it expires or is
  revoked.

The first statement of this design claimed that every past and future message
stays protected once a compromise is fixed. Protocol coordination returned it
as too strong. State the guarantee as "no offline decryption with a stolen
key", never as "nothing leaks".

# "Not readable here" is not a fallback

"Not readable here" is the permanent display for mail the operator cannot
decrypt at all: a self-custodial recipient, or no wrap to a key the operator
holds. The contract forbids hosted plaintext views of self-custodial v2 E2E
content (`docs/e2e-messaging-contract.md`, "Hosted Surfaces, Notifications,
Channel, Pi, And `aw run`"). It is never an interim state for mail the
operator can decrypt.

# Subjects are content, not metadata

An `encrypted_v2` row stores no subject as well as no body
(`docs/e2e-legacy-plaintext-policy.md`, the content-mode table). So a list
view that shows subjects needs the same read through the key holder, not only
the message view. A list without that read shows only metadata.

# Rejected

**A decryption key held by the renderer.** One theft gives offline,
undetectable reading of all past and future mail, and only a key rotation ends
it.

Related: [vary independent assurance dimensions](/aweb-protocol-expert/lessons/vary-independent-assurance-dimensions.md),
which keeps custody separate from who can read a session.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-pilot-custody, 2026-11-28; notes/hosted-decryption-reads-go-through-the-key-holder.md.
The ruling and its return are source-reported. The harvester checked the cited
contract text on aweb main at f355fd379. The deployment's own design document
is not cited here, because OSS knowledge does not refer to hosted sources.
