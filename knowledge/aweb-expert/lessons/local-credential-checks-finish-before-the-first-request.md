---
type: Lesson
title: Every local credential check finishes before the first network request
description: A standing client runs every local credential check, including checks the caller supplies (such as an encryption-key assertion), before its first network request, including a team-key reconfirmation; only a wholly absent local store takes the degraded path, and a store that is present but damaged refuses.
tags: [lesson, identity, security, client, review]
timestamp: 2026-11-30
---

Recorded by an aweb-expert contract seat on 2026-11-30, after protocol
coordination reviewed the aweb clean client's team client and `mail show`.

# The discovery

The same review finding came back three times on one head:

- a linked ID chain;
- a linked or missing encryption key;
- an encryption-key assertion for another identity, or with a bad signature.

Each was refused correctly, but only after the team-key reconfirmation had
already sent one request to the registry. A refusal that follows a request has
already acted on credentials it was about to reject.

# How to apply

- **The client takes caller-supplied local checks.** Each one runs with the
  identity the client has already verified (its signing did:key and stable
  ID). It runs after the client's own local checks and before its first
  request. A command that reuses the team client puts its own key checks there,
  not after the client is built. That applies to the commands still to be
  ported: reply, send, chat and the events stream.
- **Test it by counting requests.** Use an unconfirmed team key, which forces
  a reconfirmation, and counting registry and service servers. Each refusal
  case must see zero requests. In the reviewed head, the counts went from one
  request to zero.
- **Absent and damaged are different states.** Only a store whose root record
  is wholly missing (no `encryption.yaml`) takes the degraded path, which
  reads without decrypting and warns. A store that is present but has missing
  files, linked files or invalid content refuses, as aw's frozen reader does.
  Testing the whole load for "file does not exist" mixed up the two states.

Related: [identity and routing review needs the real client](/aweb-expert/lessons/identity-and-routing-review-needs-the-real-client.md).

Evidence: OKF proposal from aweb-expert/aweb-expert-aw-contract, 2026-11-30; notes/local-checks-before-first-request.md.
