---
type: Decision
title: Standing for an irreversible outbound effect is decided before dispatch
description: An ordinary writer is fenced at the member-standing cutover by re-deciding standing inside its committing transaction, after its last lock wait, so a refusal rolls back; an outbound federated mail or chat delivery cannot be rolled back, so it gets the same request/receipt check before dispatch and before every redispatch, holds no database lock across the network, and keeps its local projection once the remote side accepts. Read markers are ordinary commit-fenced writers. Ruled; not yet implemented on the outbound paths.
tags: [decision, member-standing, fencing, federation, mail, chat, transactions]
timestamp: 2026-12-01
---

Ruled by protocol coordination, the spec owner, on 2026-12-01, in its review
ACK of the B5(d) mail and chat fences (aweb-aeal.5.4). The ruling is
**source-reported**: it came by mail the harvester cannot read.

**Status (2026-12-01):** ruled. The outbound paths are not yet fenced this way,
and none of it is on aweb main.

# Decision

- **Ordinary writers** are fenced by re-deciding standing inside the
  committing transaction, after the writer's last lock wait. A refusal there
  rolls the write back, so nothing happened. This is the rule in
  [evidence freshness must survive lock waits](/aweb-protocol-expert/lessons/evidence-freshness-survives-lock-waits.md)
  applied to standing.
- **Read markers** (mail ack, chat read, room notice ack) are ordinary writers
  and get the commit fence.
- **An irreversible outbound effect** (delivering mail or chat to a federated
  remote) cannot be rolled back once delivered. Its standing decision goes
  **before the dispatch**, after route and policy work, and again before any
  redispatch. It uses the same request/receipt checker as the commit fence.
- Hold no database lock across the network call.
- Once the remote side has accepted the effect, keep its local projection.
  Do not refuse afterwards.

# Why

A commit-boundary fence placed after delivery refuses only the local record of
a send that already happened. The remote copy stays; the sender's own record of
it is lost. So before fencing a writer, first ask whether its effect is
reversible: if it is, fence at commit; if it is not, fence before the point of
no return. This is the standing case of
[gate before the point of no return](/aweb-protocol-expert/lessons/gate-before-the-point-of-no-return.md).

# Rejected

The commit fence on an outbound federated send, which would fire after
delivery.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-12-01; notes/standing-fence-before-irreversible-dispatch.md.
The ACK (4a99e8b9) was of fences head 518b8eebe7, and named the outbound
dispatch points in `mail_send.py` and `chat_send.py` on aweb one-organisation
at eb19cdd561. That head is a review branch, not implementation evidence for
the outbound paths.
