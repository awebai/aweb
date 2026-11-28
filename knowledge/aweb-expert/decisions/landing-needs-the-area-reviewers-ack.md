---
type: Decision
title: Landing needs the area reviewer's ACK, not Antares'
description: A landing head needs its area reviewer's ACK on the exact SHA, as the team instructions say; Antares' approval is not on the landing path, Antares reviews bodies of work from time to time, and dispatch never holds a head only for an Antares ACK.
tags: [decision, review, landing, integration]
timestamp: 2026-11-28
---

# Decision

Before dispatch lands a head, it needs:

1. the ACK of that area's reviewer, as the active team instructions name it,
   on the exact SHA being landed;
2. a green gate, or a standing ruling that the change lands without one;
3. a target branch that has not moved since the gate, or has moved only in a
   way a standing ruling covers.

Antares' approval is not one of these. Antares reviews bodies of work
thoroughly from time to time, outside the landing path. Dispatch does not
hold a head only because it has no Antares ACK.

If an author or the coordinator asks for an Antares ACK on one head, point to
this decision and ask whether the request is a deliberate exception for that
head. An exception applies to that head only.

# Why

On 2026-11-28 two heads were held for an Antares ACK under a misreading that
Antares must ACK every landing head. Each hold cost a round trip and a relay
that nobody was watching. An Antares ACK on every head adds no check the area
reviewer has not already made on the same SHA. A future dispatch or
coordinator instance that reads "Antares must ACK" in an old thread would
repeat the hold, so the rule is recorded here.

# Rejected

- **An Antares ACK on every landing head.** This was the misread rule. It
  puts a second reviewer on the critical path of every landing for no
  additional check.

# Acceptance

The operator (Juan) ruled on 2026-11-28, relayed to the dispatch seat by the
coordinator in aweb mail: **source-reported**. The ruling supersedes the
coordinator's two earlier holds that day. One of the two heads had already
landed with both ACKs before the ruling.

Evidence: OKF proposal from aweb-expert/aweb-expert-gate-dispatch, 2026-11-28; notes/landing-needs-area-reviewer-ack.md.
