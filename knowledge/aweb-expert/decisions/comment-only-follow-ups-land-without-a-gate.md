---
type: Decision
title: A comment-only follow-up to a gated head lands without a gate
description: A follow-up that changes only comments on a head that already passed its gate lands like reviewed docs-only work, with no new gate; it needs the reviewer's ACK of the delta, the author's confirmation that the diff is comment-only, and dispatch's own diff check, and any non-comment line sends it to the target's next composition.
tags: [decision, gate, integration, review, landing]
timestamp: 2026-11-28
---

# Decision

A head has passed its candidate gate. A follow-up on top of it changes only
comments. Dispatch lands the follow-up the way it lands reviewed docs-only
work, with no new gate, once all three of these hold:

1. the reviewer has ACKed the delta, on its exact SHA;
2. the author has confirmed that the diff changes only comments;
3. dispatch has read the diff itself and found that every changed line is a
   comment.

Then dispatch fast-forwards the target to the follow-up and reads the remote
ref back.

If any changed line is not a comment, the follow-up does not land this way.
It waits for the target's next composition and goes through the normal gate.

# Why

A candidate gate takes about 45 minutes of the shared gate host. A change
that touches only comments does not change anything the gate checks, so a
second run would give the same result at full cost. The case that set this
rule was two comment lines in a Dockerfile on a gated head.

The three checks keep the guarantee the gate gives. The gated head is
unchanged except for the follow-up. The reviewer's ACK covers the delta. Two
independent reads, the author's and dispatch's, establish that the delta has
no line the gate could observe.

This extends the standing rule for reviewed docs-only work: a gated head
whose target moved only by reviewed docs-only commits lands without a regate
when its reviewed diff is unchanged. It does not relax
[skipping the train skips the only full run](/aweb-expert/lessons/skipping-the-train-skips-the-only-full-run.md):
the head ran its full gate, and only comments changed after it.

# Acceptance

A coordinator ruling of 2026-11-28, relayed to the dispatch seat by aweb
mail: **source-reported**.

Evidence: OKF proposal from aweb-expert/aweb-expert-gate-dispatch, 2026-11-28; notes/docs-landing-does-not-force-regate.md.
