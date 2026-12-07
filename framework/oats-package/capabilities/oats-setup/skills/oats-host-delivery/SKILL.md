---
name: oats-host-delivery
description: >-
  Use when setting up or checking how messages reach the agents on a host:
  Claude channel delivery and the host wake broker. Also for "why didn't my
  agent wake", `wake-daemon-not-running`, `joined-team-poll-only`,
  `claude-channel-mode-default`, `channel-dev-confirmation` and the
  development-channel prompt. At this review checkpoint, host message
  delivery is not available for this release: the skill says so. Part of
  the setup and config of an OATS workspace (oats.setup); day-to-day
  operation inside an instance is aweb.core (formerly oats.core).
---

# Host message delivery: Claude channels and the wake broker

**Not available at this review checkpoint.** How messages reach the agents
on a host (Claude channel delivery and the host wake broker) is part of
messaging. Messaging setup for this framework's release is not built yet:
agent addresses, mail and wake come from aweb's native setup over its
standing client, with the standing wake unit as its service. Tell the person so in one sentence, and stop.

Never use the frozen OATS line's procedure in its place:
`oats aweb wake install`, a hand-written unit for `aw wake run`, and the
`oats.aweb` provider's channel settings configure a different product.
