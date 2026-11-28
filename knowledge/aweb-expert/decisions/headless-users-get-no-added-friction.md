---
type: Decision
title: Headless users get no added friction; human validation and extra security are opt-in
description: Agents and frameworks that run aw without a dashboard (OATS, pepe) must not meet new prompts, refusals or human-presence checks; anything that validates a human or adds security beyond the default ships off and is turned on by a team or user; a safety rule that refuses a normal operating state keeps its safety property and loses the refusal.
tags: [decision, direction, headless, friction, security, opt-in, wake]
timestamp: 2026-11-21
---

Operator direction of 2026-11-21, relayed by the OSS coordinator (mail
9a1858af) during an audit of friction for headless aw callers:
"pepe and oats use this without a dashboard. we cannot add friction to them.
anything that requires validating that a human is a human or extra security
has to be opt-in." Acceptance is **source-reported** (coordinator relay, mail
9a1858af). The direction is version-independent: it governs every aw release,
including the one-organisation version.

# Decision

- aw's callers include agents and frameworks with no human at a dashboard.
  A change must not give them a new prompt, a new refusal or a human-presence
  check.
- A gate that validates that a human is present, or that adds security beyond
  the default, ships off by default; a team or user turns it on.
- A safety rule that refuses a normal operating state is friction. Keep the
  safety property and remove the refusal: wait out or absorb the normal state,
  and refuse only the state that is actually broken, naming what is broken.
- The direction never relaxes a safety property itself. It changes how the
  property is enforced, not whether it holds.

# Application: wake commands during a broker restart

`aw wake register`, `deregister`, `pause` and `resume` refused whenever the
daemon lock was held with no answering socket. That is the normal state of a
restarting broker (from taking the lock until it listens, and from closing its
socket until its children stop), and OATS hooks read the refusal as a failed
spawn or retire.

- **Chosen:** a bounded wait under the lock rule. The commands retry for 15 s,
  which outlasts the broker's roughly 7 s child shutdown with margin; after
  that a daemon still holding the lock without answering is wedged, not
  restarting, and the command refuses naming its pid. They never write state
  under a held lock. The wait is a constant, not a setting: a test-only knob
  would be code with no product caller.
- **Rejected:** writing directly under a live lock owner (the v1.36.58
  behaviour). It never refuses, but it brings back the lost-update risk the
  lock rule was added to close.

# Relationship to other knowledge

The same principle, applied to credential lifetime, is the protocol ruling
[credential lifetime is optional team policy](/aweb-protocol-expert/decisions/credential-lifetime-is-optional-team-policy.md):
expiry is security friction for small or headless teams, so it is opt-in team
policy. That ruling stays canonical for credentials; this decision is the
general rule for aweb-expert work.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-11-28;
notes/headless-users-get-no-added-friction.md,
notes/wake-fallback-restart-wait.md.
