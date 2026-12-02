---
type: Decision
title: A skill that ships to customers stays generic
description: OSS skills such as aweb-coordination reach customers' OATS seats, which compose no particular team's rules, so they never carry one team's own rules; the team's souls carry the override in their own text, and the team rules composed into AGENTS.md govern wherever a shipped skill says otherwise.
tags: [decision, skills, oss, customers, souls]
timestamp: 2026-11-29
---

Ruled by the OSS coordinator (95f70fdd) on 2026-11-29, while the team's working
rules moved out of `aw instructions` into a workspace capability.

# Decision

- An OSS skill that ships to customers, such as `aweb-coordination`, stays
  generic. Customers' OATS seats compose that skill but not our team's rules,
  so a team rule written into it points customers at rules they don't have.
- Where the skill describes a service-side command that our team no longer
  uses the same way (for example `aw instructions`), the skill scopes that
  command to plain aw teams. It does not describe our team's alternative.
- Our team's souls carry the override in their own text: the team rules
  composed into AGENTS.md govern wherever a shipped skill says otherwise.
- The two halves land on different branches. The skill edit goes with the
  product, on `one-organisation`; the soul text goes to the default branch,
  because [soul changes take effect only from the default branch](/aweb-expert/lessons/soul-changes-take-effect-from-the-default-branch.md).

# Rejected

Editing the shipped skill to state our team's rules directly. It would be
simpler for our seats, and wrong for every customer seat that loads the same
skill.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-11-29;
notes/oats-soul-changes-land-on-default-branch.md. The coordinator ruling
(95f70fdd) is source-reported.
