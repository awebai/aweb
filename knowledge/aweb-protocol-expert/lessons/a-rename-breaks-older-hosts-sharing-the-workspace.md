---
type: Lesson
title: A capability id rename breaks older hosts sharing the workspace
description: Under an id rename with an alias, older kernels keep working only while the files keep the old id; once any file in a shared workspace is renamed, an older host refuses the soul, with the new id's floor when every level is renamed and with E_SKILL_DUPLICATE naming both ids when levels mix. Test old kernels with the renamed id at each level and in mixed form, and require the upgrade text to say renaming is safe only once every host that spawns from the workspace runs the new kernel.
tags: [lesson, review, compatibility, capabilities, rename, installed-review]
timestamp: 2026-12-07
---

When a capability id is renamed with a compatibility window (the core's
`oats.core` becoming `aweb.core`), a new kernel reads the old id as the new
one and warns operators to rename it. An older kernel has no alias. It keeps
working only while every file it reads still names the old id.

A workspace is shared by every host that spawns from it. One host upgrades,
follows the warning and renames a file; the hosts still on the older kernel
then refuse that soul:

- **Every level renamed** (soul and workspace default both name the new id):
  the older kernel resolves the new id and refuses it by its floor,
  `E_CAPABILITY_INCOMPATIBLE`.
- **Levels mixed** (soul names one id, default the other, in either
  direction): the older kernel resolves both ids as separate capabilities that
  carry the same skills and refuses `E_SKILL_DUPLICATE`, naming both ids,
  before any floor check. The code points at a duplicate skill, not at the
  rename.

Both refusals fail closed and write no home. The candidate kernel resolves one
core in all six combinations. The failure is in the guidance: the reviewed
docs promised that a kernel before the rename "composes the same `AGENTS.md`
from this package … for any soul", and the release notes told operators to
rename with no condition on the other hosts. The warning itself drives the
rename that stops them.

# How to apply

- In any id-rename or alias review, test older kernels with the renamed id at
  **each level** and in **mixed form**, not only as the workspace default. A
  test through the default alone makes the compatibility promise look
  unconditional.
- Check that the upgrade text and the rename warning say renaming is safe
  only once every host that spawns from the workspace runs the new kernel.
- Elimination route: the fix is that text, in the release notes and the
  capability docs. Released older kernels cannot gain the alias or a clearer
  refusal, so the misleading `E_SKILL_DUPLICATE` stays; a reviewer who knows
  it can name the cause.

This is the shared-workspace side of a rule the
[released-clients decision](/aweb-protocol-expert/decisions/released-clients-are-a-permanent-constraint.md)
states for servers: an older kernel on another host is a released consumer
that never deploys atomically with the change. Varying the level and the
spelling independently is the method of
[vary independent assurance dimensions](/aweb-protocol-expert/lessons/vary-independent-assurance-dimensions.md).

Status: the harvester read the promise and the unconditional rename advice in
`framework/docs/capabilities.md` ("The core's id") and
`framework/docs/release-notes/v0.71.0.md` at a1fe8cc5 (awebai/aweb#419, open).
The installed results (two 0.70.8 pairs against `oats.framework` 1.33.0 built
from that head, and the candidate kernel's six combinations) are the source's
report.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry, 2026-12-07; notes/id-rename-breaks-older-hosts-sharing-a-workspace.md.
