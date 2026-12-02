---
type: Lesson
title: Soul and capability changes take effect only from the default branch
description: OATS composes souls and member capabilities from the latest commit of each member repository's default branch, so a soul edit goes to aweb main even while product work targets one-organisation, and a composition change can be proved only after it lands, with `oats doctor --soul` against a baseline taken before review.
tags: [lesson, oats, souls, branches, verification]
timestamp: 2026-11-29
---

Discovered on 2026-11-29 while moving the team's working rules out of
`aw instructions` into a workspace capability. OATS discovers a member
repository's souls and capabilities at the latest commit of its **default
branch**, and `oats doctor --soul` composes from there. That is aweb `main`,
not the branch the product work happens on.

# Consequences

- **A soul edit goes to the default branch.** A soul edit made on
  `one-organisation` never reaches a spawn. The OSS coordinator ruled
  (95f70fdd) that soul text is team configuration, allowed inside the freeze
  of `main`. In the case that taught this, the soul edits landed on `main`
  (8a93651be7) while the matching skill change landed on `one-organisation`
  (a147c2daec, 453771f6b1).
- **There is no proof before landing.**
  `oats onboard --workspace git:<repo>@<branch>` refuses a branch reference
  ("repository reference has an invalid path"), so a composition change cannot
  be shown from a branch. Don't promise one in a review request.
- **The proof is after landing.** Take a baseline with
  `oats doctor --soul <soul>` before review, then run it again after landing
  and compare. In the case above, the rules section appeared once in each of
  three souls, against a baseline of zero.
- **`oats doctor --soul` output wraps.** Check a multi-line sentence with
  newlines folded, not with a plain grep, or a present sentence reads as
  absent.

# Limits

Observed with OATS as deployed on 2026-11-29. A later OATS that resolves branch
references would change the proof step; recheck the refusal before relying on
it.

Related: [a skill that ships to customers stays generic](/aweb-expert/decisions/shipped-skills-stay-generic.md)
came from the same change and decides where its two halves land.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-11-29;
notes/oats-soul-changes-land-on-default-branch.md. The branch-reference refusal
and the before/after counts are source-reported.
