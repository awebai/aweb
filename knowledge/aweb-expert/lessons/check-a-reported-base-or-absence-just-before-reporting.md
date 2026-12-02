---
type: Lesson
title: Check a reported base or absence on the exact state, just before reporting it
description: Name a head's base only after `git merge-base --is-ancestor` against a fresh fetch, from the merge commit's own parents, because the landing check fetches origin itself; and claim a CLI command absent only from its parent group's own listing on the exact binary, never from a pending list or a failed help loop.
tags: [lesson, evidence, git, landing, cli, reporting]
timestamp: 2026-12-02
---

Two reports from the same seat were wrong for the same reason: the fact was
read from something that looked like the state, not from the state itself.

# A head's base

On 2026-11-30 (aweb-adyx.11.5 B1) a head merged one tip of `one-organisation`.
The landing check, `scripts/vm-gate/check-landing.sh` from the gate's operator
tooling, then ran `git fetch --prune origin`, which advanced
`origin/one-organisation`. The seat read that ref afterwards and reported it as
the base. The head didn't contain it, and review found its tree was missing
another team's landed commands.

- Just before naming a base, `git fetch`, then
  `git merge-base --is-ancestor $(git rev-parse origin/<base>) HEAD`. If it
  fails, merge again and rerun the tests.
- Name the base from the merge commit's own parents (`git log -1 --format=%p`),
  not from the ref.
- Run the landing check after the final merge, never between a merge and its
  report.

# A command's absence

On 2026-12-02 the seat told a consumer that `aweb id team fetch-cert` did not
exist on one-organisation. It did, and the report was corrected within the
hour.

- A zsh loop ran `$A $c --help` with a multi-word `c`. zsh doesn't word-split
  an unquoted parameter, so every call failed as "unknown command", which
  looked like absence.
- The seat then took the user-path pending list as confirmation. That list
  tracks missing cases, not missing commands.

Before reporting that a command doesn't exist, run `<bin> <parent> --help` on
the exact pinned binary and read its listed commands. In zsh, pass a
multi-word command as an array (or split it with `${=c}`), or call each one
explicitly.

Related: [verify a cross-team recipient like a SHA](/aweb-expert/lessons/verify-a-cross-team-recipient-like-a-sha.md)
applies the same discipline to who a message goes to, and
[a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md)
explains why an absence claim needs a known positive.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-12-02;
notes/verify-base-ancestry-before-reporting.md,
notes/verify-absence-from-the-command-listing.md. The incidents are
source-reported.
