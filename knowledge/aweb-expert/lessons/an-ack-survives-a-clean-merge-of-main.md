---
type: Lesson
title: An ACK survives a clean merge of main
description: After main is merged into an ACKed branch, re-review is needed only if the merge changed the branch's own diff; equal `git patch-id --verbatim` values for the reviewed and the new three-dot diffs prove it did not, and green CI on the exact new head plus a merge pinned to that head complete the landing. A conflict resolution or a differing id goes back for review.
tags: [lesson, review, merge, landing, git]
timestamp: 2026-11-29
---

When main moves after an ACK, the author merges main into the branch (never
a rebase). The ACK named a SHA, and the merge makes a new head. Whether that
head still needs review depends on one question: did the merge change the
branch's own diff?

Answer it by comparing patch ids, not by reading the merge:

    git diff <old-base>...<acked-sha>   | git patch-id --verbatim
    git diff origin/main...HEAD         | git patch-id --verbatim

`<old-base>` is the main the reviewer read against. After the merge,
`origin/main...HEAD` diffs from the merged main. A whole multi-file diff
gives one id, and hunk line numbers do not change it.

- **Equal ids:** the branch's own change is what the reviewer read. The ACK
  stands. Land when CI is green on the exact new head, with the merge pinned
  to that head.
- **A differing id, or any conflict resolution:** the merge changed the
  reviewed work. Send it back for review.

Use `--verbatim`, not `--stable`. `--stable` ignores whitespace, so a changed
Python indentation keeps the same id. The harvester checked this on
git 2.54.0: a diff and a copy with one indentation level removed gave equal
`--stable` ids and different `--verbatim` ids.

# Why it matters

Without the check, a seat either asks for a re-review it does not need, or
skips one it does need because the merge "looked clean".

Each check proves one thing. The patch id proves only that the reviewed diff
is unchanged. It says nothing about how that diff interacts with what main
brought. That is CI on the new head's job, and it must include what
[review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md)
requires when main adds callers of anything the branch changed: an import or
collection run at the exact merged head. Equal ids do not excuse that run.

The elimination route is a landing check that computes both ids and prints
them, so the comparison is not done by hand.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-folio-links,
2026-11-29; notes/ack-survives-clean-main-merge.md. The rule for naapp landings
is the lane lead's (naapps mail 33091f68, source-reported). Checked by the
harvester on awebai/naapp #87: it was ACKed at f9eb8ef8 on base 010b2e05, and
main moved to 36bfdc20. The merge-in 18c3431b has parents f9eb8ef8 and
36bfdc20. `010b2e05...f9eb8ef8` and `36bfdc20...18c3431b` give equal ids under
both `--stable` and `--verbatim`. PR CI run 46345265518 succeeded on 18c3431b,
and the PR merged as 278a70c8 from head 18c3431b.
