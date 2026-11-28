---
type: Lesson
title: A merge after main cut your work can silently revert it
description: When main lands an earlier version of your commits and then reverts them, merging main back has several merge bases; Git's virtual base then reports false conflicts and cleanly applies the revert over your later rework in files it does not flag, so resolve every touched file against the real base and compare file by file.
tags: [lesson, git, merge, trains, review]
timestamp: 2026-11-28
---

Learned on 2026-11-20, merging main c6300546b9 into the aweb-adje.16.2
rework branch. Main had landed the earlier 16.2 commits and then a train cut
commit that reverted them exactly, because they were not yet ACKed. Main's
net change to those files since the real merge base was zero. The merge had
three bases, so Git's ort strategy built a virtual base. It reported 29
conflicts, and in 8 files it reported none but applied the cut's revert over
the rework: dependency extras, settings and tests.

# What worked

- For each file the merge touched, run `git merge-file` with ours, the oldest
  true base (the one before the landed group) and theirs.
- Compare each result with the working tree, file by file.
- Files whose net change on main was zero came out as ours. Only real
  two-sided edits (locks and one script) needed resolving by hand.
- Regenerate locks with `uv lock` and check them with `uv lock --check` in
  every project.

# Why it matters

A clean auto-merge is not evidence that your side survived. The check costs
one loop over the touched files; skipping it lands a head that silently drops
reviewed work.

Related: [review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md),
where a textually clean merge of main still breaks the branch: the other case
where a merge's own report cannot be trusted.

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-11-28;
notes/multi-base-merge-after-a-cut-reverts-silently.md. Conflict counts are
source-reported.
