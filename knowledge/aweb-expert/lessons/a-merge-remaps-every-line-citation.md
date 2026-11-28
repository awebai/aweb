---
type: Lesson
title: A merge remaps every line citation
description: Code and tests cite docs by file:line, and Git merges the citing lines without conflict even when the two sides renumbered the cited doc differently; after such a merge, remap each citation from the numbering of the side it came from, check its text against that side, then check it against the claim its comment makes, and never move a citation pinned to a "baseline <sha>".
tags: [lesson, merge, git, docs, citations]
timestamp: 2026-11-28
---

aweb code, tests and scripts cite contract docs by line range, dozens of them
for `docs/identity-messaging-contract.md` alone. Nothing checks those
citations mechanically.

In November 2026 main inserted 10 lines into that contract and moved none of
its citations, so on main itself every citation past the insertion pointed 10
lines early. The E1.4 removal branch had deleted 8 lines and shifted its own
citations. Merging main into the removal line, Git merged every citing line
cleanly, so the merged tree mixed three numberings with no conflict to show it.
52 citations were remapped and verified by text. A peer then checked each
citation against the claim its comment makes and found 12 that had been wrong
since before the merge. During the remap, a citation pinned to a baseline
commit was also shifted by mistake.

# How to apply

After a merge where either side changed a cited doc's line count:

- For each citing line, find which side it came from (compare it with the
  base, ours and theirs), and map that side's numbering onto the merged doc.
- Check the text at the first and last line of each mapped range against the
  same range in the source side's version of the doc. Search the variant forms
  too (`` `file.md`:N ``, a bare `` `:N` ``).
- Then check what each comment claims against the text it now cites. The text
  check only preserves what a citation pointed at before the merge, so a
  citation already wrong at the base passes it; the claim check is the only one
  that finds those.
- A citation written as "baseline <sha>" is pinned to that commit, not to the
  current file. Never move it.

The elimination route is a citation checker that verifies each cited range
against the current doc and its baseline pins; it would also have caught main's
stale citations where they were made. Until one exists, this is the rule. It
applies [review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md)
to a doc's citers: a merge that renumbers a doc changes every one of them.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-e1-removals, 2026-11-28;
notes/line-citations-need-remap-on-merge.md. Checked by the harvester: main's
9d1ebc19ad edits the contract without moving citations, and cf6ba01a03 on the
main-merge branch (not yet on main at a7280d6d6) corrects the twelve citations
the claim check found. One case and one heavily cited doc.
