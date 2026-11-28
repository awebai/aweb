---
type: Lesson
title: A path-move scan excludes only the moved trees
description: When a directory moves, search for its old path everywhere except the moved trees themselves, never their new parent; siblings already in the destination hold relative links the move breaks. Markdown links are now caught by the doc-link checker, so the manual scan is for code and config.
tags: [lesson, review, path-moves, docs, links]
timestamp: 2026-11-28
---

When `channel/`, `channel-core/` and `pi-extension/` moved under `packages/`,
the scan for their old paths skipped all of `packages/`. That filtered out the
moved files' own hits, but it also hid `packages/claude-skills`, which was
already in the destination. Its README linked its siblings as `../../channel/`
and `../../pi-extension/`. Those links resolved before the move and broke
after it. A reviewer returned the change for them.

# How to apply

- When you scan for references to a moved path, exclude only the moved trees.
  Never exclude the directory they moved into, or any other directory that
  holds them. Packages that already lived there are ordinary consumers, and
  their relative links change meaning when their neighbours move.
- Let the checker do the Markdown case. `scripts/check-doc-links.py` follows
  every relative link in tracked Markdown, not only `.md` targets. A directory
  or source-file target must exist, and a query such as `?raw=true` is removed
  before the path is resolved. On the tree after the move it found exactly the
  two broken sibling links among 1053. A green run settles Markdown links.
- Scan by hand what no checker sees: code or config in a sibling that reaches
  a moved path by a relative join or a string, such as `../channel` in a build
  script or a test fixture.

This is the path-move case of
[review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md).
That lesson covers callers that main brings in. This one covers consumers that
were next to the destination before the move.

Limits: one move, in the aweb monorepo.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-root-tidy, 2026-11-28;
notes/moving-an-aweb-path-check-outside-consumers.md (refinement 6). The
review return of 91d36215d6 is source-reported. The checker change (ee3720da37,
and 5133dcd17b for query links, each shown red first) and the fixed README are
on aweb main at 9968c1270a, where the harvester reran the checker: 1053 links
checked, all resolve.
