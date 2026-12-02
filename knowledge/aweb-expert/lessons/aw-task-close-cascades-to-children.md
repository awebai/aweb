---
type: Lesson
title: aw task close on a parent also closes its children
description: Closing a task with `aw task close` closes every child too, whatever its status, while reporting success only for the ref given, so a bulk close lists every child and re-parents the ones that stay first, and diffs a board snapshot afterwards; `--reason` replaces the task's notes, so put the reason in a comment.
tags: [lesson, aw, tasks, board, coordination, safety]
timestamp: 2026-11-29
---

Learned in the board triage of 2026-11-29. Closing 163 approved tasks one at a
time with `aw task close <ref>` closed 16 more: the children of parents on the
list, among them other seats' in-progress work and tasks the triage meant to
keep. `closed_by` named the closing seat on all of them. The command reported
success only for the ref it was given, so the cascade was caught only by
diffing a pre-triage snapshot (open and in-progress tasks) against the closed
list afterwards. All 16 were reopened.

# How to apply

- Before closing any task, list its children: every task whose parent is that
  task, in every status.
- Re-parent each child that stays (`aw task update <child> --parent <live epic>`)
  before closing the parent.
- Snapshot the board before a bulk change and diff it afterwards.
- To undo: `aw task reopen` restores a task to open; set in-progress again with
  `aw task update --status`. Reopening a child doesn't reopen its parent.
- `aw task close --reason` replaces the task's notes. Put the reason in a
  comment instead, to keep the notes.

aw is frozen, so this behaviour is not fixed in aw. A bulk-close helper or a
confirmation that lists the children would remove the trap; until then this is
a habit.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-11-29;
notes/aw-task-close-cascades-to-children.md. The counts are source-reported.
