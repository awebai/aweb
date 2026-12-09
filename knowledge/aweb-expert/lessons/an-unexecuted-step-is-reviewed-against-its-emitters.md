---
type: Lesson
title: An unexecuted step is reviewed against its emitters
description: Byte identity with a reviewed script says nothing about a step that has never run; before carrying or ACKing one, check every field it reads from a command's output against the code path the command's flags select.
tags: [lesson, review, testing, gate]
timestamp: 2026-12-07
---

A run's tail was passed by three independent fits (author, runner and
environment reviewer), by field name or because its bytes were unchanged from
an earlier reviewed run. That earlier run had never reached the step, so the
identity carried no evidence about it. The run failed with a `KeyError` at
that step's first real use, after the full world setup.

The step read `signing_key_path` from `aweb id create --local`. The addressed
create emits that field. The `--local` flag routes the same command name to a
different implementation, which emits only `status`, `did_key` and
`identity_home` (aweb d987fdfe, `id_create.go` and `id_create_unaddressed.go`).

# How to apply

- Before relying on "unchanged since it was reviewed", ask whether the step
  has ever executed. If not, review it as new code.
- List every field the step reads from a captured command output, and find
  the struct or map that emits it on the branch the exact flags select. A
  field's presence somewhere under the same command name is not a match.
- The elimination route is to run the step's parsing on a capture from the
  real command with the same flags, before paying for the world setup. Until
  the runner does that, this is a review habit.

This is the review-side neighbour of
[a test result belongs to the bytes that ran](/aweb-expert/lessons/a-test-result-belongs-to-the-bytes-that-ran.md):
there a result is tied to the wrong bytes, here the right bytes have no result.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check, harvested 2026-12-09; notes/check-a-field-read-against-the-actual-output.md.
The two output shapes were checked in the source at d987fdfe; the run and its
reviews are the source's report.
