---
type: Lesson
title: A nested GNU timeout escapes the outer timeout that wraps its script
description: Without --foreground, GNU timeout moves into its own process group, so a `timeout N step` inside a script keeps running and writing after the launcher's outer timeout has returned 124; a gate launcher nests steps with --foreground --kill-after or runs the gate under setsid and kills the whole session, and in both cases observes the group empty before it writes the rc.
tags: [lesson, gates, timeouts, signals, processes, review]
timestamp: 2026-11-20
---

Learned on 2026-11-20 while reviewing a capture-gate launcher. The scripts a
gate launcher wraps use `timeout` themselves almost by default, so this applies
to nearly every launcher. A green run hides the defect. On a red or slow run
the launcher writes its rc while a step is still writing the receipt files.

# The mechanism

Unless it gets `--foreground`, GNU `timeout` calls `setpgid` when it starts.
On expiry it signals its child and then its own process group. A nested
`timeout N step` inside a script is therefore in a group of its own. The outer
timeout's group signal does not reach it. The outer timeout kills the script's
shell and returns 124, and the nested step runs on until its own bound. The
real bound is the outer bound plus the largest nested bound. A nested step
without `--kill-after` that ignores TERM has no bound at all.

`--foreground` keeps the nested timeout in the launcher's group, so the outer
kill reaches the step. It has a cost: on its own expiry, a `--foreground`
timeout signals only its direct child, and the step's grandchildren keep
running. They are still in the launcher's group, so the launcher's group kill
and its empty-group check below must cover them.

# How to apply

When writing or reviewing a gate launcher, require one of:

- nested steps run as `timeout --foreground --kill-after=K N ...`, so they stay
  in the launcher's group; or
- the gate runs under `setsid`, and after the bound the launcher kills the
  whole session.

Either way, the launcher observes the group empty before it writes the rc, for
example with `kill(-pgid, 0)` returning ESRCH, and records that it did. Kill
only the group or session the launcher created, never by pattern:
[never kill by pattern on a shared host](/aweb-expert/lessons/never-pattern-kill-on-a-shared-host.md).

The control has to show the escape, per
[a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md).
Use a nested step with a longer bound than the outer one that writes a file at
the end, and check that the file never appears after the rc is written. The
nested `timeout` must not be the script's last command: `sh -c 'timeout ...'`
with a single command execs it, so the outer timeout signals the nested one
directly and the control proves nothing.

# Elimination route

The fix belongs in the launcher: it should own a session or group and check
that it is empty before writing the rc. Then a nested step's flags no longer
matter. This lesson is for reviewing launchers that do not do this yet.

# Limits

The source's model and the harvester's reproduction both used GNU coreutils
`timeout` 9.12 on macOS. The behaviour comes from coreutils, not from the
platform. BSD and busybox `timeout` were not checked.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-testing-servers,
2026-11-20; notes/nested-gnu-timeout-escapes-outer-timeout.md. The launcher
review is the source's report. The harvester reproduced the escape with GNU
timeout 9.12 on macOS on 2026-11-28. Outer bound 2 s, nested bound 6 s, step
5 s, nested timeout not the last command: the outer returned 124 at 2 s, the
nested timeout, its shell and its sleep were alive in their own process group,
and the step's file appeared afterwards. The same model with
`--foreground --kill-after` left no survivor and wrote no file. A
`--foreground` timeout that expired after 1 s left its grandchild running, and
that grandchild wrote its file at 3 s.
