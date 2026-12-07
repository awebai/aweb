---
type: Lesson
title: A foreground child owns the interrupt
description: A Go command that runs a long-running child in the foreground for a person must outlive Ctrl-C and return the child's status; catch and discard SIGINT and SIGQUIT while the child runs (never ignore them), give the child the real stdout and stderr files, and report 128 plus the signal for a signaled child.
tags: [lesson, go, signals, exec, cli, review]
timestamp: 2026-12-06
---

Found on 2026-12-06 in review of `aweb spawn` (b8865b2f), which runs the
framework in the foreground for a person. Its unit tests were green.

Ctrl-C sends SIGINT to the whole foreground process group, parent and child.
Go's runtime ends the parent at once unless it handles the signal. When the
child's stdout is a Go writer that is not an `*os.File`, `exec` pipes it
through a goroutine in the parent; once the parent is gone that output has no
reader. The person loses the child's cleanup output and sees the parent's
signal death instead of the child's exit status.

Measured in isolation with a stand-in child that writes a line 300 ms after
SIGINT and exits 7: as written, the parent died by SIGINT and both the line
and status 7 were lost; with the fix, exit 7 and the line arrived.

# How to apply

When writing or reviewing a command that execs a long-running child for a
person:

- While the child runs, **catch** SIGINT and SIGQUIT in the parent and
  discard them (`signal.Notify` on a channel, `signal.Stop` after the wait).
  Do **not** use `signal.Ignore`: exec resets a caught signal to its default in
  the child, but an ignored one stays ignored there, so a child that does not
  reset its own dispositions (Node does; most programs do not) would become
  immune to Ctrl-C.
- Hand the child the parent's own `os.Stdout` and `os.Stderr` files, so its
  output never depends on the parent relaying it.
- `ExitError.ExitCode()` is -1 for a child a signal ended. Report 128 plus the
  signal, as a shell does: 130 for SIGINT, 137 for SIGKILL.
- Test with `killpg(SIGINT)` on a child that traps the signal and writes after
  it, and add a child that does not reset its dispositions, to tell catching
  from ignoring.

This is about a person's foreground run. A managed run under a service
manager receives its signals from that manager and is a different case.

# Status

The fix is 41ad8dfd ("aweb spawn: an interrupt is the framework's to handle")
with tests for the trapped exit 7, SIGINT 130, SIGKILL 137, output not passing
through aweb, and a non-Node child keeping SIGINT's default. On 2026-12-06 it
was on the review branch `agents/aweb-protocol-expert-bundle-entry` and not
yet on `one-organisation`.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry,
2026-12-06; notes/foreground-exec-must-pass-signals.md. The proposal and note
said "ignore"; the landed code and its commit message catch instead, for the
reason above, and this lesson follows the code (read at 41ad8dfd). The source
reports a bundle-review ACK (52ec990f) at 8f7eaa2f naming the SIGINT, SIGKILL
and 128+signal tests; the harvester did not read it.
