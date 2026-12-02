---
type: Lesson
title: Never kill by pattern on a shared host
description: Agents on one host run as the same Unix user, so pkill -f or killall can stop other agents' work; on macOS pkill stops reading options at the first pattern, so a trailing option becomes a second pattern. Stop only your own jobs, through the harness or a verified PID, make sure the PID list reaches kill as separate words, and bound any load you start with its own timeout.
tags: [lesson, environment, macos, processes, safety]
timestamp: 2026-11-30
---

Recorded from two incidents on 2026-10-23 and the team rule the OSS coordinator
set the same day: no `pkill` or `killall` with any pattern.

- A reviewer ran `pkill -f <script name>` to stop its own end-to-end run and
  killed another agent's concurrent run of the same script; the coordinator's
  train gate also died with exit 143 from a pattern kill. An exit trap would
  have removed the victim's evidence.
- Hours later a `pkill -f "<pattern>" -n` stopped every agent session, Docker
  and the desktop agent host at once. macOS `pkill` stops reading options at the
  first pattern, so `-n` became a second pattern and matched every process of
  that user whose command line contained "-n". Option order is not a guard.

# How to apply

- Stop long runs through the harness that started them, or with `kill <pid>`
  on a PID you started and verified.
- Make your own resources identifiable without patterns: name compose projects
  with your own prefix where the scripts allow it, and select containers by
  their compose working-directory label.
- Every agent on the host is the same Unix user, so "my processes" is not a
  category the operating system can enforce; the PID you recorded is.
- Make sure the recorded PIDs actually reach `kill`. In zsh an unquoted
  variable is not word-split, so with `pids="$pids $!"`, `kill $pids` passes
  the whole string as one argument, fails with `illegal pid` and stops
  nothing. Keep PIDs in an array (`pids+=($!)`, then `kill $pids`) or split
  with `${=pids}`.
- Bound any load you start on a shared host by itself, before you rely on the
  stop: give each load process its own `timeout`, so it ends even if the stop
  fails. Never write a `wait` that can include a process designed never to
  exit. On 2026-11-30 a string-held PID list and such a `wait` left 24
  CPU-burner processes loading a shared host for about ten minutes; they were
  found by their exact command line and killed by number, never by pattern.

Related: [tmux isolation for agent runtimes](/aweb-protocol-expert/lessons/tmux-isolation-for-agent-runtimes.md)
records the same class of failure for server-wide tmux teardown.

# Provenance

Harvested 2026-10-25 from seat `aweb-expert-security-review-2` (note
`never-pattern-kill-shared-host.md`; coordinator rule bed27b55), corroborated by
the same rule relayed in `aweb-protocol-expert-awid-service-bypass`
(3757a183), `aweb-protocol-expert-chat-session-fix` (1658d0dc),
`aweb-protocol-expert-secrets-design` and `aweb-protocol-expert-app-team-api`.
The option-parsing analysis was made by another team's agent and relayed, not
re-run by these seats.

The zsh PID-list and bounded-load items: OKF proposal from
aweb-expert/aweb-expert-wake-fixes, 2026-11-30; notes/zsh-kill-pid-list.md.
