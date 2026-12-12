---
type: Lesson
title: tmux isolation for agent runtimes
description: Use a per-team tmux socket and a guarded tmux first on the path for any harness that touches sessions; the aw team commands translate their own socket variable but raw tmux does not, and an inherited TMUX variable overrides the socket directory so the server holding the whole fleet can be invisible to every listing you run.
tags: [lesson, tmux, runtime, safety, aw-cli]
timestamp: 2026-12-07
---

Recorded by the OSS developer and coordinator roles in July 2026 after a
server-wide teardown had taken down every team's sessions at once, and after a
night in which every tmux listing the coordinator ran showed the same single
server because an inherited `TMUX` variable won over the socket directory.
Verified on 2026-09-21: `cli/go/cmd/aw/team_up.go` translates the aw socket
variable for its tmux children, and `scripts/guard-bin/tmux` is the reviewed
guard.

# The rules

- Never write or run ad-hoc tmux commands, scripts or inline cleanup traps
  against live sessions. A tmux-touching harness is committed, reviewed and run
  with the guard first on the path. Kill only a specifically named throwaway
  session; never the server.
- The aw team commands understand their own socket variable and translate it for
  their tmux children; raw tmux reads only its own variable or an explicit
  socket. Supplying the aw variable alone to raw tmux silently reaches the
  default socket.
- Use a per-team live-agent socket, never one socket shared across teams;
  launched process trees must inherit the guard path shim, which refuses
  server-wide teardown even when hidden in a script or subshell. Command-string
  hooks in a harness are secondary: they cannot inspect a command hidden in an
  invoked script.
- A session listing is not verification. An inherited `TMUX` value overrides the
  socket directory, so enumerate sockets and probe each explicitly before
  concluding how many servers exist.
- After a migration verify the old process exited by pid and working directory;
  a removed window is not proof, because a runtime that ignores hangup can
  survive as a detached orphan still connected to its channel.

# Disposable OATS launches (December 2026)

A private HOME and TMPDIR do not isolate an OATS launch. The kernel creates its
sessions on the named server `tmux -L oats`, which tmux resolves under
`TMUX_TMPDIR`, or `/tmp` when it is unset (`/private/tmp/tmux-<uid>/oats` on
macOS). An `env -i` world without its own `TMUX_TMPDIR` therefore launches on
the team's live OATS server, in its default `oats-agents` session.

- A harness that launches a disposable OATS instance (installed probes, launch
  tests) sets `TMUX_TMPDIR` to a directory inside its own scratch world before
  any `session start` or `restart`, and reads the start answer's
  `target.socket` before doing anything else. A socket outside the world is a
  stop. Spawns with `--no-launch` start no tmux and need neither.
- `instance stop --apply` stops the harness but leaves its window open, running
  the pane's shell. To clean up a misplaced probe, confirm the window's pane
  path is inside your scratch world, then kill only that window by its id;
  never the session or the server.

Verified on aweb one-organisation at 4ec836e5e: `framework/lib/core.mjs`
addresses the OATS server as `-L oats` with default session `oats-agents`, and
`framework/lib/tmux-server-scope.mjs` resolves `-L oats` under `TMUX_TMPDIR`,
else `/tmp`. The shared-socket placement and the window left open after stop
are the source's report from a probe on 2026-12-07, cleaned up by window id and
accepted by the coordinator. The elimination route is the rule above: a
committed, reviewed launch harness that sets the variable.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry, 2026-12-07; notes/private-tmux-for-disposable-launches.md.
