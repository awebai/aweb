---
type: Lesson
title: The full cmd/aweb package outruns go test's default timeout
description: The whole `cli/go/aweb/cmd/aweb` Go package takes longer than `go test`'s 10-minute default, so a full run panics at 600 s and looks like a hang; run it with `-timeout 30m` and keep the full output. A Makefile target carrying the timeout would remove the trap.
tags: [lesson, go, testing, timeouts, aweb-cli]
timestamp: 2026-12-08
---

`go test` stops a package after 10 minutes by default and panics with a
timeout. The full `cli/go/aweb/cmd/aweb` package is larger than that: no test
hangs, the package as a whole runs past the limit. Piping the output through
`tail` hides which test was running when the panic came, so the failure reads
as a hung test and invites a wrong investigation and a false red.

Measured on antares at 33d5424b21 (source's report): the default run panicked
at 600.5 s; with `-timeout 30m` it passed in 905.985 s, and the slowest single
test took 64.5 s. These numbers will drift as the package grows.

# How to apply

- Run the full package with a longer timeout, from `cli/go`:
  `PGHOST=localhost go test ./aweb/cmd/aweb -count=1 -timeout 30m`.
- Keep the whole output in a log file (`-v` when diagnosing), not a `tail`.
- A timeout panic on this package is first a budget question: check the
  elapsed time before looking for a hung test.

# Elimination route

The trap disappears when the repository runs this package through a Makefile
target that carries its timeout, as the existing A2A test target does with
`-timeout 20m`. Until such a target exists, this lesson stands in for it.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-08; notes/cmd-aweb-full-run-needs-a-longer-timeout.md.
