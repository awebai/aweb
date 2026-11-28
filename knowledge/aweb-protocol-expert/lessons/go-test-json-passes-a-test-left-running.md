---
type: Lesson
title: go test -json reports a pass for a test its process left running
description: When a Go test process exits 0 before a test finishes, go test -json credits the package's ok line to that test as a pass; a runner that proves each test ran exactly once counts only the test's own --- PASS/FAIL/SKIP result line.
tags: [lesson, go, testing, test-runner, sharding]
timestamp: 2026-11-24
---

A Go test that ends its process with exit status 0 before it finishes, for
example by calling `syscall.Exit(0)`, gets a `pass` event in `go test -json`.
The stream holds only `=== RUN` for that test and then a `pass` carrying the
package's elapsed time: test2json credits the package's `ok` line to the test
still running. Plain `-v` prints no result line for the test, yet the package
still says `ok` and the command exits 0. (`os.Exit(0)` does not show this,
because `-test.paniconexit0` turns it into a failure.)

A runner that proves completeness from `-json` pass events therefore accepts a
truncated run as green. This matters for any sharded or partitioned Go runner,
such as the split of `cmd/aw`'s tests into several processes.

# How to apply

- When a runner must prove that every test ran exactly once, count a test as
  finished only from its own `--- PASS:`, `--- FAIL:` or `--- SKIP:` line in
  the output, never from the `-json` `pass` action alone.
- Keep a regression case whose test exits 0 mid-run and assert the runner
  reports that test as finished zero times. The shard runner on branch
  `agents/aweb-protocol-expert-aw-tests-1-go-shards` (d65b6bbf3f, not on main)
  does this in `scripts/test_go_test_shards.py`; that test, not this lesson, is
  the guard for that runner.

# Limits

Observed with one Go toolchain on macOS; other Go versions were not checked.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-11-24; notes/go-test-json-passes-a-test-left-running.md. Checked at d65b6bbf3f: the runner's result parser counts only `--- PASS|FAIL|SKIP` lines, and its test of a package whose test calls `exit(0)` expects "TestFour finished 0 times".
