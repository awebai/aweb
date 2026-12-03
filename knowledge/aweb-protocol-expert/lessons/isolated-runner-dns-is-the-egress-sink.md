---
type: Lesson
title: The isolated runner's DNS is the egress sink
description: Every suite container in the isolated test runner resolves only through the egress DNS sink, so a built binary there cannot resolve a fixture zone; a lane that needs one gets its own disposable container with --dns 127.0.0.1, because pointing the shared runner elsewhere drops the denied-query guard for the whole suite.
tags: [lesson, testing, dns, docker, test-egress, isolation]
timestamp: 2026-12-02
---

In the isolated test runner (`make test-isolated` and the candidate unit
stage) every suite runner is started with `--dns` set to the egress sink
(`runner_args` in `scripts/test-egress/docker.py`). The sink answers only
`localhost`, `127.0.0.1.nip.io` and `signer.example.com`
(`scripts/test-egress/egress_dns.py`) and records every other query; a denied
query fails the run. A built binary uses the system resolver (Docker's
`127.0.0.11`), which forwards only to that sink, so a fixture DNS zone inside
the runner is unreachable to it on any port.

# How to apply

A built-binary lane that must resolve a fixture record (for example an `_awid`
TXT) needs its own disposable container started with `--dns 127.0.0.1` and the
fixture's DNS listener on port 53 inside it. Probed 2026-12-02 on Docker 29.8.1
with the runner's own limits (`--internal` network, `--user 1000:1000`,
`--init`, `--memory 512m`, `--pids-limit 2048`): unprivileged ports start at 0,
so UID 1000 can bind `127.0.0.1:53`, and `127.0.0.11` forwards A and TXT
queries to that listener in the container's own network namespace.

Rejected: pointing the shared suite runner's `--dns` at `127.0.0.1`. It would
drop the sink's denied-query guard for every suite in that runner, which is a
change to the gate's isolation, not to one lane.

The fixture's DNS server from the aweb-naapp testing package binds port 0
only, so a fixed port 53 needs a naapp change or a fixture-local listener.

Related: [Docker published ports are not a stable test path](/aweb-protocol-expert/lessons/docker-published-ports-in-tests.md).

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-12-02; notes/isolated-runner-dns-is-the-sink.md. Task aweb-adyx.10.6. The harvester checked `--dns` in `runner_args` and the sink's allowed names on `one-organisation` (cd7850247); the Docker probes are the source's and were not re-run.
