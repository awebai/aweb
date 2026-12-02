---
type: Lesson
title: On Docker Desktop for Mac, the host network is the VM's
description: A CI script that runs containers with --network host and reaches 127.0.0.1 fails unchanged on a Mac, because the host network is Docker Desktop's Linux VM; run it from a docker-CLI runner container on that network with the socket and the Mac paths mounted, and label other local failures of this kind as environment for Linux CI to decide.
tags: [lesson, docker, ci, macos, networking, reproduction]
timestamp: 2026-12-02
---

On Docker Desktop for Mac, `--network host` is the network of Docker's Linux
VM, not the Mac's. A CI script that runs containers that way and reaches
services at 127.0.0.1 fails unchanged when launched from macOS: the container
cannot reach the Mac's services (here, "connection refused" to
127.0.0.1:5432), and the Mac cannot reach the container's port. The first
failure looks like an app startup failure, though the build steps before it
passed.

# How to apply

- To run such a script faithfully on a Mac, launch it unchanged from a
  docker-CLI runner container on the VM's host network, with the docker
  socket mounted. Mount the workspace and TMPDIR at their Mac paths so the
  script's bind mounts resolve, and put the services it needs (a disposable
  database container) on that same network.
- Inside such a runner, git fails on a worktree's `.git` file, which points
  outside the mount; don't use git there.
- Unix sockets in Mac bind mounts do not work: connecting to aw's
  `custody.sock` through one fails with "no such file".
- Remove images left from a failed run before recording image ids, or the
  receipt names stale images.
- Label a local failure of this kind as environment, and let Linux CI decide.

Related: [Docker published ports are not a stable test path](/aweb-protocol-expert/lessons/docker-published-ports-in-tests.md),
the other Docker Desktop networking trap in end-to-end work.

**Limit:** observed on one host with Docker 29.8.1.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-12-02; notes/docker-desktop-host-network-is-the-vms.md. The image-smoke
run (failing from macOS, passing unchanged from a docker:29-cli runner) is
source-reported. The custody.sock gotcha is in the proposal, not the note.
