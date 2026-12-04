---
type: Lesson
title: Runtime-only compose values need their own file
description: Docker Compose interpolates every loaded file on every command, so a service whose required ${VAR:?} values only a runner learns mid-run goes in a separate compose file that only the runner's commands load; declare its volumes in the main file, have the runner capture its log, and write extends paths project-relative and check them with compose config.
tags: [lesson, docker, compose, lanes, tooling]
timestamp: 2026-12-03
---

A released service definition can require deployment values with `${VAR:?}`
(the naapp Tasks definition requires the team id and app id, among others).
When a lane learns those values only mid-run, for example because the team
exists only after the runner creates it, keeping that service in the lane's
main compose file breaks every compose command on the project: the outer
script's build, up, logs and cleanup down. Compose interpolates all loaded
files, not only the services a command names.

# What worked

- Put only that service in a second compose file that extends the released
  definition, and load it, together with the main file, only from the
  runner's own commands, after the runner has set the values.
- Declare the volumes it mounts in the main file, so the cleanup's `down -v`
  still removes them.
- The outer script's `logs` no longer sees the service, so the runner
  captures and prints its log itself.
- `network_mode: service:<name>` across the two files works when both are
  loaded.

# The extends path trap

With compose v5.5.1, `extends: {file: ...}` resolved against
`--project-directory`, not against the directory of the extending file. Write
it project-relative, like the main file's build paths, and run
`docker compose ... config` with every file the runner loads before any
Docker run: it costs nothing and catches both the interpolation failure and a
wrong extends path, which otherwise cost a full lane run each.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-03;
notes/runtime-only-compose-values-need-their-own-file.md (task aweb-adyx.11.4
folio-wakes lane; `docker compose config` run locally with compose v5.5.1).
Related decision: [a real-app proof runs the app as released](/aweb-expert/decisions/a-real-app-proof-runs-the-app-as-released.md).
