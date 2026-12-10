---
type: Lesson
title: A lane mounted under /api hides self-hosted gaps
description: The hosted service mounts the aweb API under /api and a self-hosted `aweb serve` answers at its root; a lane that runs only the hosted shape passes a client that hardcodes /api, so a client path is qualified against the root shape, or both.
tags: [lesson, testing, self-hosting, mounting, e2e]
timestamp: 2026-12-03
---

The native `id team register` contract posted to
`<origin>/api/v1/teams/service-register`. The user-path lane passed because it
mounted the API under `/api`, as a hosted service does. A later lane ran the
server at its root, as the self-hosting guide documents, and register got a
404. The old `aw` client handles both shapes.

# How to apply

- When a client contract names a server path, check it against the server as
  the self-hosting guide runs it, not only against the hosted mount.
- A lane that mounts under `/api` says so and is paired with a root-shape case.

The reverse gap exists too:
[a mounted app gets no lifespan](/aweb-protocol-expert/lessons/a-mounted-app-gets-no-lifespan.md)
is a fault that only the mounted shape shows.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-10;
notes/hosted-api-mount-in-lanes-hides-self-host-gaps.md.
