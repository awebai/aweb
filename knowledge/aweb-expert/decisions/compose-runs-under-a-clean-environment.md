---
type: Decision
title: A deployment tool runs Compose under a clean environment
description: docker compose interpolates from its own process environment before any --env-file, so an operator's exported variable can replace a pinned image, an address or a mount; a deployment tool runs every Compose command under env -i keeping only PATH, HOME and Docker's connection settings, and takes a lab's extra settings from a second env file that is refused when it overlaps the deployment's keys.
tags: [decision, deployment, docker, compose, environment, security]
timestamp: 2026-11-24
---

Decided on 2026-11-24 for the team deployment repository's deployment tool,
after a discovery about how Compose resolves variables.

# The discovery

Compose resolves `${VAR}` from its own process environment first and only then
from `--env-file`. A `KEY:` entry with no value also takes the environment's
value. A deployment tool that runs Compose with the operator's shell therefore
lets any exported variable override the deployment's own inputs. Observed with
the tool's real Compose command and `docker compose config` (Compose v2 and
v5): an exported image variable replaced the digest the release manifest pins,
an exported bind-address variable published the service on every interface,
and an exported secrets-directory variable mounted a different directory. The
rule that the deployment's manifest is its only input silently did not hold.

# Decision

- Every Compose command the tool runs is started under `env -i`, keeping only
  `PATH`, `HOME` and Docker's connection settings (`DOCKER_HOST`,
  `DOCKER_CONTEXT`, `DOCKER_CONFIG`, `DOCKER_CERT_PATH`, `DOCKER_TLS_VERIFY`).
- A lab's extra settings come from a second env file. The tool refuses it when
  any of its keys overlaps the deployment's own keys.

Rejected by implication: relying on `--env-file` precedence, or filtering a
list of known dangerous variables. Compose gives the caller's environment
precedence, and any key the files interpolate is a way in.

# How to apply

- Treat the operator's shell as hostile input to any tool that drives Compose.
- The test needs no engine: print the command the tool would run, then resolve
  it with `docker compose config` while hostile values of the deployment's
  variables are exported, and assert the pinned values survive. Show it fails
  without `env -i` ([a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md)).
- The same trap applies to any customer Compose file or self-hosting guide
  that tells operators to export settings: an exported value outranks the env
  file the guide ships.

# Acceptance

Source-reported: the deployment coordinator approved the `env -i` shape,
relaying the operator's assignment. The harvester could not read that record.
The fix is servers PR #2 ("teamctl: Compose sees no variable of the caller's
shell"), whose test failed on main 3db0af9 and which was reviewed and merged
as c5801ef; the harvester confirmed on GitHub that the PR is merged as
c5801ef.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-deploy-repo, 2026-11-24;
notes/compose-reads-the-callers-shell.md. Limits stated by the source: Compose
v2/v5 behaviour as observed.
