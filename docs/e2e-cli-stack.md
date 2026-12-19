# CLI Real-Stack E2E

The CLI ships a Go e2e suite that drives the selected exact `aw` binary against
live awid and aweb services over `os/exec`: no `httptest` servers and no
injected mocks. It lives in `cli/go/e2e/` and is the regression net for the real
signed-request and team-certificate paths.

The interop of `aw`, AWID and Library, with Library's real installation flow, is
proven in [awebai/naapp](https://github.com/awebai/naapp)'s e2e-library at each
aw pin, not here.

## The stack

`docker-compose.e2e.yml` brings up, on one Docker network, everything built from
this checkout:

| Service  | Source              | Host port (default) | In-container |
|----------|---------------------|---------------------|--------------|
| postgres | `postgres:16`       | 55432               | 5432         |
| redis    | `redis:7`           | (internal only)     | 6379         |
| awid     | `awid/Dockerfile`   | 18010               | 8010         |
| aweb     | `server/Dockerfile` | 18000               | 8000         |

`scripts/e2e-cli-stack.sh up` builds and starts it and waits until awid and
aweb are healthy; `scripts/e2e-cli-stack.sh down` removes it.

## Run it

One command brings up the stack, builds `aw`, runs the suite, and tears down:

```bash
make -C cli e2e
```

The suite is **double-gated** so it never runs in the default `go test ./...`:

- the `e2e` build tag (`//go:build e2e`): the files are invisible without
  `-tags e2e`, and `go test ./...` silently skips the package;
- the `AW_E2E=1` env var: with the tag but without it, every test `t.Skip`s, so
  a stray `-tags e2e` can't accidentally hit a stack that isn't up.

`make -C cli e2e` sets both and points the suite at the stack via `AWEB_URL` and
`AWID_REGISTRY_URL`. Each test provisions a **fresh throwaway AWID team** in its
own workspace and `HOME` (a unique namespace per test), so tests are isolated
and never touch the shared cli team; `t.TempDir` cleans up the temp dirs.

## Teardown leaves no state

Postgres data lives on tmpfs and the stack defines no named volumes, so
`down -v` removes every container and all state. Teardown also queries Docker
for container, network, and volume labels belonging to the exact Compose project
and fails if residue remains; a successful test cannot hide a cleanup failure.

## Environment overrides

These defaults apply to manual runs. The candidate gate allocates unused host
ports before starting its isolated runner and passes the same values to the CLI
harness and Compose stack. Explicit port overrides remain supported.

| Variable | Default | Purpose |
|----------|---------|---------|
| `CLI_E2E_AWID_PORT` | 18010 | awid host port |
| `CLI_E2E_AWEB_PORT` | 18000 | aweb host port |
| `CLI_E2E_POSTGRES_PORT` | 55432 | postgres host port |
| `AW_BIN` | `aw` | exact aw binary the Go suite drives; `cli/scripts/e2e.sh` builds only when it is unset |
| `AW_E2E` | (unset) | set to `1` to run the `cli/go/e2e` suite (else it skips) |
| `AW_E2E_TEST_RUN` | (unset) | optional exact Go `-run` selector |
| `CLI_E2E_PROJECT` | `aweb-e2e-stack-<hash>` | compose project name; defaults to a per-checkout value so concurrent runs don't collide |
| `KEEP_UP` | (unset) | leave the stack up on success |

The compose project name is derived per-checkout (a hash of the repo path), so an
author's run and a reviewer's run from different worktrees use separate stacks
and never tear down each other's. Override with `CLI_E2E_PROJECT` if needed.
