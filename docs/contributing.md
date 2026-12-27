# Contributing Guide

External contributions are welcome. Open an issue to discuss a problem or send
a focused pull request with the implementation, tests, and documentation needed
to review it.

## Start with the architecture

Read [`docs/oss-boundary.md`](oss-boundary.md) before deciding where a change
belongs. [`docs/README.md`](README.md) indexes the canonical architecture and
engineering sources of truth. For repository layout, local development commands,
migrations, and test guidance, see [`docs/contributing.md`](#working-inside-the-monorepo).

Keep changes narrow and update the relevant source of truth when behavior or a
public contract changes. Preserve the repository's `.aw/` state invariant: only
sanitized fixtures below `test-vectors/` may contain tracked `.aw/` paths.

## Review gate

The same review gate applies to every contribution, whether it comes from a
maintainer or an external contributor. A change must receive maintainer review
and pass the relevant automated and manual checks before merge. Review may ask
for tests, documentation, compatibility evidence, or a smaller scope.

The client's `olderclient` test package lists, in `accepts.go`, what the
released clients accept in the files they share with this one. A change to
that list says in its review request which client is the oldest still
supported, and why the entry may be added or removed.

## License

This repository is licensed under the [MIT License](../LICENSE). By submitting a
contribution, you agree that it is provided under that license and confirm that
you have the right to submit it.

## Working inside the monorepo

uv uses its persistent user cache. Dependency preparation and offline checks
must share that cache; putting it in the system temporary directory lets host
cleanup remove individual package files. A caller may select another persistent
location with `UV_CACHE_DIR`. The isolated image uses one fixed HOME for both
preparation and its unprivileged runner, with the cache owned by that runner.

## Repository Layout

| Path | Purpose |
| --- | --- |
| `server/` | Python package, FastAPI app, MCP server, migrations, tests |
| `server/src/aweb/` | Server runtime code |
| `server/src/aweb/routes/` | Core REST routers |
| `server/src/aweb/coordination/routes/` | Coordination-specific REST routers |
| `server/src/aweb/mcp/` | MCP server and tool implementations |
| `awid/src/awid/` | Identity, signing, custody, continuity — a separate Python package the server imports (`from awid...`), not a subdirectory of the server |
| `cli/go/` | Go CLI and supporting client library |
| `cli/go/cmd/aw/` | Cobra command tree |
| `docs/` | Top-level protocol and developer docs |
| `scripts/` | End-to-end and support scripts |

## Local Development

### Server

```bash
cd server
uv sync
uv run pytest -q
uv run aweb serve
```

### CLI

```bash
cd cli/go
make build
make test
```

Equivalent direct Go commands:

```bash
cd cli/go
GOCACHE=/tmp/go-build-aweb go test ./...
```

### End-to-End

```bash
./scripts/e2e-oss-user-journey.sh
```

Run `make prepare-native-cli-tests` at the repository root before running
`go test ./cmd/aweb` from `cli/go/aweb` against disposable PostgreSQL.
This installs the same locked dependencies as Client CI. The test suite starts
its own loopback Redis processes and clears inherited agent-runtime markers.

## How to Add a REST Endpoint

1. Add or update the route module under:
   - [`server/src/aweb/routes/`](../server/src/aweb/routes)
   - or [`server/src/aweb/coordination/routes/`](../server/src/aweb/coordination/routes)
2. Use explicit request and response models where practical so OpenAPI stays
   useful.
3. Mount the router in
   [`server/src/aweb/api.py`](../server/src/aweb/api.py).
4. Add route-level tests under
   [`server/tests/`](../server/tests).
5. If the feature should be exposed to MCP, register a matching tool.
6. If the feature should be exposed in the CLI, add or update the Cobra command.
7. Update the docs under [`docs/`](../docs).

## How to Add an MCP Tool

1. Implement the behavior under
   [`server/src/aweb/mcp/tools/`](../server/src/aweb/mcp/tools).
2. Register the tool in
   [`server/src/aweb/mcp/server.py`](../server/src/aweb/mcp/server.py).
3. Keep tool parameters narrow and explicit.
4. Classify the registered tool in `scripts/regenerate_mcp_reference.py`.
5. Run `make regenerate-mcp-tools-reference`, then
   `make test-mcp-tools-reference`. Do not edit the generated
   [`docs/mcp-tools-reference.md`](./mcp-tools-reference.md) by hand.

## How to Add a CLI Command

1. Add or update a Cobra command under
   [`cli/go/cmd/aw/`](../cli/go/cmd/aw).
2. Wire it into the command tree from the appropriate parent command.
3. Add unit tests next to the command implementation.
4. Verify help output stays clear, because the docs are generated from the live
   command surface.
5. Run `make regenerate-cli-reference`, then `make test-cli-reference`. Do not
   edit [`docs/cli-command-reference.md`](./cli-command-reference.md) by hand.
   The test compares the rendered root families with Cobra's independent
   completion inventory and fails for newly visible, removed, or stale commands.

## Migrations

- Server schema migrations live under:
  - [`server/src/aweb/migrations/aweb/`](../server/src/aweb/migrations/aweb)
- Preserve old migrations once shipped.
- Add new migrations for schema changes instead of editing existing historical
  files.
- Use the pgdbm `{{schema}}` and `{{tables.*}}` templating conventions rather
  than hardcoding schema-qualified names.

## Testing Strategy

Recommended sequence for changes that cross layers:

1. targeted unit tests
2. full server or CLI suite
3. e2e user journey script for bootstrap/runtime changes

For changes touching identity resolution, address lookup, registry caching,
mail, chat, hosted custody, team certificates, or local aliases, the release
gate is the matrix in
[`identity-messaging-contract.md`](identity-messaging-contract.md#test-and-release-gates).
At minimum, prove both mail and chat across address first-contact,
`inbound_mode=open`, `inbound_mode=team_and_contacts`, unauthorized no-route
fail-closed, bare external `did:aw` first-contact fail-closed, and stored-route continuations. Cloud-only hosted
custody paths belong in the cloud e2e suite; shared identity/address behavior
belongs in the OSS e2e suite.

Useful commands:

```bash
cd server && uv run pytest -q
cd cli/go && GOCACHE=/tmp/go-build-aweb go test ./...
./scripts/e2e-oss-user-journey.sh
```

## Generated-artifact freshness

Some tracked files are generated from source and must not drift from it: the
`uv.lock` files (`awid/`, `server/`), the CLI command reference
(`docs/cli-command-reference.md`, regenerated and tested with the Make targets
above), the reserved-app-ids artifacts, resource packs, and the built
claude-channel and pi-extension bundles
(both rebuilt from `channel-core` source at build time).

Before finalizing a candidate, run the single freshness command and commit any
regenerated output:

```
make freshness
```

The complete Docker candidate gate runs the same check and fails on drift.

Run the Node installs first if you are invoking it directly on a fresh checkout:

```
(cd packages/channel && npm ci) && (cd packages/pi-extension && npm ci)
```

Without them the bundle sections fail on a missing `esbuild` binary, and they
report it as `bundle stale or missing the security surface` — which reads as
artifact drift rather than as an absent install. The candidate gate
installs all three Node workspaces once before it reaches freshness; running
`make freshness` on its own skips that step.

## Reproducible OATS seam input

The OATS seam tests do not read a sibling working checkout by default. `make
prepare-oats-test-root` materializes the immutable repository and commit recorded
in `oats/upstream-test-pin.json` into the ignored `.cache/oats-pinned` directory;
`make test-oats`, `make test-oats-proof-helpers`, and the internal clean-Docker
gate all consume that clean checkout, so an aweb result is attributable to
committed inputs rather than another repository's uncommitted state.

This pin has a cost: it does not automatically exercise newer or uncommitted OATS
integration primitives. To test that leading edge deliberately, opt in without
changing or cleaning the local checkout:

```bash
make test-oats OATS_TEST_ROOT=/path/to/local/oats
make test-oats-proof-helpers OATS_TEST_ROOT=/path/to/local/oats
```

Treat that override as additional early-integration evidence, not as a substitute
for the pinned release result. Update the committed pin deliberately when the
reviewed OATS seam advances; a clean first run requires network access to fetch the
pinned commit, while later runs reuse and reset the repository-owned cache.

## Comprehensive candidate proof

`make release-candidate TAGS='...'` runs one gate in a clean local Docker
environment before creating any local release tag. Its complete product-test
list is the readable shell script `scripts/candidate-suite.sh`: release-shaped
packages/images, unit and contract suites, OATS and real-stack journeys,
freshness, process guards, and vulnerability audits. All six stages (static,
checks, user-paths, unit, artifacts and integration) must have passed for the
same tree and external inputs. The Docker entry point owns the
single ledger used by make, direct calls and release candidates; it executes
missing stages and refuses a previously failed tree. See [release instructions](release.md)
for focused stages and infrastructure reruns. Hosted tag workflows do not repeat
this complete suite. Changes to the gate are checked with `make test-candidate-ledger`,
which exercises the actual Docker entry point and RC using small real stages.

A failed target leaves its stage red while the stage's other targets run. A
failed static stage stops the run before the other stages start; after that the
stages run in parallel and the first red stage stops the rest. The gate retains
its complete output. Gate runs share lockfile-keyed
package and layer caches; determinism is carried by the committed lockfiles,
whose hashes the gate records in its evidence. It starts from one exact clean aweb commit, records the exact
clean Library and blueprint input commits, and rejects dirty or missing inputs.
The candidate command creates the requested local tags only after the exact
checkout remains clean and every test is green.

Reproducible here means reproducible on a clean runner with no helpful ambient
tools. The OATS seam builds `aw` from the exact aweb checkout and selects the real
Pi binary installed from `packages/pi-extension/package-lock.json`; it prepends both exact
paths before spawning. It never substitutes a globally installed or previously
published CLI/runtime. A developer laptop is weak evidence for this property
precisely because its accumulated tools can hide missing setup.

Treat the workflow as a diagnostic signal, not an availability dependency. Fix
persistent failures rather than ignoring them, but keep the explicit human risk
acceptance usable when runners are unavailable or urgency warrants proceeding.

## Static checks

`make -k check-static` runs every check that needs no database, Redis,
container, pinned release toolchain or live advisory feed. Its list,
`STATIC_CHECKS` in the `Makefile`, is the only one: the manual workflow
`.github/workflows/test.yml` runs the same target. Run it before landing, and add
a new check of that kind to the list.

It is not an offline target. Each check installs the locked dependencies it uses
(uv environments, `npm ci`, Go modules, the pre-commit hook's ruff through
`uvx`), so a clean machine needs the network the first time, and a check whose
install fails is a failed check that names the installer's error.

## Vulnerability audits

`make check-node-audit` and `make check-go-vulnerability-audit` audit the
dependencies a release ships. The Go audit runs in the Docker candidate gate's
**checks** stage, alongside its checker unit tests. The Node audit runs with its
self-test in the **artifacts** stage, after the gate installs the Node
workspaces. An audit refusal fails its stage. Neither audit runs from
`make test`: the Go audit requires the exact toolchain in `cli/go/go.mod`, and
live advisory databases move independently of the source tree.

The candidate Go scan checks reachable findings and their reviewed exception
deadlines. These targets do not schedule scans themselves; a green scan
describes the advisory database at its execution time.

The Go audit refuses to run under the wrong toolchain and prints the two
commands that install the pinned one. `make check-node-audit` needs the
workspace dependencies installed (`npm ci` in `channel-core`, `channel` and
`pi-extension`); the candidate gate installs them before auditing.

Routine `make test` uses `uv run --frozen`, so tests never silently repair a
stale lock — regenerate it explicitly with `cd server && uv lock` (or `cd awid
&& uv lock`) and commit the result. An AWID version bump therefore also requires
regenerating `server/uv.lock` (the server depends on the editable AWID source).

## Documentation Discipline

- Use code as the source of truth, not stale design assumptions.
- Prefer FastAPI/OpenAPI, Cobra help, and MCP registration over handwritten
  guesses.
- When a route, tool, or command changes, update the corresponding docs in the
  same change.

### Changelog entries

A user-visible change adds its changelog entry as a file of its own under
`changelog/`, not in `CHANGELOG.md`, so that two pull requests that share no
code do not conflict over their entries.

- One file per entry, named like `991-short-slug.md` (the issue's number or
  the task, and a short slug): lowercase letters, digits and dashes.
- The file holds one list item: a first line `- ...`, and any further lines
  indented by two spaces. A second item is a second file.
- `make test-changelog-entries` checks every entry; it is one of the static
  checks (`make check-static`).
- Before a release, `node scripts/changelog-entries.mjs collect` moves every
  entry to the top of `CHANGELOG.md`'s `## Unreleased`, in file-name order,
  and removes the files. It changes nothing when any entry is malformed. It
  starts only when `CHANGELOG.md` and `changelog/` are clean in Git, so after
  any failure `git restore -- CHANGELOG.md changelog`, which it prints, puts
  both back.

Edit `CHANGELOG.md` itself only to correct an entry already there that your
change makes untrue.

### What the freshness gate checks, and what it cannot

`scripts/check-freshness.sh` mechanically verifies that committed generated
artifacts still match their sources, generates the public AWID site documents,
and checks that repository paths referenced in `docs/` actually exist
(`scripts/check-doc-paths.sh`).

Two further gates run in the same command and answer different questions:

- **`scripts/check-doc-links.py`** resolves every relative link in tracked
  Markdown, to another document, a directory or a source file. `check-doc-paths.sh` validates backtick-quoted repository
  paths, which start with a top-level directory; a bare `[text](sibling.md)`
  carries no such prefix and is invisible to it. Deleting a document therefore
  used to leave live cross-references pointing at nothing while every other gate
  stayed green.
- **`scripts/check-private-boundary.py`** keeps the hosted product's private
  surface out of the public repository: hosted-only HTTP endpoints, the hosted
  account model (`org_id`, `user_id`) as schema fields, and private repository
  paths. Naming `app.aweb.ai` as a deployment you can talk to is fine and is not
  what this looks for.

  The hosted coupling that exists today is frozen in that file as an enumerated
  **baseline**, not an allowlist: it names exact endpoint literals and exact
  struct names, so moving one to a different file still trips the gate and an
  eleventh endpoint fails. If you remove coupling, delete its baseline entry —
  that makes the gate stricter and needs no discussion. If you add coupling, the
  gate fails and that is a decision to argue in review, not a line to add.
  Re-measure with `scripts/check-private-boundary.py --derive`, which prints a
  freshly derived baseline and never writes.

Runtime prose copies are generated, without equality tests. Edit canonical
`skills/` and `docs/`, then run `make sync-doc-copies` before committing:

- `scripts/sync-skill-copies.sh` generates the Codex plugin's skills and the
  OATS `aweb.tasks` coordination skill, including their supporting files.
- `make sync-awid-site-docs` generates the AWID site's public Markdown files.
  `check-awid-site-docs` and `verify-site` run that sync before checking the
  links in their publication context; `deploy-site` uses `verify-site`.

The ordinary build and candidate skills-artifact build run `sync-doc-copies`.
Copies stay committed for source-based plugin and OATS installations. They
are build output; do not maintain a second version of their prose.

It **cannot** verify that documentation prose is true. A path can resolve while
the sentence around it is wrong, a `:LINE` anchor can point at unrelated code
after a refactor, and a hand-written inventory can be stale while every link
still works. Those remain review obligations, so when you change code:

- Re-read the prose around any path you touched, not just the path itself.
- Prefer stable symbol names and links over `file:line` anchors — line numbers
  rot silently and are not checked.
- Do not hand-maintain inventories (test counts, ownership tables). Generate
  them, or state the date and SHA they were true at.

### Point-in-time documents

Analyses written to understand the tree at a moment (familiarization maps,
migration surveys) rot by construction. Do not quietly update them, and do not
park them: either keep them genuinely live, or delete them and let Git history
be the record. This repository keeps no archive directory, and the path check
has no archive exemption — every documented path must resolve.

If such a document holds an operational fact that is still true, move the fact
into the live document whose reader needs it before deleting the container. A
fact preserved only inside a stale document is a fact nobody will find.
