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

### Thread scenarios

`scripts/thread-scenarios.sh` runs every thread act of the aweb client
against a real service, between two scratch agents, and prints `PASS` or
`FAIL` for each check, then a table. A sends; B is the other side of each
thread. It needs bash, `python3` and `timeout`.

```bash
scripts/thread-scenarios.sh --aweb <aweb executable> \
  --a-home <A's identity home> --b-home <B's identity home> \
  --a-name <A's name> --b-name <B's name> \
  [--with-lifecycle --dir <organisation's folder> --soul <soul> \
   [--team <team>] [--launch-config <name>]] [--only <n>]
```

- **Who it writes to.** Only A and B, and with `--with-lifecycle` the
  `scratch-<random>` agent that it spawns itself. Both names must start with
  `scratch-`, and `joan` is refused. Before the first mail it checks with
  `workspace status` that each home is the agent named. A and B must not run
  sessions: a running agent's wake reads and answers the mail, and the unread
  counts go wrong (with `--dir`, the script refuses a running A or B).
- **The spawned agent runs its soul's own rules, and its person is the
  organisation's person.** Its task tells it to do nothing, but a soul that
  writes at its start can still mail that person, and the task cannot stop
  it. So the soul must start no mail, thread, attention claim or agent by
  itself, and the caller answers for that choice. The script spawns only a
  soul of its list `QUIET_SOULS`, and refuses any other before the first
  mail. A soul joins the list only by a reviewed change, when its own text
  (its `AGENTS.md` and the capabilities of its `soul.yaml`) was read and found
  quiet. **The list holds one soul, `scratch-quiet`,** a test soul of reyero.io
  made for this script: its text allows no mail, no thread, no agent and no
  command, and one agent of it was checked live (the list's comment says how).
  Every other soul that was read for it can write by itself at its start.
  Scenarios 11 and 12 run with `--with-lifecycle --soul scratch-quiet`. Before each spawn the
  script picks a `scratch-<8 hex>` name that `aweb status` does not list, so
  the retire at the end can only reach an agent of this run.
- **What it checks.** Scenarios 1 to 10 of Task task-d13-21: open a thread, a
  child (`--parent`), a thread opened by `mail ask`, re-parent and
  `--parent none`, parents that cannot be (the thread itself, a loop: the
  client must refuse them or read no parent, by "The parent of a thread" in
  `framework/docs/aweb-threads.md`), a parent that A cannot read (sent),
  questions and answers, resolve and reopen, the quiet lines
  (between two agents each is a message: in the text output, in the unread
  counts and in `--json`; so is the parent line, in scenarios 2 and 4), a
  parent line written by hand (refused, `parent_line_by_hand`: nothing is
  sent, so no thread opens), and
  a service that cannot be reached (a copy of A's home with
  `aweb_url: http://127.0.0.1:9`, deleted after). Each state is read from
  both sides with `mail show --json`, `mail threads --state --json` and
  `mail inbox`. `--with-lifecycle` adds 11 (`spawn --for-thread`) and 12
  (`stop`, `start --continue`, `refresh`). Scenario 13 is a mail to an agent
  that is busy; it runs no check against the service (`COVERED`, below).
  Scenario 14 prints the card of a thread (`aweb thread card`). Scenario 15 runs the
  verbs of a thread with the person between A and B, where each is refused and sends
  nothing.
- **`COVERED` is a fourth state:** a check that the script cannot make. Most
  need an agent that is in a turn while the mail comes, and stays in it. A
  real agent ends its turn when its model decides, so the script cannot make
  one, also with `--with-lifecycle`. One needs the service to fail between the
  two mails of one command: an opening that stops after its parent line
  (scenario 9). Since the client refuses a parent line written by hand, it
  cannot open a thread with only that line. Each such check names the
  repository's test that covers it; the end of the run lists them apart, and
  the exit code does not count them:

  | Check (scenario 9) | Covered by |
  |---|---|
  | An opening that stops after its parent line names the thread and what was not sent, and says to send the rest with `mail send --conversation-id`, never to open the thread again | `TestOpeningMailSendParentFirstAndFailureRecovery` (`mail_parent_lines_test.go`); `TestSendMailWithLinesFailure` (`mail_hand_lines_test.go`) |

  | Check (scenario 13) | Covered by |
  |---|---|
  | A mail that comes while the agent is in a turn is given to it after that turn, in order | `framework/test/aweb-messaging-stream-bridge.test.mjs`: "the first task, a chat and a typed line are turns whose text reaches nobody; turns keep their order" and "a mail that waits behind a turn outlives a stop" |
  | A mail that waits is not lost when the agent is stopped or refreshed in its turn: the next start gives it, after its own prompt, one time | the same file: "a mail that waits behind a turn outlives a stop: the next bridge in the home gives it to Claude, in order, and one time" |
  | A mail that the channel hands over again while it waits is one turn | the same file: "a mail that the channel hands over again while it waits is one turn" |
  | Marking a mail read when the service answers 503 is tried again, also across a stop | the same file: "marking a mail read is tried again when the service fails, and across a stop" |
  | A mail whose fetch fails (503) is presented by the next replay of unread mail, one time | `packages/channel-core/test/channel_core_dispatch.test.ts`: "a mail whose fetch fails is not marked handed over, and the next unread replay presents it once" |
  | A mail whose fetch fails is read again after 2, 5, 15 and 30 s, and then waits for the next replay: no loop of requests | the same file: "a mail whose fetch fails is fetched again after 2 s, then 5 s, and is handed over once" and "a fetch that keeps failing is tried five times in 52 s, and then waits for the next unread replay" |
  | A mail that waits to be fetched again does not hold the next stream, so a control and the later mails come | the same file: "with a cursor, mails that wait to be fetched again do not hold the next stream" |
  | The wake broker's worker (`fetchRetry: false`) fails a delivery whose fetch fails at once, so the broker replays it from its cursor | the same file: "with fetchRetry false, a fetch that fails fails its delivery at once, for the caller's own replay"; `cli/go/aweb/internal/wake/cursor_test.go`: `TestBrokerCursorReplaysIncompleteDelivery/failed-receipt` |
  | The mails that wait are given in the order they were sent, the person's first, also across a stop | `framework/test/aweb-messaging-stream-bridge.test.mjs`: "the mails that wait are given in the order they were sent, the person's first" |
  | A mail of the agent's person that waits goes before the agents' mails; each keeps its order, also across a stop | `framework/test/aweb-messaging-stream-bridge.test.mjs`: "a mail of the seat's person that waits goes first: the person's keep their order, and so do the others" |
  | A mail of the person that comes while two agents' mails wait goes first, and the two keep their order | the same file: "a person's mail that comes while two agents' mails wait goes first, and the two keep their order" |
  | A turn that the agent starts by itself (a background task ended) answers no mail, and no mail is given while it runs | the same file: "a turn that Claude starts by itself answers nobody, and the bridge gives no mail while it runs" |
  | A mail that the agent takes in the middle of a turn of its own is answered by what follows only | the same file: "a mail that Claude takes in the middle of a turn of its own: only what Claude writes after it took it is the answer" |
  | An agent that is told to stop is given no more mail: what waits stays for the next start | the same file: "a bridge that stops gives Claude nothing more: a mail that waits stays in the home" |
  | One time: a mail that the agent read and did not take before a stop is given again; a mail it took is not | the same file: "one time: a mail that Claude read and did not take before a stop is given again; a mail it took is not" |

  | Check (scenario 14) | Covered by |
  |---|---|
  | An open question, a Task in progress, an agent that runs and an open child are owed, and at their end nothing is | `TestThreadCardOnTheService` (`thread_card_test.go`) |
  | Where threads close by themselves: an agent's resolve, waiting state and idle state in a thread with its person are refused with what is owed, a start for a closed thread is refused, and the thread closes when nothing is owed | `TestThreadsCloseOnTheService` (`threads_close_test.go`) |
  | There, the stream bridge gives the thread's card with a mail of the person, and one line when the thread closes | `TestStreamBridgeWhereThreadsCloseOnTheRealStack` (`stream_bridge_closing_test.go`) |

  | Check (scenario 15) | Covered by |
  |---|---|
  | A thread opens in its place with several questions, one answer closes them all, and each wrong use is refused | `TestThreadOpenAndAskOnTheService` (`thread_verbs_test.go`) |
  | News ends no message of the person; the points, the plan, the sign-off and the title of a thread | `TestThreadUpdatePlanAndTitleOnTheService` (`thread_verbs_test.go`) |
  | Where threads close by themselves, a title and a points line by hand are refused, and a verb in an archived or a moved thread | `TestThreadVerbsWhereThreadsCloseOnTheService` (`thread_verbs_test.go`) |
- **A check that the client cannot do is a `FAIL`,** not a skip, with the
  client's own words.
- **`NEEDS-PERSON` is a third state.** `mail ask` asks only the person the
  home answers to (`aweb who`'s `human_id`), by design, and for an agent of
  an organisation that is a person, never B. So the ask checks run only when
  A's person is B; else each prints `NEEDS-PERSON` with the client's words,
  and nothing is sent. A line is hidden only in a thread that a person is in,
  so that check is always `NEEDS-PERSON` between A and B. **A parent counts
  only from the thread's own agent, in a thread with its person,** so between
  A and B a parent line gives no parent: the script checks that each side
  reads none (scenarios 2, 4 and 5; when A's person is B, A reads the
  parent that it gave), and every read of a parent that was given is
  `NEEDS-PERSON`. For the same reason the client reads no chain of parents
  between A and B, so the refusal of a loop (`parent_loop`) is `NEEDS-PERSON`;
  the refusal of the thread itself (`parent_is_thread`) and of a value that is
  no conversation ID still run. The end of the run
  lists those checks apart: the run proves nothing of them, and the exit code
  does not count them. The Go tests
  of `cli/go/aweb/cmd/aweb` cover them instead, against a local registry and
  service that the tests start (`stack_test.go`):

  | Check | Covered by |
  |---|---|
  | The first mail of `mail ask --subject --parent` is the parent line | `TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject` (`mail_parent_test.go`), both sides |
  | The parent of a thread opened by `mail ask`, from both sides | `TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject` (`mail_parent_test.go`), both sides; `TestAgentThreadParentSendAndAsk` (`mail_question_test.go`), the asker's side; `TestPersonReadsAThreadAskedWithAParent` (`mail_lines_test.go`), the person's side |
  | The question is open, from both sides | `TestAgentAsksItsPerson`; with `--parent`, `TestAgentThreadParentSendAndAsk` and `TestPersonReadsAThreadAskedWithAParent` |
  | The person's unread count is 1 after `mail ask --parent` | `TestPersonReadsAThreadAskedWithAParent` (for `mail send --parent`: `TestAgentThreadParentSendAndAsk`) |
  | A second question while one is open is refused | `TestAgentAsksItsPerson` |
  | The answer by a choice, from both sides | `TestAgentAsksItsPerson` |
  | The answer in words: the person's next mail closes the question | `TestPersonAnswersInWords` |
  | Withdraw, from both sides | `TestAgentAsksItsPerson` |
  | Resolve is refused while a question is open | `TestAgentAsksItsPerson` |
  | An open question stays open after `stop`, `start --continue` and `refresh` | `TestOpenQuestionOutlivesARestart` (`mail_lines_test.go`): new commands from the same home, not the framework's verbs |
  | The quiet lines are no message in a thread with the person | `TestLinesAreNotMessages` (`mail_lines_test.go`) |
  | The parent line is no message and no unread in a thread with the person (scenarios 2 and 4) | `TestLinesAreNotMessages` (`mail_lines_test.go`), every line with the parent line; `TestAgentThreadParentSendAndAsk` (`mail_question_test.go`), the person's unread count after `mail send --parent` |
  | The parent of a child, after a re-parent and after `--parent none`, from the agent's and the person's side (scenarios 2 and 4) | `TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject` (`mail_parent_test.go`); `TestAgentThreadParentSendAndAsk` (`mail_question_test.go`), a re-parent |
  | `--parent` that would close a loop is refused (`parent_loop`) (scenario 5) | `TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject` (`mail_parent_test.go`); `TestParentIsCheckedBeforeItIsSent` (`mail_lines_test.go`) |
  | A parent that A cannot read is read as sent, from both sides (scenario 5) | `TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject` (`mail_parent_test.go`), another agent's thread as the parent; `TestChildUnderAnotherAgentsThread` (`mail_lines_test.go`) |
  | Another agent's parent line sets nothing | `TestAnotherAgentsParentLineSetsNothing` (`mail_parent_sender_test.go`) |
- **The lifecycle commands** run from `--dir` without `--identity-home`, which
  aweb refuses before a framework verb. `spawn --for-thread` sends its
  starting line from the home that `AWEB_STANDING_IDENTITY_HOME` names, so the
  script sets it to A's home for the spawn only.
- **At the end, and also after a failure or an interrupt,** A resolves every
  thread of the run (each subject starts with `scratch <run>`), and each
  spawned agent is retired.
- **After a `kill -9`** (or a lost machine) nothing of that runs. The first
  line of the run names the run and its temporary folder. Clean up by hand:
  - resolve each open thread of A whose title starts with `scratch <run>`
    (`aweb --identity-home <A's home> mail threads --state --json` lists them):
    `aweb --identity-home <A's home> mail resolve <conversation_id>`, after
    `aweb --identity-home <A's home> mail withdraw <message_id>` when a
    question is open in it;
  - retire the agent that the run spawned, the `scratch-<8 hex>` agent in
    `aweb status --dir <organisation's folder>`:
    `aweb retire <name> --dir <organisation's folder>`;
  - delete the run's temporary folder, `${TMPDIR:-/tmp}/thread-scenarios.*`:
    in scenario 10 it holds a copy of A's home, with A's key.
- **A `FAIL` always means that the client did a wrong thing.** A step of the
  script itself that fails (copying A's home, setting its `aweb_url`,
  finding a spawned agent's identity home), or a command that only sets a
  scenario up (listing the agents before a spawn), prints an `ERROR` line and
  stops its scenario. So does a command that fails on an answer 5xx of the service
  (the client's error says `http 5xx`): the client's JSON error would read as
  an empty list or no value, and make a `FAIL` that is not the client's. The
  scenario's next check prints an `ERROR` line with the service's words in
  its place, and its later checks do not run. Exit 0 means no check failed,
  1 that one failed, 2 that the run was refused before its first mail, and 3
  that no check failed but an `ERROR` kept some checks from running.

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
