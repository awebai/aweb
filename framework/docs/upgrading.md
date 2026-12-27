# Upgrading OATS on a host

This page opens with the upgrade to the latest version. The steps that are
the same for every release follow, then what each older release asks of a
host that comes from it.

## Upgrading to the latest version

The latest version is **OATS 0.70.8** ([release notes](release-notes/v0.70.8.md)).
The 0.70.8 Desktop accepts OATS CLIs `>=0.26.0`, tested through 0.70: the
Desktop and the CLI can be upgraded [in either order](#either-order-works).

**First, read the `## Upgrade` section of every release after yours, up to
0.70.8,** in the [release notes](release-notes/): it says what to do before
the CLI changes, and what else must change with it (the Desktop, another
tool, a package pin). [Coming from an older version](#coming-from-an-older-version)
names the releases that ask for more than the steps below. `oats version`
prints the version you have.

Then, on each host:

```sh
                                     # 0. where the Desktop is installed: Desktop 0.70.8, in either order
npm install -g @awebai/oats@0.70.8   # 1. the CLI
oats update                          # 2. in each deployment: the plan, then it asks before it runs
oats doctor                          # 3. in the same deployment
```

The Desktop's installers are the assets of the
[GitHub Release](https://github.com/oats-project/oats/releases) of that version
([OATS Desktop](desktop.md#install)). Then restart the pi sessions that were
running: a session keeps the bridge it loaded when it started.
[The steps](#the-steps) says what each step does and why they come in this
order.

An agent with the oats.setup capability does this with you through its
`/oats-upgrade` skill. It reads this page and the release notes at the
latest release's tag, never the copy in the installed CLI, which describes
the version you are upgrading from.

## The steps

Upgrading OATS means three things, in this order, on each host, and one
more where the Desktop is installed:

0. **The Desktop**, where it is installed: the new version's. Install it
   before the CLI where the Desktop is 0.69.17 or older
   ([which goes first](#either-order-works)); with a newer one, either order
   works.
1. **The CLI** (`@awebai/oats`, the kernel).
2. **The pi bridge** (`@awebai/oats-pi`), in every pi folder the host's
   deployments launch pi with: `oats update`, in each deployment.
3. **A check of each deployment**: `oats doctor`.

The kernel and the bridge are published together, from one version tag, and
must be at the same version: a pi session with an older bridge runs old
extension code against a new kernel. A host that launches no pi instance has
no bridge, and step 2 has nothing to move.

The bridge loads the kernel that launched its pi instance, so a host that
runs the CLI from a checkout or a local install needs no global one for its
instances. A pi started outside any instance looks for a global install, an
`oats` on PATH that links to the kernel, or `OATS_PKG_ROOT`
([the bridge's README](../packages/pi/README.md)).

**A release's own steps are in its notes**, in its `## Upgrade` section.
This page is the part that is the same for every release.

<a id="either-order-works"></a>**Either order works**, with a Desktop newer than 0.69.17. Such a Desktop was
tested with the CLIs of its own minor version, and accepts a newer minor or
major one: reads, terminals, Spawn, Start, Restart, the colour and the
background keep working with it, and every other change is held back until
the Desktop of that version is installed. It says so in one line, in the
place of the CLI card:
`This Desktop was tested with oats CLIs up to <X.Y>; the installed CLI is <version>. Stop, Remove, schedules, triggers and every other change except Spawn, Start, Restart, colour and background are off until you install OATS Desktop <version>.`
A Desktop accepts an older CLI too, down to its floor, so installing it first
holds nothing back.

**A Desktop of 0.69.17 or older still refuses a CLI newer than its own minor
version:** with the CLI moved first, it lists no instance until it is
replaced. Where one is installed, step 0 comes first. The CLI can move by two
commands, the `npm install` and an `oats update` whose plan installs it:
step 0 comes before either.

**Package versions are a different thing.** `oats update` moves the CLI and
the bridge, never a package. A deployment's capabilities come from the
packages pinned in `oats-workspace.yaml`; change a pin, then run `oats sync`
([Packages](packages.md)). To move an existing stopped home to those locked
versions, follow [the package-module deploy step](#moving-existing-homes-to-locked-package-versions).

Run steps 2 and 3 in every deployment on the host, or name one from anywhere
with `oats update --dir <deployment>`.

In a terminal, `oats update` shows its plan and asks before it runs anything.
Without a terminal (a script, an agent's shell) it runs only with `--yes`.
`oats update --check` shows the plan and runs nothing.

`oats update` also does step 1: when npm lists a newer `@awebai/oats`, its
plan starts with that install, and the bridges move to that same version in
the same run. So where a Desktop of 0.69.17 or older is installed, step 0
comes before such an `oats update` too: `oats update --check` shows whether
the plan holds that install, and runs nothing. When that install is of another minor or major
version, the plan says so in one line under its steps, whether or not a
Desktop is installed: `An OATS Desktop older than <X.Y> holds actions back with this CLI. Stop, Remove, schedules, triggers and every other change except Spawn, Start, Restart, colour and background are off until you install OATS Desktop <version>. (An OATS Desktop of 0.69.17 or older refuses this CLI until then.)`
Its second sentence is the Desktop's own notice, word for word.

**`oats update` only moves forward.** It never installs an older CLI or an
older bridge than the one in place:

- **The CLI** is installed only when the version npm lists is newer than the
  installed one. When the installed CLI is ahead of it (a checkout, a build
  that is not published yet), the plan says so in one line and holds no step
  for the CLI.
- **The bridges** are brought to the version the CLI has after the run: the
  one npm lists when the CLI moves to it, the installed one otherwise. A
  bridge ahead of that version is left alone.

Versions are compared as semver, so a prerelease is below its release:
`0.53.0-rc.1` is ahead of `0.52.0` and behind `0.53.0`. Build metadata makes
no other version: a local build `0.53.0+build.1` is `0.53.0`, and nothing is
installed over it.

## Moving existing homes to locked package versions

After changing a package pin and running `oats sync`, move each existing home
explicitly. Run these from its deployment or a parent's home:

```sh
oats instance stop <instance>
oats instance upgrade <instance> --plan --json
oats instance upgrade <instance> --plan-revision <revision> --idempotency-key <key> --json
oats session start --home <absolute-home>
```

Read the plan before applying it. It lists every moving package module,
skill/inject/hook changes and provider adoption decisions, modules kept
because their package is no longer locked, and member drift for information.
A kept package module moves only by a respawn; `oats session start` and
`restart` say so in one warning that names each one.
One provider refusal refuses the whole move. A running or unreadable session
refuses with `E_SESSION_RUNNING`; stop it first. So does a home on a session
provider that OATS recorded stopped while its provider runs a harness there
(a home an operator stopped says so on its status row, as `outsideOats`):
`oats instance stop <name>` stops it. A stale plan returns
`E_PLAN_STALE` and a fresh plan to review.

Modules move whole, with skills, instructions and hooks recomposed from the
same sources as spawn. By default the soul body stays at its recorded commit,
and member modules stay unchanged. With `--members`, the upgrade also moves
member modules to the member's current commit, recomposes the soul body from
its current member commit (recording the new soul commit; a package soul stays
at its recorded one), and adds or removes member capabilities to match the
soul's present list when those capabilities declare no lifecycle hooks and fill
no provider slot (adding or removing a capability with any hook or provider slot
refuses the whole plan with `E_UPGRADE_REFUSED` — respawn instead). It also writes the home's record of
top-level threads (feature `top-level-threads`, `instance.json`
`topLevelThreads`) when the record is not the value of the soul the home will
record (a package soul's at its recorded commit), and takes the record away
when that soul has no `threads.topLevel`: the plan's
`topLevelThreads: {from, to}`, null for no record. That
alone is a change, so a home spawned before the feature gets its record from
`aweb refresh` when nothing else moves; an undo restores the previous home's
record, or its lack of one. The record of `threads.stays` (feature
`thread-stays`, `instance.json` `threadStays`) goes by the same rules: the
plan's `threadStays: {from, to}`. In an organisation directory it also writes
the record of the souls of the home's team that may hold top-level threads
(feature `thread-tie`, `instance.json` `teamTopLevelThreads`: the sorted
names of the souls the team offers whose `threads.topLevel` is `true`, `[]`
for none) whenever it is not what `aweb-org.yaml` and the souls say now, and
takes it away when the file no longer lists the home's team, or outside an
organisation directory: the plan's `teamTopLevelThreads: {from, to}`, null
for no record. That alone is a change too. When a soul the team may offer
could not be read on this host, it keeps the record as it is; an undo
restores the previous home's. The record of the thread the agent works for
(`forThread`) is never changed by an upgrade. `--members --plan` is read-only and
works on a running home too; applying still requires a stopped home. In an
organisation directory (`aweb-org.yaml`), `--members` resolves `oats.framework`
from the running build's own bound `pair` in memory rather than trusting a
stale `oats-lock.json`, and refuses any package downgrade (lower semver, or
same semver whose target commit is not a Git descendant of the recorded commit)
with `E_UPGRADE_DOWNGRADE`. Under `--members`, a package module whose provider
refuses the move (for example it declares no upgrade hook) does not refuse the
plan: it stays as it is, with its record, digest and files unchanged, and the
plan names it in `kept` with `needsRespawn: true` and a reason that starts with
`kept at <version> @ <commit>`; the rest of the plan applies, and that module
moves only by a respawn. Without `--members` such a module still refuses the
whole move. A refused member capability refuses the plan in both forms. The
undo of a `--members` move that also moved a package module with no upgrade
hook refuses (`--undo` asks every moved module's provider), and changes
nothing: respawn instead. (A module whose restored copy has no upgrade hook,
but whose current copy has one, is asked through the current copy's hook:
see below.) `oats status` drift clears after the move. Start
and restart keep the recorded
copies; when they lag the lock they report drift and print the stop/upgrade
command.

Before commit, a failure restores composed home bytes only when no provider
apply hook succeeded and no outcome is uncertain. A non-zero result must be
observed and recorded in the same invocation; a killed or interrupted hook
can already have adopted host state even when no success was recorded. A hook
reporting failure is responsible for leaving no provider effects of its own.
After success or an uncertain outcome, failure records `partial` and moves
forward only: retry with the same `--idempotency-key` to finish pending work,
including an uncertain idempotent hook. A refusal on retry stays partial.
Start refuses with `E_UPGRADE_PARTIAL` until it finishes. If it cannot finish,
respawn the instance. A rollback that cannot finish (staging retained) is finished
by a retry with the same key, which rolls back and never resumes the move;
the retry answers `E_MATERIALIZE_HOME` with `details.rolledBack: true` once
the home is as it was. Do not restore old modules by hand under adopted or
possibly adopted host registrations.

After swap and baseline, the receipt commits before publishing the success
event and cleaning staging.
If cleanup fails, the upgrade is complete and the same-key retry cleans up
only, without hooks or copies. Start is allowed with one warning naming that
retry. A new upgrade or undo plan refuses until cleanup finishes. Retirement
keeps its normal behavior; it does not finish upgrade cleanup.

The latest previous state is kept in `.oats/previous/<receipt>/`. To request
the reverse move, use `oats instance upgrade <instance> --undo --plan --json`,
then apply with `--undo --plan-revision <revision> --idempotency-key <key>`.
Undo verifies that copy and asks the version being restored to adopt the
current state through its own `upgrade` hook. When that version lacks the hook
and the current copy declares one, the current copy's hook answers instead,
from the home's own copy, verified against the home's record (not in a home on
a session provider). That hook is told that it is an undo, and must say that
it handles one, or the undo is refused. A module with no hook in either copy cannot be restored
through undo; respawn instead. Each successful move replaces
the one previous state, and retirement carries it into recovery.

This act handles one local home at a time. A deployment loops over its homes;
it does not upgrade automatically or through `--server`.

### The agent's client moves with `aweb.messaging`

In an organisation directory, `--members` (what `aweb refresh` runs) also
moves an agent's aweb client to the running build's client. The kernel names
that client and its digest in the module's settings after the move
(`client_path`, `client_sha256`), and the plan's moving entry for
`aweb.messaging` shows both in `settings`, as `{from, to}`. The module's
upgrade hook checks the move: the client is there with the pinned digest,
`version --json` runs, and `--identity-home <seat home> who --json` reads the
seat. The apply then sets `AWEB_STANDING_CLIENT` in the home's launch
environment, so the next start runs the new client
([aweb.messaging](aweb-messaging.md#upgrade)). `aweb refresh` makes that
start itself.

The agent keeps its name, its identity, its seat and its threads. These stay
byte for byte the same: the seat's identity home, its binding artifacts, the
seat receipt (its binding keeps naming the client of the start), and the wake
registration, which names no client.

- **A check that fails in the plan keeps the client.** The seat cannot be
  read by the new client, the client is not the bytes its digest pins, or the
  running build has no client: the plan names `aweb.messaging` in `kept`, with
  the reason, and the rest applies. The agent starts with the client it had.
  A package downgrade is refused whole, as before (`E_UPGRADE_DOWNGRADE`).
- **A check that fails in the apply rolls the move back whole.** The kernel
  answers `E_UPGRADE_REFUSED` with `details.capability`, `details.phase:
  "apply"` and `details.rolledBack: true`, and the home is as it was.
  `aweb refresh` then plans once more, and only once: when that plan keeps
  the module, it applies the rest and starts the agent. Else it starts the
  agent as it was and answers the error.
- **An undo goes back to the old client.** The undo asks the hook of the copy
  it leaves (older copies of `aweb.messaging` declare no upgrade hook), told
  that it is an undo, with the settings of the record it goes back to. That
  hook checks the old client the same way, and says that it handles the undo.
  The settings, the launch environment and the module's copy move back
  together, or none of them does. When the old client is missing, is not the
  bytes its digest pins, or cannot read the seat, the undo is refused whole,
  and the agent keeps the new client.
- **When the old client may be removed.** A home can undo only its latest
  move: each applied move replaces the one previous state. So a client stays
  needed while it is the client of some home's previous state. It may be
  removed once every home that moved away from it has applied a later move
  (a refresh or an upgrade that moved anything) or has been retired.
- **Retire** runs the client the settings pin when a move set another client
  there and its bytes match the digest; else the binding's client, as before.

### New rules while an agent runs

`oats instance renew <instance>`, or `oats instance renew --running` for every
agent of the deployment that runs, gives a running agent its new rules with no
stop: its rule text (`AGENTS.md`), its skills and its modules' files. The plan
and the rendering are those of `instance upgrade --members`. `aweb refresh
--live` runs it, and a machine can run it after each deploy: a second run with
nothing new does nothing.

- **What the running program holds does not move.** A module that gave
  something to the launch stays as it is: its launch hook, its environment, its
  layer (`aweb.messaging`, with the agent's client and its bridge; `oats.core`,
  with its hook lines). So does a module whose upgrade hook does not say that
  it can move under a running program ([The upgrade
  event](capabilities.md#the-upgrade-event)). The answer and the status name
  each one: that agent needs a restart.
- **The agent is told at its next turn.** The kernel writes one notice in the
  home, `.oats/live/notices/`: each part of the rules that no longer holds,
  each that changed (it was, it is now), each new one, and each skill that is
  new, changed or gone, with its path. The bridge puts it at the top of the
  next turn ([The stream form](aweb-messaging.md#the-stream-form)). It wakes no
  agent. A change of more than about 8,000 tokens names its parts only, and
  tells the agent to read them in its home.
- **Only the kernel's own text is told.** The kernel keeps what it last rendered
  (`.oats/live/notices/rendered.json`) and compares that, never the `AGENTS.md`
  and the skills as they are now: the agent can write there, and a text that it
  noted from a mail must not come back as a rule.
- **Several changes are one notice:** the difference between what the agent was
  last told and what the kernel rendered last. A change that was taken back before the
  agent's next turn is no notice.
- **A home is never half new.** The new files are made beside the old ones, and
  a journal swaps them, in some milliseconds. A SIGTERM waits for the end of the
  swap. A command that is killed in it leaves a home that the next command (a
  renewal, a look for the quiet restart, a start, an upgrade) finishes first; a
  step that fails puts every file back.
- **The agent's own files are not read.** `scratch` can hold a build cache of
  many gigabytes, and the agents after this one wait. So a renewal does not
  compare the home with the one that its spawn made, and leaves the spawn
  baseline as it is. A renewed home counts as changed since its spawn, and its
  retire keeps a recovery copy.
- **There is no undo.** To go back, take the change of the rules back and run
  it again. A renewal also ends the undo of the home's last upgrade.
- **An agent whose soul is from a package** gets the new rules of its member
  capabilities too; the soul itself stays at its recorded commit. When the
  workspace no longer offers that soul, they cannot move, and the agent is
  `behind`: its row and its status name them.
- **When a repository does not answer,** no home changes, each agent's row says
  `sources unreachable: …`, and the next run catches up.

The answer names each agent, `{status, code?, behind?, agents: [{agent, status,
reason?, told?, restart?, respawn?}]}`. `status` is `done`, `nothing` or `failed`
(for one agent or more: the others are done, and the exit status is 1). An agent's
is `renewed`, `current`, `behind` or `failed`. `behind` counts the agents with that
status. They do not fail a run over every agent, because no next run mends them; a
run for that one agent has the status `behind` and the exit status 1. A failed row has a `code` when the next run
mends it with no help: `sources_unreachable` (a repository did not answer) or
`busy` (another command had the agent for all of the 45 seconds that the renewal
waits for it). The run has the `code` only when each of its failed rows has one,
so it never hides a fault.

`oats status` says how far each running agent is, on its `rules:` line
(`rules.state` with `--json`):

- `current`;
- `told at its next turn` (`waiting`);
- `needs a restart` (`restart`), with the reasons;
- `not renewed` (`behind`): the last renewal did not reach it, a member capability
  of it stayed old, or only a new agent gets a part;
- `not checked yet` (`unchecked`): no renewal read its rules, and its program
  gives no notices, so nobody knows whether they are old. The first `--live` run
  ends that.

An agent that is retired while the run goes on is left out of the answer, and
nothing is written into its home.

The agents are renewed one after the other, each in 60 seconds at most. One that
takes longer is `failed`, with `not done in 60 seconds` as its reason and no
`code`; its home stays as it was, and the run goes on with the next. When not even
the organisation's file came in that time, each row says `sources unreachable: …`.
The limit ends a wait for git or the network.

A run that is ended before the last
one (a time limit) leaves the ones that it did whole, the others as they were,
and the rest to the next run. A run that is killed also leaves its temporary
folder (`oats-renew-<process>-…`, or `oats-upgrade-plan-<process>-…` for an
upgrade): the first renewal or upgrade after an hour removes it, when that process
is gone.

Only a Claude Code agent behind the stream bridge is told of new rules in its
next turn. The others:

- A program from before the notices (an `old bridge`) gets its new files, and is
  told nothing until its next start. The notice then holds the whole difference
  since that program started.
- A Claude that still gives no notices after such a start (one on its own
  screen) needs a restart each time that its rules changed. It reads its home
  again as it starts.
- For another harness nothing moves, and the agent needs a restart.
- The files of a home on a session provider are the provider's: no renewal
  reaches them, and the row says so.

### The quiet restart

`aweb refresh --when-quiet` restarts, with their conversations, only the agents
that need a restart, one after the other, each when it is due:

- it did nothing for an hour, and it waits for no timer and no background
  command of its own, which a restart would end;
- or it has needed the restart for 24 hours, and is between two turns.

When `old client` is its only reason, an agent is due only 24 hours after its last
start, or after 24 hours of that need: a plain start brings no newer client. So
builds alone restart it at most once in 24 hours. Each merge of aweb makes a build,
and each build is another client, because its bytes hold the commit; most of them
bring a running agent nothing. A client that cannot wait comes with `aweb refresh
<agent>`. With any other reason, such as `old aweb.messaging`, which comes only from
a change of that module's content, the agent is due as above.

The program that runs the agent says what it waits for (`.oats/live/runner.json`,
which the stream bridge writes). For one that says nothing, nobody knows it: that
agent does not count as quiet, and only the 24 hours make it due.

What an agent needs is what the last renewal recorded, so run `--live` first. One
need the bridge says itself, with no renewal: `old bridge rules`. The
organisation switched [threads that close by
themselves](aweb-messaging.md#the-stream-form) on or off after the agent started,
and Claude gets the bridge's rules for that only at a start.

- **Two commands never work on one agent.** `--when-quiet` leaves an agent that
  another command restarts, stops or upgrades (`waiting`). `--live` waits for it,
  up to 45 seconds, and then names it as failed (`busy`): the next run renews
  it.
- **A restart that brings nothing is not made.** What only a new agent gets (a
  module whose upgrade hook refuses the move) is named, and the agent is left
  as it is.
- **The conversation goes on, or nothing is stopped.** An agent whose
  conversation cannot be found is left as it is, and named as failed. It never
  starts with an empty one.
- **No turn is cut.** `oats instance rest <instance> --hold` holds the agent's
  next turn for at most two minutes. A turn that starts at that moment wins,
  and the restart waits for the next run.
- **Somebody else's start waits.** Between the stop and the start of the restart
  the agent is stopped, and a plain `aweb start` would begin an empty
  conversation there. It waits for the restart's end, two minutes at most.
- **The agent is told** at its next turn that its program was started again,
  when, and that its timers and background commands ended. A quiet agent gets
  no turn for it (`oats start --continue --no-turn`). One that can have had a
  timer or a background command gets a turn, so that it can start it again.
- **A restart that was killed** after the stop, or whose new program died, is
  finished by the next run: the hold stays in the home until a run finds the
  program alive. A stop by hand ends it.
- **A program that does not start stops no other agent.** The new program must
  live for some seconds before the next agent is stopped. When it does not, the
  run stops nobody else, and the next run first starts that one again. While it
  cannot start, all the others wait, and the row of each names it. When it is not
  to run now, `aweb stop <agent>` ends its restart, and the others go on.

`oats instance rest (<instance> | --running)` only says which agents need a
restart, which are due, and why the others are not.

## The move to the oats-project organisation

OATS is moving from the `awebai` GitHub organisation and npm scope to
`oats-project`, in stages. A GitHub transfer changes nothing a deployment
reads, because the old URLs redirect. A changed string does: the kernel
compares repository keys literally, and clients compare the CLI's npm name
literally. So a bridge release comes first.

**What the bridge does.** It makes the old and the new spelling of each moved
repository one repository ([Moved repositories](workspaces.md#moved-repositories)),
and it makes the kernel know the npm name it was installed under, so `oats
update` stays on that name and never crosses to the other. Clients and the pi
bridge accept both npm names.

**A deployment on the bridge behaves as it did before.** It emits the same
keys, uses the same cache directories and writes the same lock. Nothing asks
you to change a string, and `oats version --json` keeps
`"name":"@awebai/oats"` under either npm name, with the real name in its new
`package` field.

**Keep `@awebai/oats` installed.** This release installs over it, under the
same name.

- `npm rm -g @awebai/oats` leaves running sessions without their kernel until
  they restart. A start rewrites each home's `.oats/bin/oats` and hooks.
- The host's schedule unit stays on the old path until `oats schedule host
  install` runs.
- Installing the other name with `--force` and then removing the old one also
  deletes the `oats` command.

## Coming from an older version

Read the `## Upgrade` section of every release after yours, up to the
latest: each release's own steps are there, and only there. This list is a
guide to them, not a replacement: it names, newest first, the releases whose
Upgrade section asks a host for more than [the steps](#the-steps), the order
of the Desktop and the CLI, and an optional package pin. A change a script
must follow is in its release's Upgrade section whether or not it is listed
here.

- **[0.70.8](release-notes/v0.70.8.md#upgrade):** the catalog pins
  oats.aweb 1.49.2 and oats.framework 1.31.0 (oats.core 2.17.0): upgrade the
  CLI before `oats sync`, and respawn or move instances with
  `oats instance upgrade` to take them. `oats session input` to a tmux home
  now needs to write `~/.oats`: a sandboxed caller that can't is refused.
- **[0.70.7](release-notes/v0.70.7.md#upgrade):** the catalog pins
  oats.aweb 1.49.1, which needs OATS 0.70.0 or later, and oats.framework
  1.30.0: upgrade the CLI before `oats sync`, and respawn or move instances
  with `oats instance upgrade` to take them.
- **[0.70.5](release-notes/v0.70.5.md#upgrade):** a session provider's
  `inspectMany` also receives the homes OATS stopped, and a `stop` may carry
  `reason: "host"`: a provider answers each home by itself and refuses no
  stop for the key.
- **[0.70.4](release-notes/v0.70.4.md#upgrade):** a directory-mode home on
  Linux spawned before 0.58.0, on a volume whose device number changes at
  each mount (btrfs, a remounted overlay), still refuses to start after a
  reboot: retire it and spawn it again.
- **[0.70.2](release-notes/v0.70.2.md#upgrade):** the catalog pins
  oats.aweb 1.48.0, which needs OATS 0.70.0 or later, and oats.framework
  1.29.0: upgrade the CLI before `oats sync`, and respawn or move instances
  with `oats instance upgrade` to take them.
- **[0.70.1](release-notes/v0.70.1.md#upgrade):** a scheduled or triggered
  spawn on a provider that launches only in full mode (bb's) needs `yolo:
  true`, or a launch configuration that sets it; a job without it is now
  refused when saved.
- **[0.70.0](release-notes/v0.70.0.md#upgrade):** upgrade the Desktop with
  the CLI: a Desktop of 0.69.18 to 0.69.24 runs the 0.70.0 CLI in its
  reduced, above-tested mode until Desktop 0.70.0 is installed; a Desktop of
  0.69.17 or older refuses it until then. A session-provider home spawned by
  an earlier kernel is retired with `--force` and spawned again (no released
  provider exists). Capability authors: in a provider home, hooks run from
  the kernel's copy of the capability; find the home by `OATS_INSTANCE_HOME`.
- **[0.69.24](release-notes/v0.69.24.md#upgrade):** OATS needs Node.js 22.5
  or later: Node 18 and 20 now refuse every command (`E_NODE_UNSUPPORTED`).
  The catalog pins oats.framework 1.28.0 and oats.aweb 1.47.0. Respawn an
  instance of `oats-maintainer` or `oats-setup-admin` once (okf.json version
  2), and respawn or move other instances with `oats instance upgrade` to take
  oats.core 2.16.0. A legacy oats.aweb grant seat (1.12–1.24) fills its seat
  record at its next start, or refuses with the respawn remedy.
- **[0.69.23](release-notes/v0.69.23.md#upgrade):** the catalog pins
  oats.framework 1.27.0, oats.aweb 1.46.0 and oats.okf 6.3.0. Respawn
  instances, or move stopped ones with `oats instance upgrade`, to take the
  board teaching and the mail read. `--same-work` and `oats instance
  same-work` are deprecated aliases of `--related-work` and `oats instance
  related-work`. A team image that ran the experimental
  bb image is rebuilt, with the bb image from oats-project/oats-bb.
- **[0.69.22](release-notes/v0.69.22.md#upgrade):** the catalog pins
  oats.aweb 1.45.0; `setup --install-aw` installs the tested aw by default.
  The Desktop's leader is Ctrl+Space (Ctrl+X a click away; a leader you set is
  kept). A `tui.json` that binds `p` to another action moves it. Respawn
  instances to take the new module.
- **[0.69.21](release-notes/v0.69.21.md#upgrade):** the catalog pins
  oats.aweb 1.43.0. A deployment on a non-public aw registry runs
  `oats aweb setup --registry <origin>`, reruns `oats aweb resident create`,
  reinstalls the wake service and restarts its homes; exported aw selectors no
  longer reach aw. Respawn grant seats whose resident or default team changed.
  Respawn instances to take the new module.
- **[0.69.20](release-notes/v0.69.20.md#upgrade):** the catalog pins
  oats.okf 6.2.0 and oats.framework 1.26.0. Retiring an old home whose
  recorded cleanup hooks cannot run is refused; clean up its external state,
  then run `oats retire --force`. Team-container deployments
  recreate their agent containers, and those with a local registry service set
  `team.registryRoute: local`. Respawn instances to take the new texts.
- **[0.69.19](release-notes/v0.69.19.md#upgrade):** the catalog pins
  oats.aweb 1.42.1 and oats.framework 1.25.2. A retained seat that relied on
  `OATS_AWEB_URL` records its server with `aw workspace connect` and unsets the
  variable; a non-boolean `identity.e2ee` or `identity.takeOver` is set to
  `true` or `false`. Respawn instances to take the shorter aweb text and the
  workspace and directory modes' extra trees.
- **[0.69.18](release-notes/v0.69.18.md#upgrade):** from this Desktop on,
  the Desktop and the CLI go in either order (a Desktop of 0.69.17 or older
  still goes first); the catalog pins oats.aweb 1.41.0, oats.okf 6.0.3 and
  oats.framework 1.25.0. Start the host's wake broker before a Codex or
  `delivery: session` home's next start: oats.aweb 1.40.0 and later refuse
  such a home while none runs. Respawn instances to take the new naming and model
  floor texts.
- **[0.69.17](release-notes/v0.69.17.md#upgrade):** the catalog pins
  oats.okf 6.0.2 and oats.framework 1.24.1; respawn each running
  `oats-engineering-expert` and `oats-product-expert` once after `oats sync`,
  on a knowledge base with the subject layout.
- **[0.69.16](release-notes/v0.69.16.md#upgrade):** the catalog pins
  oats.okf 6.0.1, oats.aweb 1.39.0 and oats.framework 1.24.0. A deployment
  that takes oats.okf 6 removes the harvester's launch preference and spawn
  flags, adds the `proposal-review` trigger beside `harvest-review`, protects
  each Git base's accepted branch and gives proposing hosts branch-create
  access, and retires its harvesters; aw 1.36.56 is the tested aw; pi homes keep
  @awebai/claude-skills out of their pi folder; the team agent image is
  rebuilt.
- **[0.69.15](release-notes/v0.69.15.md#upgrade):** Node 22.5.0 or later
  before the CLI; on a shared host, `chmod -R go-rwx` each turn-record root;
  a record root is written from one machine at a time; release a schedule
  slot an earlier OATS left without its record (`oats doctor` lists it).
- **[0.69.14](release-notes/v0.69.14.md#upgrade):** 0.69.13 was tagged but
  never published, so its steps (below) are this release's; the remaining
  state-changing commands refuse a flag they do not define.
- **[0.69.13](release-notes/v0.69.13.md#upgrade):** the catalog pins
  oats.framework 1.23.0. Remove a sweep lock (`~/.oats/session-resume/lock`)
  or a home's start lock (`<home>/.oats-start.lock`) an earlier OATS left;
  check each `git:` package pin names its own id; a deployment of OATS's
  own workspace takes the four hand steps for the reviewer soul's new name,
  then respawns its homes onto the new souls and starts a dispatcher.
- **[0.69.12](release-notes/v0.69.12.md#upgrade):** the catalog pins
  oats.okf 5.8.0, oats.aweb 1.37.0 and oats.framework 1.22.1. Where
  `oats.aweb-tasks` is composed, readiness warns until the host wake daemon
  runs aw 1.36.54 (install it by version while npm's `latest` is 1.36.53),
  aweb-channel 1.8.2 or @awebai/pi 0.4.1; on macOS, reload running custody
  jobs by hand after the aw upgrade.
- **[0.69.11](release-notes/v0.69.11.md#upgrade):** the catalog pins
  oats.framework 1.21.0 and oats.aweb 1.35.0. Upgrade every deployment of a
  workspace before its shared `oats-workspace.yaml` sets `tasks:` (an older
  kernel refuses the file). A pi home may warn `pi-extension-skills-loaded`
  until its pi extension entry carries `"skills": []`.
- **[0.69.10](release-notes/v0.69.10.md#upgrade):** the catalog pins
  oats.framework 1.20.0 and oats.aweb 1.34.0. With oats.aweb 1.34.0, a
  deployment that uses aweb tasks composes `oats.aweb-tasks`. Upgrade every
  deployment of a workspace before its shared `oats-workspace.yaml` uses an
  `ssh://user@host/...` reference.
- **[0.69.9](release-notes/v0.69.9.md#upgrade):** the catalog pins
  oats.framework 1.19.0, oats.aweb 1.33.1 and oats.engineering 1.18.0. With
  oats.engineering 1.18.0, a stop doesn't hold while a checkpoint is pending:
  `oats schedule disable <id>` keeps it stopped. Claude homes read their
  joined teams at task boundaries, so an idle one doesn't wake for that mail.
- **[0.69.8](release-notes/v0.69.8.md#upgrade):** the catalog pins
  oats.framework 1.18.0.
- **[0.69.7](release-notes/v0.69.7.md#upgrade):** the catalog pins
  oats.framework 1.17.0. This release is the bridge of
  [the move to the oats-project organisation](#the-move-to-the-oats-project-organisation):
  keep `@awebai/oats` installed. Until a deployment runs this kernel, run no
  wake jobs on a home that can open an approval or question dialog.
- **[0.69.6](release-notes/v0.69.6.md#upgrade):** the catalog pins oats.okf
  5.7.0 and oats.framework 1.16.4. On the review host of a workspace's
  harvest-review trigger, re-review each knowledge PR parked on
  `okf-needs-human` as its notes say.
- **[0.69.5](release-notes/v0.69.5.md#upgrade):** the catalog pins oats.okf
  5.6.0 and oats.cloning 1.1.0, which require OATS >=0.69.2. Every host that
  shares a workspace runs OATS 0.69.2 or later before any of them syncs to
  them; an older kernel drops their souls and refuses new spawns that compose
  them. It also pins oats.aweb 1.32.1 and oats.framework 1.16.3.
- **[0.69.2](release-notes/v0.69.2.md#upgrade):** the catalog pins
  oats.framework 1.16.1 and oats.okf 5.5.0. Sync each deployment before its
  instances on oats.okf 5.5.0 write proposals: an older harvester refuses
  them. A soul's `background: true` waits until every deployment runs 0.69.2.
- **[0.69.1](release-notes/v0.69.1.md#upgrade):** 0.69.0 was tagged but never
  published; 0.69.1 carries all of it, so follow
  [0.69.0's Upgrade section](release-notes/v0.69.0.md#upgrade): the Desktop
  first, then the CLI: a 0.68 Desktop refuses a 0.69 CLI. Every host that shares a workspace
  runs OATS 0.68.0 or later before any of them syncs to oats.aweb 1.32.0.
- **[0.68.0](release-notes/v0.68.0.md#upgrade):** the Desktop first, then the
  CLI: a 0.67 Desktop refuses a 0.68 CLI. The catalog pins new package versions; after `oats sync`, a stopped
  home can move to them with `oats instance upgrade` instead of a respawn
  ([Moving existing homes](#moving-existing-homes-to-locked-package-versions)).
- **[0.67.0](release-notes/v0.67.0.md#upgrade), first published as
  0.67.1:** the leader is Ctrl+X in OATS Desktop and in `oats tui`, on every
  platform; a leader you rebound is kept. A `tui.json` that gives `ctrl+x` to an action and names no leader
  stops `oats tui` from starting: give that action another key, or name a
  leader ([Change the keys](tui.md#change-the-keys-tuijson)). On Linux and
  Windows the shared shortcuts are Ctrl+Alt; a terminal that passes
  Ctrl+Shift apart from Ctrl takes the Ctrl+Shift option.
- **[0.66.0](release-notes/v0.66.0.md#upgrade):** `oats tui` moves its key
  file to `~/.oats/config/tui.json`; `oats server connect` needs `--dir`.
- **[0.62.0](release-notes/v0.62.0.md#upgrade):** after the CLI, run
  `oats setup` once per user on each host, from that user's shell: the
  capture service ([Capture service release order](#capture-service-release-order)).
- **[0.61.0](release-notes/v0.61.0.md#upgrade):** restart a pi instance stuck
  on its opening task once the bridge has moved; `oats onboard`'s
  `next.spawn` names the soul that holds oats.setup.
- **[0.60.0](release-notes/v0.60.0.md#upgrade):** `running` in
  `oats status --json` means the harness is running.
- **[0.59.0](release-notes/v0.59.0.md#upgrade):** with oats.aweb 1.28.0, a
  host that needs the wake broker installs it once (`oats aweb wake install`,
  from its own login session); `oats tui`'s back key is pressed twice.
- **[0.58.0](release-notes/v0.58.0.md#upgrade):** on a Mac, upgrade the CLI
  before the next reboot.
- **[0.57.1](release-notes/v0.57.1.md#upgrade):** upgrade the hosts a Desktop
  reaches over `--server` too; `oats tui`'s panel needs tmux 3.2 or later.
- **[0.57.0](release-notes/v0.57.0.md#upgrade):** a retire plan taken before
  the upgrade is refused once (`E_PLAN_STALE`); `oats worktree remove` may
  refuse with `E_CHILDREN_RUNNING`; with oats.okf 5.2.0, new spawns carry the
  harvest duty unless the soul opts out (oats.okf 6 makes it the duty to
  propose: [knowledge.md](knowledge.md#pin-and-select-the-package)).
- **[0.56.0](release-notes/v0.56.0.md#upgrade):** new refusal codes for
  scripts; `open-workspace` in `tui.json` is `open`; a launch gets only its
  capabilities' declared environment.
- **[0.55.1](release-notes/v0.55.1.md#upgrade):** pin oats.aweb 1.27.3 and run
  `oats sync`: on 1.27.2, readiness reports every home the host wake broker
  serves as `unavailable`.
- **[0.55.0](release-notes/v0.55.0.md#upgrade):** the first capture after the
  upgrade takes longer.
- **[0.53.0](release-notes/v0.53.0.md#upgrade):** from 0.51 or earlier, do
  0.52.0's steps first (aw 1.36.33 or later, before `oats sync`); once the
  CLI is 0.53.0, run `oats update` in each deployment that launches pi (an
  older CLI's `oats update` moves the default pi folder only); run
  `oats setup` again where it was run; restart Claude Code instances on a
  Homebrew `node`; rerun `oats aweb resident create` for an existing
  resident custody unit; `oats doctor` names unmatched `souls.launch` keys.

**Coming from before 0.53.0:** read the whole notes of every release after
yours: up to 0.39.0 the section may be called `## Upgrading` or
`## Upgrading from <version>`, and some releases give their order under
another heading (0.49.0's oats.okf 5.0 cutover, for one).

### Capture service release order

The bounded periodic capture service (service A) is **not shipped in
[0.56.0](release-notes/v0.56.0.md) through [0.61.0](release-notes/v0.61.0.md)**
([0.57.0](release-notes/v0.57.0.md), [0.57.1](release-notes/v0.57.1.md),
[0.58.0](release-notes/v0.58.0.md), [0.59.0](release-notes/v0.59.0.md) and
[0.60.0](release-notes/v0.60.0.md) included). Those releases retain the
existing capture watcher, and upgrading to any of them does not install the
periodic service. The capture algorithms and recovery commands already
released do not prove that migration happened.

For those released versions, follow their own Upgrade sections and
[the steps](#the-steps), the target Desktop before the CLI.

Service A ships in [0.62.0](release-notes/v0.62.0.md) and every later
release. Read 0.62.0's Upgrade section and keep this order: install the
Desktop of the release you upgrade to first (its notes give the CLIs
it accepts), then that release's CLI and matching pi bridge. Only **after
installing that CLI**, run its setup conversion once per user on each host,
from that user's shell, then its health and doctor checks. That conversion is where an owned legacy
watcher is replaced by the periodic service; foreign or disabled definitions
require an explicit operator choice. The conversion accepts `setup --root <dir>`
and `--replace-service`; refusal prints a quoted command preserving owner/root.
Choose `--no-service` to skip service files and manager operations entirely.
`--dry-run` writes nothing and calls no manager, so disabled/registered state
remains unexamined. Replaced definitions are backed up nonoverwriting under
the selected record root; retain the reported backup and inspect any partial
apply error before retrying. Replacement never waives unknown state or changed
identities. A CLI install alone is not conversion.
Use that release's capture health and doctor checks after conversion. Do not
run the service diagnostics or conversion flags as prerequisites on 0.61.0 or
older binaries, which do not have them, or assume that an older health command
proves periodic activation. The [capture reference](../packages/record/docs/capture-service.md)
distinguishes the implemented foundation from an installed service.

The first capture after that upgrade rebuilds the record root's derived
capture state and index from the existing journals: it validates each journal,
proves each session's captured prefix against a fresh staged copy of its
source, and indexes every record. This cost is paid once, and it grows linearly with the
number of streams and their bytes. On the hosted Linux runner (4 CPUs) it took
about 20 seconds per 1,000 streams of typical small sessions, and about 4
minutes per GB of journals overall: a record of about 1,300 streams and 8 GB of
journals needs roughly half an hour of capture work in about seven bounded
passes, which under the service's 15-minute interval is one to two hours of
elapsed time. A later pass over unchanged sessions does no content work and
costs about 2 ms per stream on the same runner (about 3 s at 1,300 streams),
growing linearly with the number of streams. Each pass stops at its deadline. A first upgrade that is interrupted or reaches its deadline resumes
from its durable checkpoints on the next pass (journal validation, index
cursors, the prefix proof and the staged copies of sources over 8 MiB) rather
than starting over; a smaller session's staged copy is made again. Reducing the
repeated source reads of small sessions is tracked in
[#1337](https://github.com/awebai/oats/issues/1337).

**Going back to 0.61.0.** Until the steps below are done, two things fail at
every trigger:

- each `Stop` and `SessionEnd` hook this release's setup wrote exits 1,
  because its command names `bin/capture-hook.mjs`, a file 0.61.0 does not
  have; Claude does not block on it;
- the periodic service's start fails every 15 minutes: on Linux
  `turn-record-capture.timer` starts a unit whose runner 0.61.0 does not have,
  and on macOS the `ai.aweb.turn-record-capture` job fails the same way.

To go back:

1. Install 0.61.0: `npm install -g @awebai/oats@0.61.0`.
2. From the same user's shell, run 0.61.0's setup with the same owner:
   `oats setup --owner <owner>`. It installs its capture watcher (on Linux as
   `turn-record-capture.service`, on macOS under the same
   `ai.aweb.turn-record-capture` label) and adds its own `Stop` and
   `SessionEnd` hooks. 0.61.0's setup takes no `--root` (it refuses one):
   everything it starts records into `$TURN_RECORD_ROOT` as that process sees
   it, else `~/.turn-record`. Its first pass runs with setup's environment, so
   `TURN_RECORD_ROOT=<root> oats setup --owner <owner>` points that pass at
   another root; its hooks see Claude's environment; its watcher's service
   sets none, so the watcher gets only the user manager's environment and
   records into `~/.turn-record` unless the user manager itself sets
   `TURN_RECORD_ROOT`. With any other root, the watcher and the record you
   were using part ways.
3. In each `~/.claude*/settings.json`, delete the hook entries under `Stop` and
   `SessionEnd` whose command names `capture-hook.mjs`: 0.61.0's setup does not
   recognize them and leaves them in place.
4. On Linux, remove the timer:
   `systemctl --user disable --now turn-record-capture.timer`, then delete
   `~/.config/systemd/user/turn-record-capture.timer` and run
   `systemctl --user daemon-reload`.

After going back to 0.61.0, its `oats capture --health` reports the capture
status file this release wrote as invalid, and a capture by 0.61.0 clears the
run history in that file. A later capture with this release writes a fresh
status. 0.61.0 ignores the captured frontier this release keeps in an AW log's
cursor during a rescan and drops it when it rewrites that cursor; it reads that
log without a record limit, so nothing is lost.

## Which pi folders

pi keeps its packages in one folder: `~/.pi/agent`, or the folder
`PI_CODING_AGENT_DIR` names. A deployment can launch pi with several folders,
so `oats update` and `oats doctor` look at each of these:

- **the default**, `~/.pi/agent`;
- **this shell's**, when `PI_CODING_AGENT_DIR` is set where the command runs;
- **each launch configuration's**: the `PI_CODING_AGENT_DIR` in the `env` of
  every `launch-configs` entry of the deployment's `oats-local.yaml` whose
  harness is `pi` ([Configuration](configuration.md#launch-configurations)).
  The value is a path, or a `{fromEnv: NAME}` reference read from the
  environment the command runs in. A leading `~` is your home.

Two names for one folder (two configurations, a configuration that names the
default, a symbolic link) are one folder, listed once with every reason it is
looked at.

The bridge of a folder is read from
`<folder>/npm/node_modules/@awebai/oats-pi/package.json`, where pi installs
it.

**The deployment** is the one at or above the directory the command runs in,
or the one `--dir` names. With no deployment there, `oats update` still moves
the default folder and this shell's, and says, in the plan and again as its
last line, that no launch configuration was looked at. It says the same about
a deployment whose `oats-local.yaml` it cannot load; `oats doctor` reports
what is wrong with that file. An explicit `--dir` with no deployment at or
above it is refused.

**Folders that are not looked at.** Only the deployment's current
`launch-configs` are read. An instance home records the launch it was created
with, and keeps it when the configuration is later changed or removed; a
folder named only by such a record is not in the list. Move its bridge with
the command under [By hand](#by-hand).

## What `oats update` does in each folder

The plan lists every folder with the bridge found in it and one of these:

| The plan says | When | What happens |
|---|---|---|
| `move to <version>` | the bridge is at an older version | `pi install` runs there |
| `left alone, already at <version>` | the bridge is at that version | nothing |
| `left alone, ahead of <version>` | the bridge is at a newer version | nothing: a bridge is never moved back |
| `no bridge` | the folder does not exist, or holds no bridge | nothing |
| `not touched`, with a reason | see below | nothing; the plan prints the command to run there |

`oats update` moves a bridge. It never creates a folder and never installs a
first bridge: a spawn's own package check says when a capability needs one
that is missing.

A folder is **not touched** when:

- **it does not resolve**: a `{fromEnv: NAME}` whose variable is not set where
  the command runs, or a path that is not absolute. Run `oats update` again
  where the variable is set, or the printed command.
- **its bridge cannot be read** (a `package.json` that does not parse).
- **only launch configurations with their own `executable` name it.** A
  wrapper is your program: `oats update` never runs one. The plan prints the
  install command with that executable; when the configurations name several
  executables, one command for each, with the configurations it is for. A
  folder that the default, this shell or a configuration without an
  `executable` also names is moved with the plain `pi`.

For a folder it moves, `oats update` runs the `pi` found on `PATH`, with
`PI_CODING_AGENT_DIR` set to that folder:

```sh
PI_CODING_AGENT_DIR=<folder> npm_config_prefer_online=true pi install npm:@awebai/oats-pi@<version>
```

For the default folder the variable is left out, unless this shell sets one.

## Nothing is removed before its replacement is known to install

The move is one `pi install` over the installed bridge. pi replaces the
settings entry and the files of a package it already holds, and an install
that fails leaves the old ones in place. There is no `pi uninstall`.

Before any step runs, the CLI's own install included, `oats update` asks the
registry for the bridge's exact version, with npm told to revalidate its
cache (`npm view @awebai/oats-pi@<version> version --prefer-online`). A new
version is listed a few minutes after it is published, and the kernel's
listing says nothing about the bridge's. If the version does not resolve,
the update stops with nothing changed and every bridge in place: run it again
in a few minutes. The same setting goes to pi's own npm for the install
(`npm_config_prefer_online=true`). `--check` does not make this lookup: it
shows what would run, and the run looks again.

When the installed CLI is ahead of the registry, the version asked for is
the installed one, and it may not be published at all. The plan does not
know: it makes no lookup. So when it lists a move to that version, it says
under the folders what the move depends on:

```text
  A bridge moves to 0.53.0 only if @awebai/oats-pi@0.53.0 is published: the installed kernel is ahead of the registry's 0.52.0, and a run checks that before any step.
```

When the run's lookup then does not find the version, the message says that
the installed kernel is ahead of the registry, instead of telling you to wait
a few minutes.

**What npm answers is checked before it is used.** Both lookups must answer
one version and nothing else: three numbers and an optional prerelease, on
one line. Any other answer (nothing, several lines, a list, text around the
version) stops the update before any step, with nothing changed. The message
names the lookup and shows the answer cut to 80 characters, with its control
characters shown as escapes or replaced. Run `oats update` again.

npm's own error output of a lookup is not passed to your terminal either.
When the first lookup fails, the message says how it ended (`exit 1`) and
then what npm said, cut to 300 characters and made safe the same way.

The update stops at the first step that fails. Its message names the folder
and the exact step to run again, says what that folder holds now (the old
bridge still, or no bridge), and lists the folders it did not reach. A step
that ends without an error but leaves another version in the folder is a
failure too. Run the printed step, then `oats update` again: folders already
at the version are left alone.

## What `oats doctor` reports

From the next release after 0.61.0 (service A), deployment doctor also delegates once to
the record package's offline health reader. Text and JSON carry its diagnosis
as existing warning rows. `capture-health-unavailable` means the bounded command
or reader failed, timed out, exceeded its output limit or returned an invalid
envelope; inspect `oats capture --health --json` with the same root environment.
Doctor retains its warning exit semantics. `TURN_RECORD_ROOT` selects the root,
otherwise the caller's `~/.turn-record` applies; `--soul` remains composition-only.
The kernel adds no status/DB/freshness parser or manager probe. Remedies use
`oats`, preserving literal user paths and existing owner guidance. Neither no
warnings nor definition bytes prove enabled scheduling. See the
[owning boundary](../packages/record/docs/capture-service.md#kernel-doctor-delegation)
for reader/transport limits and remaining qualification. This does not change
the released 0.56–0.61 upgrade prerequisites above.

`oats doctor` prints one warning per folder whose bridge is not the kernel's
version, naming the folder and why it is looked at:

```text
WARNING: version skew — kernel 0.53.0, pi bridge 0.52.0 in /srv/pi-work (launch configuration work); run `oats update` (they publish in lockstep)
```

A bridge ahead of the kernel is a skew too. `oats update` moves no bridge
back, and `oats doctor` does not ask the registry, so the warning says what
ends the skew:

```text
WARNING: version skew — kernel 0.52.0, pi bridge 0.53.0 in /srv/pi-work (launch configuration work); the bridge is ahead of the kernel, and `oats update` never moves a bridge back. The skew ends when the kernel is at 0.53.0 (`oats update` moves it once npm lists that version), or when the kernel's bridge is installed there by hand (docs/upgrading.md, "By hand")
```

It also warns about a folder it could not look at (one that does not
resolve, or a bridge that cannot be read). A folder that does not exist or
holds no bridge is not a skew, and it says nothing about it. The warnings are
in the text output only; `oats doctor --json` does not carry them.

`oats doctor` also reports this machine's session resume lock when it needs a
person, as a `resume-lock-stuck` problem with the path and what to do: after
an upgrade that is a lock directory left by the earlier OATS
(`~/.oats/session-resume/lock/`), which `oats session resume` refuses with
`E_RESUME_LOCK_STUCK` and never removes. Remove the directory once no earlier
`oats` is running on the machine
([The sweep](execution-targets.md#the-sweep)).

`oats doctor` reports a schedule slot whose record cannot be read as a
`schedule-slot-unreadable` problem, naming the deployment, the job and the
remedy. After an upgrade that is a slot directory an earlier OATS left
without its `owner.json`. The tick reports that job invalid and runs the
deployment's other jobs. Check `oats schedule show <id>`; once its last run
is not running, `oats schedule reconcile <id> --clear` releases the slot
([Schedules](schedules.md#files)).

## After a change of Node version

Two paths are written into things that outlive a command: the kernel's, and
the `node` that runs it. A new Node version can leave either behind.

**The kernel's path.** The CLI is an npm global package: it is installed
under npm's global prefix (`npm prefix -g`).

- **The prefix is outside the Node install.** The kernel's path does not
  change with the Node version: the CLI needs no reinstall.
- **The prefix is the Node version's own directory**, the usual layout of a
  version manager (mise, nvm, asdf, fnm). Every Node version then has its own
  global packages: a new version has no `oats`, and removing the old version
  removes the kernel with it. Four things name that kernel by its path: each
  instance home's own `oats` (`<home>/.oats/bin/oats`), the Claude Code hooks
  of a Claude instance, the host timer's unit, and what `oats setup` installs
  (the turn record's capture hooks and its periodic capture service, which
  name the capture scripts inside the kernel). OATS cannot make a path
  inside a Node version outlast that version.

Both layouts can exist on one host: check the prefix in the shell that
installs the CLI.

**The `node`'s path**, whatever the prefix. The Claude Code hooks of a
Claude instance, the host timer's unit and what `oats setup` installs also
record the `node` that runs them, by one rule
([the node a hook writes down](capabilities.md#the-node-a-hook-writes-down)):

- **On Homebrew**, the `opt` link (`<prefix>/opt/node/bin/node`) when it is
  the `node` running the kernel. `brew upgrade node` repoints it, so the
  recorded path outlasts the upgrade: the hooks, the timer and the capture
  service need nothing done.
- **Otherwise**, a `node` on `PATH` that is the same file as the one running
  the kernel. With mise that is the version's own install, which does not
  outlast the version (other version managers were not measured).
- **When there is neither**, the path of the `node` as it is. A spawn, a
  start, `oats schedule host install` and `oats setup` then warn that it is
  not stable.

**What `oats setup` records is in your own files, not in an instance home:**
the capture hooks (`Stop` and `SessionEnd`) in every `~/.claude*/settings.json`
of the user who ran it, and the periodic capture service's definitions. On
macOS that is `~/Library/LaunchAgents/ai.aweb.turn-record-capture.plist`, a
launchd job with `StartInterval` 900; on Linux, a finite
`~/.config/systemd/user/turn-record-capture.service` started by
`turn-record-capture.timer` every 15 minutes. Each start runs one bounded
capture pass and exits. No spawn, start or restart writes them: only
`oats setup` run again does. It replaces its own hooks and definitions, and
converts a capture watcher an earlier setup installed; it does not add a
second one. A definition it does not recognize as its own, or one found
disabled or masked, is refused with a printed choice: `--replace-service` to
replace it, or `--no-service` to keep it and skip service files and manager
calls. One exception on macOS: the capture label registered from another plist
is refused even with `--replace-service`; remove that registration yourself,
or keep it with `--no-service`. A service manager failure does not skip
capture: setup still writes the hooks and runs the first pass, exits 1 and
prints a setup summary of what changed; rerun the printed command, which
finishes setup's own activation without a flag. Until then `oats doctor` warns
`capture-service-pending`. `--dry-run` prints what setup would do and changes
nothing ([Capture service release order](#capture-service-release-order)).

Once the recorded `node` no longer exists (an old version removed under a
version manager, for example), the hooks fail without a message, so the
instance stops reporting that it waits on you, and
`oats schedule host status` reports `node-missing`. The capture hooks then
fail at every stop of every Claude Code session of that user, and every
15-minute start of the capture service fails.

**A home spawned with an oats.core that does not read `OATS_NODE_BIN`** does
not follow the rule. Its hooks record the path of the `node` its hook ran
under, which on Homebrew is the versioned keg
(`…/Cellar/node/<version>/bin/node`), and a start writes that again, because
a start runs the copy of oats.core in the home. `brew upgrade node` removes
the keg at once, so such a home needs the restart of step 2 after every Node
upgrade, until it is respawned.

So after moving to another Node version, and before removing the old one,
wherever a recorded path does not outlast it:

1. Where the prefix is the version's own directory, install the CLI in the
   new version: `npm install -g @awebai/oats`.
2. Restart the instances, from a shell on the new version
   (`oats session restart --home <home>`). A start writes the home's `oats`
   and its Claude Code hooks again
   ([Configuration](configuration.md#launch-configurations)).
3. On a host that runs schedules, run `oats schedule host install` again,
   from your own shell, not from an instance home. Without it,
   `oats schedule host status` reports `oats-bin-missing` or `node-missing`
   once the old version is removed
   ([Schedules](schedules.md#the-host-timers-unit)).
4. On a host where `oats setup` was run, run `oats setup` again, as the same
   user and from your own shell. `oats setup --dry-run` prints the `node` it
   would record and changes nothing.

Until the old version is removed, the instances and the timer keep running
what it holds.

## By hand

In any pi folder, with the `pi` that is launched with it:

```sh
PI_CODING_AGENT_DIR=<folder> pi install npm:@awebai/oats-pi@<the CLI's version>
```

`oats version` prints the CLI's version. For the default folder, leave the
assignment out only when your shell does not set `PI_CODING_AGENT_DIR`;
when it does, name the folder: `PI_CODING_AGENT_DIR="$HOME/.pi/agent"`.
