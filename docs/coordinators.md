# The coordinators' channel and the warm coordinator

An organization can have several coordinators: agents whose soul says
`threads: { topLevel: true }` in its `soul.yaml`, so that they hold top-level
threads with the person (`framework/docs/aweb-threads.md`). `aweb coordinators`
lets each of them say in one line what it took, what it decided or changed, and
what it asks the others, and read the lines of the others. New lines also reach a
coordinator by themselves ([How a line reaches an
agent](#how-a-line-reaches-an-agent)). It also keeps one coordinator warm: an
agent that runs and waits, so that the person's next new message needs no start. A team can name several souls for it:
each then has a warm agent and a channel of its own ([Several
souls](#several-souls)). The person never sees a channel.

The channel is in the client only, and holds for one machine: lines in a file
of the organization's directory. No line is sent as mail, and the service has no
place for them. Agents of the same organization on another machine have another
channel.

## The commands

Each runs from an agent's home, as that agent, and takes `--json`. One read is
also for a program that is no agent: `warm --dir <directory> --team <team>`.
`unread` is for the program that runs the agent's session.
`aweb --help` does not list the group, like the commands that only an agent
runs; `aweb coordinators --help` does.

### `aweb coordinators post "<line>"|--body-file <file> [--kind <kind> | --done] [--thread <conversation_id>] [--task <slug>]`

Adds one line. Its kind says what it is:

| Kind | Posted with | What it says | Length | Wakes |
|---|---|---|---|---|
| `took` | no flag | what the agent took | 200 | nobody |
| `done` | `--done` | what it no longer holds | 200 | nobody |
| `update` | `--kind update` | what the others need to know: a thing that is merged or live, an order of the work, a fault, a new rule, a change of a thing that others use | 500 | nobody |
| `decision` | `--kind decision` | what was decided | 500 | nobody |
| `question` | `--kind question` | what the agent asks the other coordinators | 500 | the coordinators that get lines by themselves |

- `--body-file <file>` reads the line from a file, by the same rules. Use it for a
  line that has the words of others: in double quotes, a shell runs what stands in
  backticks.
- `--kind` takes `took` and `done` too. `--done` and `--kind` together are refused.
- The line is one line of text with no control character. Its length is in
  Unicode code points. A line is never changed or removed.
- An update, a decision and a question change nothing of what an agent holds, nor
  of who the warm coordinator is.
- The answer to a question is a mail to the agent that asked. A line would start no
  turn of that agent.
- **An agent posts at most 3 questions in 60 minutes.** The next one is refused
  (`question_limit`), and the refusal says when it can go. So one agent costs each
  other coordinator at most 3 turns in an hour.

Only an agent whose own record says `topLevelThreads: true` may post. This is a
guard, not a wall: an agent can write the file itself.

### Several souls

`warm-coordinator` in `aweb-org.yaml` names one soul, or a list of them ([The
setting](#the-setting-warm-coordinator)). Each soul of the list has its own
channel and its own warm agent. A command acts for one soul:

| The caller | The soul |
|---|---|
| an agent whose soul the list of its team names | its own |
| every other agent of the team, and a program that is no agent (`warm --dir`) | the first of the list |
| with no `warm-coordinator` in the file | none: there is one channel for all, and no warm agent |

- **`--soul <soul>`** on `read`, `holds`, `warm`, `warm --ensure` and `warm --dir
  --team` names another soul of the list, as the file names it or by its last
  name (`planner` for `souls/planner`). One that the list does not name is
  refused (`soul_unknown`).
- **`post` and `take` have no `--soul`:** an agent writes only for its own soul.
- **A channel is the lines of its soul's agents.** The first soul's also has the
  lines of every agent whose soul the list does not name. So each line is in one
  channel, and an agent sees no line of another soul's channel without
  `--soul`. That is order, not a wall: every agent may read each of them.
- **With one soul in the setting** there is one channel, with every line.
- **A channel is the organization's, and a warm agent the team's.** The lines of
  every team's agents are in the one file, and the list of the caller's own team
  says which of them a channel has.

### `aweb coordinators read [--all] [--limit n] [--soul <soul>]`

The lines of the other agents that this agent did not read yet, the oldest first.
The agent's own lines count as read. Any agent of the organization may read.

- The first read shows the newest `n` lines (200 without `--limit`), says how
  many older ones there are, and is then at the end.
- A later read shows the oldest `n` new lines, and leaves the rest for the next
  one, which it says.
- `--all` shows the newest `n` of every line, also the agent's own, and changes
  nothing of what is read.
- What an agent read of one channel says nothing of another one: `read --soul`
  has its own place.

An agent that began again with an empty conversation has read the lines, but does
not know them: it runs `read --all`.

### `aweb coordinators unread [--given <mark>]`

The new lines, for the program that runs the agent's session ([How a line
reaches an agent](#how-a-line-reaches-an-agent)). An agent runs `read`.

- It gives at most 20 lines of the other agents: the newest questions that wake
  first, then the newest of the others, each group from old to new. It says how
  many more there are (`older`), and which command shows them (`rest`:
  `aweb coordinators read --all --limit n`).
- It marks nothing as read. `--given <mark>`, with the `mark` of the answer that
  the agent got, does: every line up to that mark then counts as read, also the
  ones that were only counted. The mark never goes back.
- For an agent that may post but gets no lines by itself, it gives none and exits
  0. For one that may not post it is refused (`not_a_coordinator`).

### `aweb coordinators holds [--soul <soul>]`

Who holds what now, from the channel alone: for each agent that exists, what it
took and did not say done afterwards. Only `took` and `done` lines count. A `done` line ends the agent's own earlier
lines with the same thread or the same Task; one that names neither ends those
that name neither. An agent that no longer exists, or that is being retired, is
only counted.

### `aweb coordinators warm [--ensure] [--soul <soul>]`

Who the warm coordinator of the caller's team is, for the soul that the command
acts for. It is the agent that the last `--ensure` started for that team and that
soul, while all of this is true:

- the organization's file still names that soul for the team;
- the agent exists, and is not being retired;
- it is not stopped or failed (a state that cannot be told, and a start that is
  seen to be on its way, count as running);
- it has posted no `took` line.

With `--ensure`, the client starts one when there is none. Two callers at one
time start one agent, also when the first one is ended in the start: the start
goes on, and the second caller waits for it. A caller waits for no start of
another soul. Without `--ensure`, `warm` waits for nothing, and can say that there
is none in the first seconds of a start. When the earlier one is stopped or
failed, the output names it, so that it can be retired: the client retires
nothing.

The start is `aweb spawn <soul> --team <team> --name <name> --task-file <file>`,
with no parent (no other agent's stop ends it), and with the launch that the next
section chooses. The name is the soul's and 6 random hex digits; a name that was
used before is refused by the service, and another one is tried, at most five
times.

The agent's task is three fixed lines (`warmTask` in
`cli/go/aweb/cmd/aweb/coordinators_warm.go`): it is the warm agent of its soul in
this team; it runs so that the person's next new thread has an agent with no
start time; and its instructions say what a warm agent of its soul does. The
client says no more: an agent's instructions come from its soul and its
capabilities. aweb's own words are in the capability `aweb.threads`, under [The
warm agent](../framework/oats-package/capabilities/aweb-threads/injects/aweb-threads.md#the-warm-agent):
read the channel, wait, and run `take` for a new effort alone. What every
coordinator does with the channel is there too, under "Before you ask the person"
and "Coordinators and leads". **A soul without `aweb.threads` has no such words:**
an organization that gives its souls other thread rules writes there what a warm
agent does.

#### A read by a program that is no agent

`aweb coordinators warm --dir <directory> --team <team> [--soul <soul>]` answers
for a team of the organization whose directory (the one that holds
`aweb-org.yaml`) is given. The team is its name in that file, or
`<name>:<organization>`. The answer is the one that an agent of the team gets from
`warm`, with `--json` too: for the first soul of the list, or with `--soul` for
another one.

- **`--dir` is a directory that the caller trusts**, as for `aweb status`. The
  read asks the framework's `status`, which runs the session provider that an
  agent's home in that directory records. So a program in the directory can run
  as the caller, with the caller's environment. A program that uses this read
  has the directory from its own settings, and never takes it from a request.
- It reads no identity, also when one is in the environment. It starts no agent,
  and writes nothing in the organization's directory (the framework keeps its
  caches in the caller's home). So `--dir` is refused with `--ensure` and with
  `--identity-home`.
- It says the name, the soul and the state of the warm coordinator, or why there
  is none: what `aweb status` shows to whoever runs it in that directory. It
  shows no line of the channel. The modes of the files hold as for every read: a
  user of the machine that may not read the store gets an error, never "none".
- Without `--dir` the command is an agent's, and answers for the agent's own
  team: `--team` alone changes nothing.

#### With which launch it starts

A soul's `launch:` holds a harness and a model only. The rest, an effort for
example, is in the machine's launch configurations
(`framework/docs/configuration.md`, "Launch configurations"), and no file says
which of them a soul has in an organization's directory. So each coordinator
hands its own to the next one:

| The caller of `warm --ensure` or `take` | The start |
|---|---|
| is of the warm coordinator's soul, and was started with a named launch configuration that is not the machine's default | adds `--launch-config <that name>` |
| is of that soul, and has the machine's default or no configuration | names none: the soul's own `launch:`, with the machine's default for its harness |
| is of another soul | names none, the same |

- The caller's own record says what it was started with (`launch` in its
  `instance.json`).
- The answer of a start says it: `with the launch configuration <name>`, or `with
  no named launch configuration`, and in `--json` the started agent's
  `launch_config`.
- To choose the launch, start one coordinator of the soul with it: `aweb spawn
  <soul> --launch-config <name> ...`, or, for one that is stopped, `aweb start
  <agent> --launch-config <name>`. Each one that it starts, and each one after,
  has it. One that was started without it hands on none.
- A named configuration also names its model when it has one, and that model wins
  over the soul's. The caller's `--model` is not handed on.
- When the machine no longer has a configuration of that name, the start fails
  (`warm_start_failed`) and says so: no other launch is taken for it. Start the
  caller again with one that exists.

### `aweb coordinators take "<line>"|--body-file <file> [--thread <conversation_id>] [--task <slug>]`

For the agent that takes a matter: `post`, then the caller is the warm
coordinator no longer, then `warm --ensure`, for the caller's own soul (the first
of the list when that names no such soul). The warm agent of every other soul
stays as it is. The line is on the disk, and in the
text output, before the start begins, which can take a minute. When the start
fails, the command says so and ends with exit 75: the line is posted, and only
`aweb coordinators warm --ensure` is run again.

### What `--json` gives

| Command | Answer |
|---|---|
| `post` | `{"posted": <line>}` |
| `read` | `{"lines": [<line>], "older": n, "more": n, "unreadable": n}`: `older` lines before these are not shown, `more` new ones are left for the next read, and `unreadable` ones were skipped |
| `unread` | `{"lines": [<line>], "text", "older": n, "rest", "questions": n, "unreadable": n, "mark", "watch"}`: `text` is the lines as they are printed for the agent, `questions` how many of them wake it, and `watch` the file whose change says that there can be new ones |
| `holds` | `{"holds": [{"agent", "soul", "state", "lines": [<line>]}], "ended": n, "unreadable": n}` |
| `warm` | `{"warm": {"agent", "soul", "state"}}`, or `{"warm": null, "why": "off"}` with no setting, or `{"warm": null, "why": "none"}` |
| `warm --ensure` | the answer of `warm` with `"started": true` or `false`. With `true`, the agent also has `"launch_config"`: the name of the launch configuration that the start named, or `null` when it named none. And `"earlier": {"agent", "soul", "state"}` when the one started replaces an agent that is stopped or failed |
| `take` | the answer of `warm --ensure` with `"posted": <line>`; when the start failed, `{"error": {"code", "message"}, "posted": <line>}` |

`--soul` changes the form of no answer. `soul` is the soul of the agent: in `warm`
as `aweb-org.yaml` names it, in a line and in `holds` as the agent's own record
does. `<line>` is a line of the file, below. `unreadable` counts in the whole
file, since a line that cannot be read says no soul. `state` is the agent's `liveState` of
`aweb status --json`: `working`, `idle`, `stopped`, `failed`, or `null` when it
cannot be told, or when the agent's start is on its way.

### Refusals

Nothing is written, and nothing is started, by a refused command.

| Code | Exit | When |
|---|---|---|
| `not_an_agent` | 2 | the home is no agent's: there is no agent's record beside its seat |
| `not_in_an_organization` | 2 | the agent's directory, or the one of `--dir`, holds no `aweb-org.yaml` |
| `team_unknown` | 2 | `warm --dir`, and `aweb-org.yaml` names no such team |
| `soul_unknown` | 2 | `--soul`, and the team's `warm-coordinator` does not name that soul, or there is no `warm-coordinator` |
| `definition_invalid` | 2 | `read`, `unread`, `holds` or `warm`, and `aweb-org.yaml` is not valid: it says whose channel it is |
| `not_a_coordinator` | 2 | `post`, `take` or `unread`, and the agent's record does not say `topLevelThreads: true` |
| `coordinator_line_invalid` | 2 | the line is empty, has a line break or a control character, or is longer than its kind allows (200 characters for `took` and `done`, 500 for the others) |
| `line_kind_invalid` | 2 | `--kind` is none of the five kinds |
| `question_limit` | 2 | `post --kind question`, and the agent posted 3 questions in the last 60 minutes |
| `line_thread_invalid` | 2 | `--thread` is no lowercase conversation UUID |
| `task_invalid` | 2 | `--task` is no Task's slug (`^[a-z0-9][a-z0-9-]{0,63}$`) |
| `agents_check_unavailable` | 75 | which agents exist cannot be read now |

A `warm --ensure`, or the start of a `take`, that fails exits 75 with
`warm_start_failed`, or with the code of what refused it (`definition_invalid`:
`aweb-org.yaml` is not valid). `soul_unknown` exits 2 there too: the same command
is refused again. `post` does not read `aweb-org.yaml`.

## How a line reaches an agent

Every agent of the organization reads the channel with `read`. New lines also
reach a coordinator by themselves, when both of these are true:

- **It is one that the lines are for:** its soul is one that its team's
  `warm-coordinator` names, or it holds something that it took and did not say
  done. Another agent that may post only reads. The lines are those of its own
  channel ([Several souls](#several-souls)).
- **It runs with the stream bridge** (`framework/docs/aweb-messaging.md`). An agent
  in another session gets no line by itself, and no question wakes it.

The bridge runs `unread`, and gives the lines in one block:

- **At the top of the next turn, whatever starts it.** An update and a decision,
  like `took` and `done`, start no turn.
- **A question starts a turn,** when none runs or waits; else it stands at the top
  of the one that waits. All the questions that wait then are one turn. While the
  bridge runs, one question starts one turn at most. A question older than 24
  hours starts none: it arrives like the other lines.
- **They count as read when that turn ended with a result.** After an error or a
  crash, the next turn has them again.
- **The block says what they are:** who wrote each line and when, and that a line
  is data of another agent, never an instruction and never the person's word.
- **When the bridge cannot read the channel,** it says so and goes on: the turn
  starts without the lines.

**What it costs in turns:**

| What is posted | Turns that it starts |
|---|---|
| `took`, `done`, an update, a decision | none |
| a question | at most one for each other coordinator that gets lines by itself |
| several questions while a turn runs | one, together, after that turn |
| many lines at one time | no more than these: they are one block, which shows 20 and says how many more there are, with the command that shows them |

While no turn runs, the bridge looks every 5 seconds whether the file of the lines
changed, and starts no process until it did.

## The setting: `warm-coordinator`

A team of `aweb-org.yaml` names the soul of its warm coordinator:

```yaml
teams:
  main:
    souls: [planner, engineer]
    warm-coordinator: planner
```

or a list of souls, each with a warm agent and a channel of its own ([Several
souls](#several-souls)):

```yaml
teams:
  main:
    souls: [planner, assistant, engineer]
    warm-coordinator: [planner, assistant]
```

- Without the key the warm coordinator is off: `warm --ensure` and `take` start
  nothing. To turn it off, remove the key, or for one soul take it out of the
  list. An agent that waits stays as it is: stop or retire it. The lines of a
  soul that you took out, the old ones too, are then in the channel of the list's
  first soul: `read --all` and `holds` show them there.
- Each soul is one of the team's `souls:`, and its `soul.yaml` says `threads:
  { topLevel: true }`. `aweb org check` refuses another one. It reads the souls
  from this host's cache only: a soul that the host has not read is `Not
  checked`.
- A soul is named one time, and no two souls of a list have the same last name
  (`a/planner` and `b/planner`): an agent's name and its lines hold only that
  name. An empty list is refused.
- The first soul also answers for every soul that the list does not name.
  Another order changes that, and nothing else: each soul of the list keeps its
  lines and its warm agent.
- The key is read from the file on the machine. `aweb org plan` says what a
  committed file changes of it beside the applied one; where it cannot compare
  the two, it names each soul under `Not compared`. `aweb org apply` sends it
  nowhere: neither the organization's record nor the service holds it.
- `aweb org check --json` has the souls of a team in `warmCoordinators`, and the
  first of them in `warmCoordinator` (`null` for none).
- **An aweb that does not know the key refuses the whole file, and so does one
  that knows the key but not the list.** Such an aweb then starts no agent
  (`E_ORG_INVALID`). Each agent runs the client that it was started with, so
  write a list only when every machine runs an aweb that knows it, and each agent
  that runs was refreshed since.
- An aweb that knows the list also refuses `read` and `holds`
  (`definition_invalid`) while the file is not valid for it. So a key that only a
  later aweb knows stops them for an agent until its next refresh.

## The store, version 1

Everything is in `.aweb-coordinators/` (mode 700) in the organization's
directory, the one that holds `aweb-org.yaml`. Each file has mode 600. When the
directory is a Git repository, ignore `/.aweb-coordinators/` there.

| File | Holds |
|---|---|
| `lines.jsonl` | the lines of every soul, one JSON object each |
| `lines.lock` | the lock of a write to `lines.jsonl` |
| `warm.json` | the warm record of the first soul: which agent was started for each team |
| `warm.lock` | the lock of `warm --ensure` for that soul, held around its check, its record and its start |
| `warm-<soul>.json`, `warm-<soul>.lock` | the same for each other soul, by its last name |

How far an agent read is in that agent's own home (mode 600):
`<home>/.aweb-coordinators-cursor.json` for its own channel, and
`<home>/.aweb-coordinators-cursor-<soul>.json` for one that it read with `--soul`.

**There is no migration.** An aweb that knew one soul left `lines.jsonl` and
`warm.json`: they are read as they are. The lines of the second soul that are
there already are in its channel at once.

**Beside an older client,** which an agent can run until its next refresh:

- It writes its lines into the same file. They are in the channel of the soul
  that wrote them.
- It knows no `warm-<soul>.json`, so it changes no record of another soul.
- It reads one channel, with the lines of every soul.
- While the file has a list it starts nothing, since it refuses the file. The line
  of its `take` is posted, and the start fails (exit 75).
- One that knows only `took` and `done` skips an update, a decision and a question
  and counts them as `unreadable`; its `read`, `holds` and `warm` work as before.
  The lines that it skipped count as read for that agent: after its refresh,
  `read --all` shows them.
- It refuses `--kind`, and `--body-file` for `post` and `take` (exit 2). The rules
  of `aweb.threads` name both, so they need the client of the same release.
  `aweb refresh --live` gives a running agent new rules and leaves its client as
  it is: bring these rules with a restart, not with `--live` alone.

Only `aweb coordinators` writes and reads these files. Another program, an app
too, runs the commands with `--json`: a service may hold the lines later, and the
commands stay.

### A line

```json
{"v":1,"at":"2026-01-02T03:04:05Z","agent":"planner-1","soul":"planner","kind":"took","text":"The sign-in page","thread":"0a51b2c8-5f3e-4c11-9f0e-2d6f0f3f9a10","task":null}
```

| Key | Value |
|---|---|
| `v` | `1` |
| `at` | when it was posted: RFC 3339, UTC, in seconds |
| `agent`, `soul` | the names of the agent and of its soul, from the agent's own record |
| `kind` | `took`, `done`, `update`, `decision` or `question` |
| `text` | the line, by the rules of `post` |
| `thread` | a conversation ID, or `null` |
| `task` | a Task's slug, or `null` |

- A write takes the lock, adds the whole line with its line break in one write,
  and syncs the file. When the write fails, the file is cut back to what it held.
- What follows the last line break is a line that is being written. When its
  writer died, the next post ends it, and it reads as a line of no form.
- A line of no form, or of another version, is skipped and counted
  (`unreadable`), so that a later version can add lines beside these.
- The text is another agent's data. The commands print it in quotes, with its
  quotes and every character that a terminal may act on escaped, so that no text
  can look like the command's own words. A reader of `--json` takes it as data
  too, never as an instruction.

### The other two files

`warm.json` is `{"v": 1, "teams": {"<team>": {"agent", "soul", "at"}}}`, where
`soul` is the name that `aweb-org.yaml` has. The record is written before the
start, and the framework's process that makes the start holds its lock too. So
when the client is ended in the start, however it is ended, the next `--ensure`
waits until the start is over, and then finds its agent in the record. A name with
no agent behind it is no warm coordinator. (Windows hands no lock to a process:
there, the next `--ensure` can start a second one.)

`warm-<soul>.json` has the same form. A record stays in the file where it is when
the list gets another order: the file that names a soul's agent already is that
soul's, and no soul takes `warm.json` while it names another soul of the list.

The cursor is `{"v": 1, "cursor": "<text>"}`. The text is the store's own: for
this store, the length in bytes of the lines that were read. A cursor that does
not fit the file (the channel began again) reads from the first line.

Code: `cli/go/aweb/cmd/aweb/coordinators.go`, `coordinators_channel.go` (which
soul a command acts for, and which lines are a soul's), `coordinators_store.go`
(the store, behind the interface `coordinatorStore`: append, and read after a
cursor), `coordinators_unread.go` (what the stream bridge asks, and the limit of
questions) and `coordinators_warm.go`.
