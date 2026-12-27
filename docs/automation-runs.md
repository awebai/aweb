# The runs of an automation, for its team

Status: built in the service and in the computer's background service; not yet
released.

An automation of the organization's file starts an agent at a time, or when
something happens in a repository; or it keeps a permanent agent on. Its team sees which automations it has, when
each ran, what started it and how it ended; also a run that never started.

It is built on [the state of an agent](agent-state.md): **a run is one agent**,
made by an automation, and its state is the agent's. A permanent agent is one for
all its runs: each is work that it was told, in a session under one grant. What is said there of who
may report, of time, silence and trust holds here too. Everything here is for
display.

## Who decides

The organization, in its `aweb-org.yaml`:

```yaml
rules:
  report-agents: true
  report-automations: true
```

- **Without `report-automations: true` nothing of this document is sent,** also
  where `report-agents: true` stands: that line says yes to the agents and
  whether they work, and to no more. The file that `aweb org create` writes has
  the line commented out, below a comment that names all that is sent; an
  administrator removes the `#`.
- **It counts only beside `report-agents: true`,** since how a run ends is what its
  agent does. So `report-agents: false` is enough to stop both. A file that has
  `report-automations: true` alone reads, and `aweb org plan` says that it does
  nothing.
- A computer's own yes, `aweb machine report-agents on`, never covers it.
- **Turned off,** the computer says once that it has no automations to tell of, so
  that the page shows them as off. Runs that the team was told of stay for it,
  up to 90 days.
- **When it can't be known,** because the registry does not answer or the file can't
  be read, nothing is sent, also not that empty list: not to know isn't "off".
- **An aweb before 0.1.12 can't read a file that has this line,** `true` or `false`,
  and starts nothing from it. Update aweb on every computer first; `aweb org
  plan` says so when the line is turned on.
- What is to be sent beyond what is named here needs a line of its own again.

## What the computer reports

Two lists more in the same signed report, `automations` and `runs`, each with
only what changed. The service's answer to a report says what it takes beside
the states, `"takes": ["runs"]`; the computer sends the two lists only after it
has read that, since a service that does not know them refuses the whole report.

With them goes `"automations_reported": {"<team>": true}`: for each team whose
agents this computer may tell of, whether it tells of its automations too. `false`
is a file without the line. It is said when it changes, and with `whole: true` it
names all of the computer's teams, none too: a team that is not in it any more
is told nothing, and the service forgets what it knew of it. So a team that is shown no automation can know
why.

```json
{"automations": [
   {"team": "product:example.com", "name": "nightly-knowledge", "commit": "<Git commit>",
    "when": {"kind": "schedule", "cron": "0 6 * * *", "tz": "Europe/Madrid"},
    "soul": "librarian", "soul_description": "Keeps the knowledge in order.", "harness": "codex",
    "owner": "did:aw:…"}],
 "runs": [
   {"id": "<24 hex digits>", "team": "product:example.com", "automation": "nightly-knowledge",
    "agent": "did:key:…", "started_at": "2026-12-26T05:00:02Z",
    "cause": {"kind": "schedule", "at": "2026-12-26T05:00:00Z"}},
   {"id": "<24 hex digits>", "team": "product:example.com", "automation": "review",
    "agent": null, "failure": "harness_missing", "started_at": "2026-12-26T09:12:40Z",
    "cause": {"kind": "trigger", "event": "opened", "subject": "#12", "url": "https://github.com/…/pull/12"}}]}
```

- `automations` is what the applied file declares for this computer, at the
  commit that the organization's signed record names. An automation that
  watches several repositories is one.
- A run with an `agent` is reported once, when the agent is there. How it goes
  on is the agent's own state. A permanent agent's run names its `grant` in
  place of `agent`, as its state does. Several runs can name one grant: the agent
  is told its next work in the session that it has.
- **`when` and `cause`** are of the `kind` `schedule`, `trigger` or `always`. The
  last says no more than its kind: a permanent agent that is kept on, and a run
  of it is one start.
- **`agent: null` is a start that failed,** and only then there is a `failure`,
  one of the kinds below. It is over when it is reported. The text of the
  failure stays on the computer: it can hold paths and more. An agent that has
  ended on its computer and was never known to the service is reported so too, as
  `other`: else nobody would learn of that run. A run that the service has with
  its agent is not made a failed one by it.
- `id` is the computer's and stays the same for the same run. A start that is
  tried again is another run.
- With `whole: true` the report holds every automation of the computer, and the
  service takes the others for gone. **Runs are never dropped:** a computer
  forgets its old agents, and the history is the team's.
- At most 200 automations and 1,000 runs in a report, within its bound of
  bytes. When there are more runs, the newest go first and the rest with later
  reports.

### Why a start failed

| `failure` | What a person does |
|---|---|
| `harness_missing` | installs the program (`harness`) on that computer |
| `not_signed_in` | signs in to it there |
| `repository_unreachable` | looks at that computer's access to the repository |
| `not_admitted` | the agent may not join the team: its owner or an admin looks |
| `wrong_owner` | the file names another owner than the person of that computer: one of the two is changed |
| `unconfirmed` | nothing at once: it may not have started. If it comes again, looks on that computer |
| `other` | looks on that computer |

The computer takes the kind from the framework's error code alone, never from
its text, and says `other` where the code does not tell. No code tells yet that
a program is not signed in.

**`unconfirmed` ends by itself.** When the framework cannot tell whether a start
succeeded, the computer looks for the run's agent each minute. If it is there,
the run is that agent's. If it is not there after 10 minutes, the start failed:
only then the run is reported, as `unconfirmed`, and the automation goes on at
its next time.

## What the service takes

The report is checked first, as for the states. Then:

1. The computer's person is an active member of `team`; else `not_a_member`, also
   for a team that this service does not have. When the team's registry does not
   answer now it is `team_not_read`, and what was kept stays. A no holds until
   the computer's own ID is checked again, an hour at most; after 50 of them the
   other teams are `team_not_read` until then.
2. A run's `agent` is this computer's, by the same rule as its state, and a
   member of `team`; else `agent_not_found` or `not_this_computers`. The
   computer says it again, since it may be reported before it has connected.
   An agent of this computer that has retired by then counts: its run stands,
   and only its state is `agent_not_found`.
3. A run's automation is one that this computer reported; else
   `automation_not_found`.

A computer is known to a service from its first agent there. One whose first
starts have all failed is `machine_unknown` as for the states: its person sees the
reason on that computer.

What is not taken stands in `not_taken`, as `{"automation": {"team", "name"},
"code"}` or `{"run": "<id>", "code"}`, and spoils nothing else. A list that is
absent says nothing, also with `whole: true`.

**Bounds.** `name` is `[a-z0-9-]{1,100}`. Every other text is one line with no
control character, of 200 characters at most; a `url` is `https` and has 2,048
at most. `event` is one of `opened`, `reopened`, `ready_for_review`, `labeled`
and `synchronize`. A `failure`, an `event` or a `kind` that the service does not
know is kept as `other`, and the rest is taken: a computer may be newer than its
service. A `started_at` more than 30 seconds ahead of the service's
time is refused, and so are an automation that stands twice in a report and
more than 50 teams in one. A report that breaks one of these is refused whole, 422. The
title of a pull request is never sent.

An automation belongs to the computer that reported it: computer, team and name
are its key, so two computers that report one name are two automations. The
service cannot read the organization's file. It gives `person`, whom it has
verified for that computer, and beside it `owner`, which only the report claims.
So a page says "reported by", and never "stands in the organization's file".

**What is kept:** the last 50 runs of each automation. With each, the service
keeps the last state of its agent and since when, so that a run stays when its
agent is retired and gone.

An automation is shown with `on: false` when its computer no longer reports it,
when the service has forgotten the computer after its 30 days of silence, or
when the computer's person has left the team. Its runs stay for the team, and
are deleted with it 90 days after the last of them.

## How a run ended

The first that applies:

| `result` | When |
|---|---|
| `failed` | its start failed |
| `done` | its thread is resolved, by its agent or by the automation's owner |
| `stopped` | its thread is resolved as dropped: a normal end |
| `failed`, `lost` | its agent's state is `failed`, or `lost` |
| `needs-you` | a question is open in its thread |
| `stopped` | its agent has stopped, has retired from the team, or is gone from its computer, or was told its next run in the same session, and nothing says that the work was done |
| `running` | else |

Only an open question makes a run `needs-you`, since a person can answer it
where they read it. That its agent waits at a terminal is the agent's own state.
An agent that stopped and was started again makes its run `running` again, with
`ended_at: null`. What the agent or a person has settled is not undone by a session that is lost
afterwards. What is said of a thread holds once a run has one
([mail-and-chat.md](mail-and-chat.md), "The thread of an automation's run").
Until that is built no run reads `done`.

`ended_at` is the service's time of what ended it, the thread's resolve or the
agent's state, its retirement, or the `started_at` of the next run in the same session, and `null` while it is `running` or `needs-you`. While its
computer is silent, a run that had not ended has `result: "running"` with
`machine.offline_since`: nobody knows more.

## What a member reads

`GET /v1/automations`, for the current members of the team:

```json
{"team_id": "product:example.com", "reported": true, "incomplete": false,
 "automations": [{"team": "product:example.com", "name": "nightly-knowledge", "on": true,
   "when": {…}, "soul": "librarian", "soul_description": "…", "harness": "codex", "commit": "…",
   "owner": "did:aw:…", "person": "did:aw:…",
   "machine": {"id": "did:aw:…", "offline_since": null},
   "run_count": 12, "last_run": {…}}]}
```

**`reported`** is `true` when any computer tells this team of its automations,
`false` when those that say anything of it say no, and `null` when none has said
anything: no computer with an agent of the team has reported yet, or only one
that is older. An empty list alone says none of these. **`incomplete`** is `true`
when one computer tells the team and another says no, as while one has not read a
new file yet: the list looks whole and is not.

**A time that was missed.** A computer that was off or asleep at the time does
not start the automation later, and reports nothing of it: there was no run. So
a page can see it, and says it: by `when`, the last time that is past is later
than `last_run.cause.at`. `machine.offline_since` may say why. Or the last
run reads `running`: its agent is still there, also when it has finished its
work and did not retire, and keeps the next from starting. A page says that.

`run_count` is `null` when there were more than the 50 that are kept.

`GET /v1/automations/runs?automation=<name>&machine=<did:aw>`, newest first:

```json
{"runs": [{"id": "…", "result": "failed", "cause": {…},
   "failure": "harness_missing", "started_at": "…", "ended_at": "…",
   "agent": null, "agent_retired": false}]}
```

`agent` is the agent's `agent_id`, `did_key` and alias; `agent_retired` says
that it is no longer in the team.

**What the page's source makes of these facts,** and the service does not give:
the line that says a `cause` or a `failure` in words, how long a run took, the
state of an automation (its newest run's: an open question there is
`needs-you`), and the counts of what stands still.

The team's event stream says `automation.runs_changed` when one of these would
read otherwise, gathered as `agent.states_changed` is. Nobody polls.

## Where the computer reads them

From the framework's record of each automation's runs, when one of its files
changes and once a minute. A run is recorded with who its agent is, since that
agent may retire with its home before the next look; a run from before this
version has no such record and is not reported. They are told to the service of
the automation's team: the one that an agent of the team here has, or had. The
organization's file decides ([Who decides](#who-decides)).

Runs hold no state back: when a service refuses a report with the two lists as
malformed or too large, the computer sends the next one without them, says so in
`aweb wake service status`, and tries them again when they have changed, or after
an hour.

A permanent agent's run that began and ended while the service could not be
reached, more than 15 minutes ago, is not taken any more.

## What stays on the computer

The session, its log, the task's text, paths, and why a start failed. A member
who has that computer opens them there.
