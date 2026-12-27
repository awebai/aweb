# The state of an agent on another computer

Status: built in the service and in the computer's background service; not yet
released. Nothing is sent unless the organization says so ("Who decides whether
anything is sent", below).

A person sees in the browser whether an agent of their team works, is idle,
has stopped or needs somebody, also when it runs on another computer. Only
that computer knows. Its background service tells the team's service, and the
service gives it to the team's members.

A state is for display. It admits, wakes and removes nobody, it is no act of
the agent, and it never makes a thread "needs you": that comes from verified
mail alone.

## Who decides whether anything is sent

The organization, in its `aweb-org.yaml`:

```yaml
rules:
  report-agents: true
```

- **What leaves the computer:** which agents of the organization's teams run on
  it, by their keys, whether each works, is idle, waits, has stopped or was
  lost, and when that changed. Nothing that an agent reads or writes, and no
  names of files. The organization's automations and their runs have a line of
  their own, `report-automations`
  ([automation-runs.md](automation-runs.md#who-decides)): a yes covers what its
  line named when it was given.
- **To whom:** the service of the agent's team, which shows it to the team's
  members. To nobody else.
- **How often:** within seconds when something changes, and every few minutes
  that the computer is there.
- **On and off:** `true` turns it on. `false`, or no such line, is off: then
  nothing is sent, not even an empty report. The file that `aweb org create`
  writes says `true`, with a comment that says this.

It is the file that the organization applied that counts, at the commit that its
signed record names, and never the one that lies in a directory. Each computer
reads it for itself, every 5 minutes. A computer with agents of two organizations
reports those of the one that says yes.

**An organization that never applied a file** has nobody to say yes in it, so the
computer's own choice counts: `aweb machine add --report-agents`, or later
`aweb machine report-agents on` and `off`. A person at the terminal says yes to
either, whoever signs for the computer; with nobody there it is added without
reports. `off` anybody may say. A computer that a service rents out has the yes of
the page that rented it, at its first add alone. A computer that is added, or that
moves to another person (`aweb machine re-parent`), has the choice that this
command got, and nothing of an earlier one. Without a yes nothing is sent. A
file that is applied later decides from then on, also by its silence. A computer
that was added before this version reports nothing until it is told to.

**What is not known is no.** That is so when the registry does not answer or knows
no organization of that domain, when the file's commit is not on this computer
and cannot be fetched, or when a file was applied that is in no commit. So a
computer whose organization's directory is no clone of its repository does not
report, as that of somebody who joined with `aweb team join`. What only a person
can change is asked for again after an hour. An answer that was read counts for an hour
while the registry does not answer. When the registry names a newer file that
this computer cannot read, the older one's answer ends at once.

**Turning it off** in the file holds once the change is committed and applied.
`aweb org plan` and `aweb org apply` name it, and `apply` refuses a file that is not
committed.

**When it is turned off,** the service gets one last report with `whole: true`,
which holds none of that organization's agents, so it drops what it kept of them.
If the service does not take it, the computer tries for a day, and then sends
nothing more. If the background service was not running when the switch changed,
no last report is sent, and the service holds the computer for silent after 10
minutes.

A client older than 0.1.11 refuses a file with this line, as every word that it
does not know. Update each computer that reads the file before you add it.

## The computer's report

`POST /v1/machines/agent-states`, one for the whole computer, to each service
that its agents use:

```json
{"report": "<the exact JSON text below>", "signature": "<by the computer's key>"}
```

```json
{"machine": {"id": "did:aw:…", "did_key": "did:key:…", "domain": "example.com"},
 "service_url": "https://…", "made_at": "2026-12-25T10:00:00.000Z",
 "whole": false,
 "agents": [{"agent": "did:key:…", "state": "working"},
            {"grant": "<grant ID>", "state": "needs-you"},
            {"agent": "did:key:…", "state": null}]}
```

- The signature covers `aweb.agent-states/1`, a newline and the report's text.
- `agents` holds only what changed since the last report that was taken.
  Changes within 5 seconds go together, the newest of each agent.
- With no change for the time that the service named, the computer sends the
  same report with `agents` empty: its sign of life.
- `whole: true` lists every agent of the computer. What this computer said of
  any other is dropped. It is sent when its background service starts, and
  when the service asks for it.
- `agent` is the key of an agent that the computer started. `grant` is a
  permanent agent's run ("A permanent agent", below).
- At most 1,000 agents and 262,144 bytes.

The service answers:

```json
{"next_within": 300, "send_whole": false, "not_taken": [{"agent": "did:key:…", "code": "agent_not_found"}]}
```

`next_within` is in seconds and is the service's to set. `send_whole` is true
when the service keeps nothing of this computer. An agent in `not_taken` does
not spoil the others; the computer says it again with its next report, since an
agent may be reported before it has connected.

After a call that failed, the computer waits as for its owner's acts
([machine-act.md](machine-act.md), "The wire to the service"): a time drawn at
random below a bound that doubles from 5 seconds to 5 minutes. It then sends
the newest states, never a queue of old ones.

## The states

The first that applies:

| `state` | When |
|---|---|
| `needs-you` | the agent waits for a person at its terminal, or somebody has to look at it |
| `lost`, `failed`, `stopped` | its session was lost; its start failed; it was stopped or has ended |
| `working`, `idle` | its harness says so |
| `null` | it runs, and nothing says whether it works: Codex, and a turn too old to be believed |

`null` is said, and never replaced by `idle`.

## Where the computer reads them

The framework says what each agent does. Asking it starts a program that looks
at every agent, so the background service (`aweb wake service`) looks every 2
seconds whether a file has changed that changes with a state, and asks only
then: at most once in 5 seconds, and once a minute anyway, for a session that
died and left no file. No message waits for this.

It reports the agents of the organization's directory that the computer runs
its owner's acts in, and of every other one where it wakes an agent. When the
framework cannot be asked for 2 minutes, the states are reported as `null`.

## What the service takes

In this order, so that a report costs nothing before it has earned it:

1. The body is within its bounds, the signature verifies under
   `machine.did_key`, and `service_url` is the service's own. Nothing is read
   or asked before that.
2. `made_at` is within 30 seconds of the service's time; else 422
   `clock_wrong` with `service_time`, and `aweb wake service status` on that
   computer says that its clock is wrong. It is later than that of the last report taken from
   this computer, else 409 `report_not_newer`: no report counts twice, and no
   older one after a newer.
3. At least 5 seconds have passed since the last report taken from this
   computer; else 429.
4. The service knows this computer: it keeps a row of it, or at least one agent
   of the report is this computer's, by 6. Else 404 `machine_unknown`; no
   registry is asked and nothing is kept. A computer whose agents have not
   connected yet sends again.
5. The domain is the one that this service knows for the computer, from its
   agents' chains or its last report; else 403 `machine_invalid`, and no
   registry is asked. The computer's ID is valid at its registry, with this
   key, and answers to a person. The service asks the registry when its last answer for this computer
   is more than an hour old, or names another key.
6. For each `agent`: a current member whose verified ID chain names
   this computer as its parent, as the service recorded when the agent last
   connected.
   Else `agent_not_found` or `not_this_computers`.
   For a run whose team's registry does not answer now it is `team_not_read`:
   what was kept of that run stays, and the others are taken.

The service keeps one row for each computer and one for each agent's state.
`state_at` is the service's time when it took a state that differs from the
one it kept; a sign of life or the same state again does not move it, and
writes nothing for the agent.

### A permanent agent

It answers to a person and not to a computer, so two have to agree. Its run
says once, under its own grant, `PUT /v1/agents/me/machine` with
`{"machine": "did:aw:…"}`; that computer then reports with `grant`. The
computer's person is an active member of the agent's team. For 15 minutes
after the grant's end the computer may still say how the run ended.

The run's word needs a live grant, of any scope; the agent's root key without
a grant is refused. The same computer said again is taken; a second one under
the same grant is refused with 409 `machine_already_named`. A renewed grant
says it anew.

Of two runs at once, `live` shows the one whose grant was issued last among
those that live; if none lives, the one that ended last. That holds also when
that run has said nothing yet. A run that has not named its computer does not
count. What a run did while it lived is no state of one that ended: 15 minutes
after the end only `lost`, `failed` and `stopped` are still shown.

## A computer that is gone

The service holds a computer for silent when it has heard nothing for twice
`next_within`: 10 minutes. From then on each of its agents reads `unknown`,
with the time of the last word from the computer. "Stopped" is not said, since
nobody knows it. This is decided when the state is read, so nothing has to
run for it.

When the computer speaks again, a sign of life is enough: the states that it
did not change since are true again, with their old `state_at`. What the
service keeps of a computer that has been silent for 30 days is deleted.

## What a member reads

Each agent in `GET /v1/agents`, `/v1/agents/by-alias/{alias}` and
`/v1/agents/by-did/{did}` has `live`, for the current members of its team:

```json
{"state": "working", "state_read": true, "state_at": "2026-12-25T10:00:03Z",
 "machine": {"id": "did:aw:…", "offline_since": null}}
```

| Case | `state` | `state_read` | `state_at` | `machine` |
|---|---|---|---|---|
| reported | the state | `true` | its time | `offline_since: null` |
| nothing can tell (`null` reported) | `unknown` | `false` | its time | `offline_since: null` |
| the computer is silent | `unknown` | `true` | `null` | `offline_since`: its last word |
| no computer ever reported it | `unknown` | `false` | `null` | `null` |

`state_read: false` means that nobody can read the state, and a page shows
none. `unknown` with `state_read: true` means that the computer has not been
heard from, and a page may say so.

For a silent computer `last_known` is `{"state": "working", "state_at": "…"}`,
what it said last, so that a page can say "working until 10:02, silent since
10:05". The field is absent in every other case, and where the last word was
`null`.
It is never the agent's state now.

`status`, `online` and `last_seen` stay as they are: they say whether the
agent is connected, not what it does.

### When to read again

Nobody polls. The team's event stream that a page holds open,
`GET /v1/teams/{team_id}/events/stream`, says

```json
{"type": "agent.states_changed", "team_id": "…", "timestamp": "…"}
```

when something changed in the states of the team's agents. It names no agent
and no state; the page reads the list once. Changes within 5 seconds are one
event on a stream. A stream also says it when a time drawn at random between 4
and 6 minutes has passed without one, since no report tells that a computer has
gone silent. A stream ends when the token that opened it expires, and the page
opens it again with a new one. After a stream was away the page reads once,
after a random wait of up to 5 seconds, so that a restart of the service does
not make every open page read together. Nothing is stored for an event.

What stays on the computer: the session, its log, the terminal's text, paths
and error texts.

Not in this version: an agent that is in no team of the service, and the runs
of automations.
