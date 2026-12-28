# The link from a machine to the app's server

Status: round 1, the report.

A person's app runs on one machine, beside a server of its own (the app's
server). The person's agents run on several machines. Each machine runs a small
service, `aweb machine app-link`, that calls the app's server and says which
agents it has and what each one does. Nothing here goes to the hosted service.

## Limits

1. **Outward only.** The machine calls; no port opens on it, and the app's
   server never opens a connection to a machine. What a machine gets, it gets as
   the answer to its own call.
2. **The report is data.** The answer holds one number and nothing that the
   machine carries out. Of a refusal the machine reads the status and a code of
   the table below; it ignores any other code and every other field, and there is
   none for free text.
3. **Names and states only.** The fields below are all of them, and the server
   drops any other. No text of a session or of a task, no path, no secret, no
   private key and no certificate. A new field needs the word of the machines'
   lead first.
4. **An old report is old, not a fault.** A machine that sleeps says nothing.

## The call

`POST /machines/v1/agent-states`, `Content-Type: application/json`. Every
endpoint of the link is under `/machines/`, apart from the browser's `/api`. The
machine sends no `Origin` and follows no redirect.

```json
{"report": "<the exact JSON text below>", "signature": "<by the machine's key>"}
```

```json
{"machine": {"id": "did:aw:…", "did_key": "did:key:…", "domain": "example.com", "name": "laptop"},
 "client": "0.1.12",
 "service_url": "http://127.0.0.1:4292",
 "made_at": "2026-12-27T10:00:00.000Z",
 "whole": true,
 "agents": [{"name": "reviewer-1", "agent": "did:key:…", "soul": "reviewer",
             "state": "working", "model": "claude-opus-5-6", "harness": "claude",
             "started_by": "coordinator-1", "started_at": "2026-12-27T09:30:00.000Z",
             "thread": "2dc48c6e-8030-4aa0-89fc-c6c3913d0f34", "opens_thread": false,
             "top_level_threads": false}]}
```

- **The signature** is Ed25519 by `machine.did_key`, standard base64 without
  padding (86 characters). It covers `aweb.machine-link.agent-states/1`, a
  newline and the exact bytes of the report's text. The prefix is not the one
  of a report to the team's service (`aweb.agent-states/1`), so a report to the
  app counts nowhere else.
- **Each report is whole:** it lists every agent of the machine, also the
  stopped ones. The server keeps the last one as it is. An agent that is not in
  it is not on that machine any more.
- **`service_url`** is the server's address as the machine was given it. A
  server takes only its own addresses, so a report for one is not good at
  another.
- **`machine.id` is the machine.** The server keys a machine by it and never by
  `machine.name`, which is a label for the row: two machines that say the same
  name are two machines.
- **An agent** has `name`, `agent` (the public key that its mail shows), `soul`
  and `state`. The others are `null` when they are not known: `model`,
  `harness`, `started_by` (the agent that started it), `started_at`, `thread`
  (the conversation ID of the thread it works for), `opens_thread` (it opened a
  thread of its own under that one) and `top_level_threads` (it may open a
  thread with the person). An agent with no key yet is left out.
- **Every value is a name, a time, an ID or a yes or no.** The machine sends
  `null` for one that does not have that form, and leaves out an agent whose
  name does not. A name is `[A-Za-z0-9][A-Za-z0-9._-]*`, at most 128
  characters; a model's may also hold `:`, `/`, `@`, `[` and `]`.
- **The agent's team is not in the report.** The server finds it by the agent's
  public key.
- **At most** 1,000 agents and 262,144 bytes. The bytes are reached first: about
  600 agents with every field.
- **One organisation's directory for each machine and server.** A service reports
  the agents of the directory that it runs in. Two of them on one machine, to one
  server, would each replace the list of the other.

`state` is the word of [an agent's state](agent-state.md), the first that
applies:

| `state` | When |
|---|---|
| `needs-you` | it runs, and waits for a person at its terminal |
| `working`, `idle` | its harness says so |
| `null` | it runs, and nothing says whether it works |
| `lost`, `failed`, `stopped` | its session was lost; its start failed; it was stopped or has ended |

## When the machine calls

- When its service starts, and at each change, within a few seconds. Changes
  within 2 seconds go together.
- With no change, before `next_within` is over: the same report with a new
  `made_at`, its sign of life.
- After a call that failed, again after a wait drawn at random below a bound that
  doubles from 2 to 30 seconds. It then sends the newest states, never a queue.
- A service that is stopped sends nothing, also no farewell.

## What the server answers

200 with `{"next_within": 30}`: the longest time in seconds to the next call. The
machine holds it within 5 and 300.

The server checks in this order. A refusal is `{"detail": {"code": "…"}}`:

| Status and `code` | When |
|---|---|
| 413 `too_large` | the body is over 262,144 bytes |
| 400 `malformed` | a field that is needed is missing or has the wrong form, or `whole` is not `true` |
| 401 `signature_invalid` | the signature does not verify under `machine.did_key` |
| 403 `wrong_service` | `service_url` is not an address of this server |
| 422 `clock_wrong` | `made_at` is more than 30 seconds from the server's time |
| 403 `machine_not_yours` | the machine does not answer to the app's person, or this is not its key now |
| 503 `cannot_check` | its registry could not be asked |
| 409 `report_not_newer` | `made_at` is not later than that of the last report taken from this machine |
| 429 `too_soon` | the last report was taken less than one second ago |

The machine tries again after each of them. `clock_wrong` is no fault: a machine
that wakes can have a clock that is off for some seconds.

**Whose machine it is** the server never takes from the report or from the door.
It asks the client, which reads the domain's registry and nothing of this
computer:

```
aweb machine check --id did:aw:… --key did:key:… --domain example.com --json
{"id": "did:aw:…", "domain": "example.com", "outcome": "nearest_human", "human_id": "did:aw:…",
 "identity_valid": true, "kind": "agent", "reason": "verified"}
```

The server takes `identity_valid: true`, `kind: "agent"`, its own person as
`human_id`, and its person's own domain as `domain`: another domain's registry
says what it likes. The command ends with 0 also for a "no", and with 2 when the
registry cannot be read. It says whose agent an ID is, and a machine is one kind
of agent: a permanent agent of the same person passes too, and could then only
show rows to its own person. The answer counts for one hour for that ID and that key,
and for 24 hours while the registry cannot be read. That holds for a report,
which changes only what the app shows. It is never the proof for an act, in
either direction.

**A machine is off** when the server has heard nothing for twice `next_within`
(60 seconds). It is off since its last word. Its agents keep their last state,
which is then what it said last and not what is so now. The next report ends it.

## The service

`aweb machine app-link --app URL [--app URL] [--name NAME]`, run in the
organisation's directory. It stays in the foreground until it is stopped.

- `URL` is a server's origin: https, or http to 127.0.0.1. Each server gets its
  own reports, and one that does not answer holds up no other.
- `NAME` is what the person calls the machine; the host's name when it is not
  given.
- **It ends with 78** when this machine is not set up or the flags are wrong: it
  is not an added machine, the directory is no organisation's, or a flag is
  missing or malformed. Starting it again does not help then
  (`RestartPreventExitStatus=78`). It does not end for a server that does not
  answer, or for a framework that does not run: it tries again.
- It writes to its standard error when a server takes its reports, when one
  begins not to, and why; not at each call. An agent can read that, so it repeats
  nothing that a server wrote but a code of the table above.

It reads the agents from the framework's `status --json --watch --rows`, which
looks every 2 seconds. When that says nothing for 2 minutes because it fails,
each agent's state is `null`.

`scripts/test-machine-link-two-homes.mjs` shows all of it with a built release: two
homes that stand for two machines, and a stand-in for the app's server.

## Left for later

Round 2 gives a machine acts as the answer to its call, under `/machines/` too.
An act then carries a proof of the person's tap that the machine checks itself,
and has its own switch, off by default. Nothing of it is built, and the answer
above has no place for it.
