---
title: "Terminal wake broker"
description: "Host daemon that supervises channel-core terminal delivery for OATS-launched sessions."
weight: 59
---

# Terminal wake broker

## Current contract

`aw wake` is a host daemon for OATS-launched terminal sessions. Go owns the
host lifecycle surface: registration, deregistration, status, stream admission,
process supervision, pause/resume and the OATS `session inspect|input` transport.
A long-lived channel-core child owns delivery: immediate exact fetch,
local decrypt/trust, formatting, terminal input, durable delivered IDs, mail
acknowledgement and chat read marking.

The daemon also sends presence heartbeats at start and every five minutes for
each registration's explicit receive identities, followed by its presence
identities. Each beat first performs a fresh
`session inspect` of that registration's home. Only `present:true` permits the
heartbeats; an absent result or inspect error skips that tick. No cached
inspection establishes liveness. Deregistration and daemon shutdown cancel the
timer and any in-flight inspect or heartbeat. The existing identity-home/team
credential selection supplies root, team or session-grant authentication to
`POST /v1/agents/heartbeat`.

Registrations may add `presence_identities` alongside `receive_identities` for
joined identities whose messages are polled by the host:

```json
"presence_identities": [
  {"identity_home": "/absolute/canonical/identity-home", "team_id": "team:example.com"}
]
```

These entries are heartbeat targets only. They create no stream, child binding,
event subscription, delivery or acknowledgement. In particular, an empty
`event_classes` on a native receive binding defaults to mail and chat; it must
not represent a presence-only identity. Each presence home must already be a
canonical, readable directory. A nonempty explicit team or the home's effective
team is required and pinned on registration. A home cannot repeat the primary
identity home or any receive home, even for another team; duplicate presence
(home, team) pairs are refused. Distinct teams at one presence home are allowed.
Native-channel and native-pi registrations can contain presence identities with
no receive identities. `aw wake status` lists presence targets separately from
receive bindings, including when the daemon is down. The complete registration
JSON is accepted through `aw wake register --registration-json`.

The Claude channel and pi extension use the same heartbeat endpoint immediately
at start and every five minutes during their running sessions, including
external-delivery mode. Their
shutdown signal stops the timer and cancels an in-flight request. Ordinary CLI
calls and the event stream itself do not refresh presence. Operators must
upgrade and restart these runtimes before enabling stale-claim takeover on the
server.

The boundary is intentionally the same one documented in
[channel-core-terminal-adapter.md](channel-core-terminal-adapter.md):

- **Go never fetches, decrypts, formats message bodies, marks delivery, or marks
  mail/chat read.** It starts and supervises channel-core and reports lifecycle
  and readiness status.
- **Channel-core presents content.** For mail/chat wake and steer events it immediately fetches the exact unread item(s), decrypts/verifies,
  formats the awakening and calls the terminal adapter. The terminal adapter
  inspects first, defers known-working mail, calls OATS `input(home, text)`
  when permitted, and resolves after OATS reports `submitted:true`.
- **Terminal submission is the read point.** After OATS reports submission,
  channel-core writes its durable delivery mark and marks mail/chat read where
  the identity's capabilities permit. Today this means tmux accepted paste and
  Enter, not that a harness queue or intended turn accepted the message. The
  at-least-once contract remains; this receipt proves neither model consumption
  nor completion of the requested task. The `blocked` guard does not change it.
- **Read-only mail grants are capability-limited.** A grant with `mail.read` but
  not `mail.send` can fetch and present mail and can record the local
  `DeliveryStore` mark after accepted input, but it cannot call the server mail
  ack route. The server row remains unread for a holder with ack authority.
  Chat read grants continue to use the chat read endpoint.

There is no `/v1/events/actionable` endpoint and no Go-side read/ack logic.

## Registration, streams and state

A registration is one instance home plus one or more receive bindings. A receive
binding is the resolved `(identity_home, team_id)` pair. Go admits at most one
registration for an effective binding; duplicate stores written by older clients
are served deterministically with the earliest registration admitted and later
ones reported as conflicts. Normalized bindings are retained in memory until a
successful registration update replaces them. Event routing never re-resolves a
binding from mutable team files; a transient filesystem failure during refresh
keeps the last accepted binding usable.

Each identity's stream follows the [event stream client
policy](event-stream-client-policy.md): no answer stops a stream for the life
of the daemon. A transient failure (a failure to open, an early end, 75 seconds
of silence, any 5xx, and 408, 409, 425 or 429) is retried on a delay of 1 second
doubling to 15 seconds with jitter, after `Retry-After` when the answer carries
one. A refusal (any other 4xx on open, or a grant terminal event on an open
stream) quarantines that one stream: it is retried on a delay of 1 minute
doubling to 15 minutes, the identity home is read again before each attempt
and the stream is signed for the
[mount of the stored server URL that answers](configuration.md#server-url-and-api-mount),
and the daemon and every other stream keep running. Each connection closes
itself between 3 minutes 30 seconds and 4 minutes after it opens and is
reopened at once.

What is the broker's own:

- `aw wake status` shows each stream's `phase`: `streaming`, `retrying` or
  `refused` (`starting` before the first attempt ends, `stopped` once nothing
  needs the stream, `over-bound` past `max_streams`). A stream that is retrying
  or refused carries `cause` (the HTTP status, the terminal event's name, or
  `silence`) and `next_attempt_at`. Each receive identity of a registration
  repeats them as `stream_phase`, `stream_cause` and `stream_next_attempt_at`.
- A refused identity is never shown as admitted: `admitted` on the stream, and
  `stream_admitted` on the receive identity and on the registration, are false
  while its stream is refused, as they are past the stream bound.
- A registration (`aw wake register`, including a repeated one for a home that
  is already registered) is the explicit request for the stream: a quarantined
  stream is retried at once and, if refused again, continues from the 1-minute
  delay. The daemon's periodic re-read of `registry.d` is not a request and
  leaves a quarantined stream on its delay.
- The daemon log records a quarantine when it starts and when it ends, not
  each refused attempt in between.

Child restart jitter shifts below its configured maximum near the cap, keeping
both the bound and jitter.

`~/.config/aw/wake/` contains only Go-owned lifecycle/status state:

- `registry.d/<sha256-home>.json` — durable registrations;
- `instances.d/<sha256-home>.json` — pause/inactive lifecycle, first live
  observation, readiness/error/status metadata and child admission evictions;
- `status.json`;
- `daemon.lock` and `daemon.lock.pid` — the one-daemon-per-host lock, an
  exclusive OS lock on the file that the kernel drops when the broker exits,
  however it exits, and the holder's pid, which is recorded for display and
  never decides whether the lock is held. A `lock/` directory in the state
  directory is not read and can be deleted;
- `control.sock` when the socket path fits the 100-byte portable limit.

Periodic `status.json` snapshots continue to advance `updated_at`, including
when the broker is idle. Each status writer reuses its own temporary filename
to avoid accumulating filesystem name-cache metadata on every refresh. Writes
still create the temporary file exclusively with mode 0600, sync it, and rename
it atomically; readers see a complete snapshot. An unexpected file or symlink
at that temporary name is refused without altering it or the previous snapshot.
Registration and instance-state writes retain their existing persistence path.

Long control socket paths use a stable hash of the canonical socket path in
an owner-only per-user runtime directory, shared with custody:
`/private/tmp/aw-custody-<uid>` on macOS and `/tmp/aw-custody-<uid>` on other
Unix systems. The shortened directory must be owner-only and cannot itself be
a symlink. Wake state paths allow symlinked ancestors, including HOME or
`~/.config`. The current user must own the state directory. Existing shared
permissions warn with repair advice and remain usable. For either locator, the
socket must be an actual owner-only Unix socket. A refused path reports a wake
control error before listen or dial. The broker creates the socket with mode
0600. `--state-dir` and `AW_WAKE_STATE_DIR` select durable state and the input to
the socket locator.

`aw wake run` binds its control socket before reporting “listening”. A bind or
permission failure exits immediately with an error and releases the daemon
lock. Transient accept errors are logged and retried with backoff from 5 ms up
to 1 second; a closed control listener stops the broker. Restart the
broker after upgrading to use the new locator; status and control commands
compute the same path.

Legacy `pending` hint queues from the retired hint-only broker are accepted on
load only so older stores do not break startup; they are counted as evicted and
dropped. They are not replayed, composed or injected. Channel-core's delivered-ID
store is separate delivery state. It dedupes accepted presentations; it is not a
proof that the agent completed the work.

## Immediate presentation and safety

Mail defers while the existing OATS inspection reports a known working state
(`working`, `busy` or `running`). Each attempt re-fetches unread content and
inspects again before input; refusal sends no text or Enter and creates no
local delivery mark or server acknowledgement. When inspection later permits
input, stream recovery can present the message. Chat, including
waiting-sender steer, still delivers while working.

Unknown readiness retains its released behavior and delivers. Some terminal
backends cannot identify an idle prompt; refusing unknown would strand those
receivers. Submission in that state remains a known transport limitation: it
cannot establish that the agent consumed the text. Legacy `--coalesce` and
`--rate-limit` options remain accepted but ignored.

The serialized terminal adapter inspects readiness and safety before input. A raw
shell, `blocked` modal, stopped/not-launched harness, `present:false`, or failed inspect refuses
input and leaves the message unread for bounded retry and stream recovery.
Each lane makes at most four attempts (initial, then after 100, 250 and 500 ms).
Exhausted mail/chat presentation requests one coalesced stream re-open after
five seconds. Stopped/not-launched observations mark the instance inactive only
after the child has observed `present:true`; a prelaunch home stays pending and retries
through stream recovery without needing re-registration.

A quiet prelaunch registration also observes startup until that runner first
sees process presence. Registration completes before the process exists; this
observation does not delay the ready handshake, submit terminal input, or need
a mail/chat event. It stops at the first presence observation or generation
shutdown. There is no ongoing inspection loop after startup, and an old healthy
observation remains advisory rather than a readiness failure.

The `blocked` refusal prevents wake text and Enter from answering a modal such
as a permission prompt or AskUserQuestion. It relies on inspection identifying
the modal; `unknown` goes on to the input, and protecting a modal then is the session/harness transport's job.
`aweb`'s transport does: its `session input` types nothing unless the agent waits for a message
([Input](../framework/docs/desktop-cli-api.md#input)), and the message stays unread for the retries below.
A submitted-input receipt is not evidence of
model consumption.

Persistent refusal backs off the coalesced stream re-open: five
seconds, ten seconds, twenty seconds, doubling to a five-minute cap. Requests
within one pending window coalesce without advancing that backoff. Accepted
terminal input resets the receiving stream's window; resume resets it and
re-opens immediately. Transport reconnects retain the refusal backoff. A newly
launched terminal recovers on the next replay or snapshot; no re-registration is
required, though a long-refused home can wait for its current backoff window.

Full sanitized content includes sender/trust metadata and a recovery footer for
multiple receiving identities; no ID-only notice substitutes for mail/chat.

Pause is durable operator control, independent of readiness. While paused,
channel-core rejects input; after applying resume it immediately requests a
stream re-open to recover pending delivery.
There is no held-text readiness queue or timer.

## Messages that are not shown

A mail, chat message or room post whose sender is not confirmed, or that
cannot be opened, is set aside and holds no other. Its event is `applied` once
the worker has recorded it beside the delivered IDs; nothing is marked read,
and the sender is told nothing.

It is tried again beside the queue, and presented like any other when it comes
out. A sender who cannot be checked now is tried after 10 seconds, and then
less often, down to every 10 minutes; one who is contradicted, and a text that
cannot be opened, after half an hour, down to every 6 hours. A round asks one
question for each sender, for at most 16 senders and about 10 seconds, whoever
waited longest first. The record holds at most 100 messages of one sender and
about 1000 in all. What a sender has beyond that is found in the unread mail
and in the chat's unread messages, once they can be checked. Posts beyond
these bounds, and the messages of more than 1000 senders, are only unread at
the service, and the line says that there are more. A mail or chat message
that the agent reads itself is not presented again; of a room post the service
does not say so. The record keeps a message for 30 days after its last try.

The terminal gets one line for all of them: how many wait whose sender cannot
be checked now, how many are refused, and the command that lists them. Nothing
in it comes from a message, no name, subject or text. It comes again only when
messages wait anew after there were none, and at most once an hour.

Setting room posts aside is tested in channel-core only. It has not run with a
broker and a server that has rooms.

## Reconnect and crash windows

The native `aweb wake` broker uses [cursor mode](receiving-events.md#raw-event-stream)
when the worker advertises application receipt version 1 in its ready status.
Each event that requires application has a ticket on that worker's pipe.
The worker returns the version, ticket, binding and `applied` or `failed`
result after dispatch settles. The broker accepts each receipt once from
that worker and binding. It saves the opaque cursor in an owner-only file
under the broker state directory, scoped to the receiving identity, team
and service.

A checkpoint covers its entire stream prefix, including snapshot frames
before a reset. A delivery in another lane can finish earlier, but its
receipt cannot advance beyond an unfinished or evicted event. The cursor
file is atomically replaced after application. The broker resumes from the
last saved position when a worker exits or delivery fails. Durable delivered
IDs suppress repeated presentation on replay. A crash after terminal input
and before a durable delivery mark can still cause repeat presentation.
Control signals keep their at-most-once semantics. The broker counts a
control when it hands it on, and the service does not replay consumed
controls. Live drafts carry no checkpoint.

The released `aw wake` and an `aweb wake` worker without the receipt version
use the stream's unread mail and pending chat snapshot at reconnect. An
ordinary reconnect on that lane can re-offer an unread item. Successful
read marking removes it from the unread snapshot.

Presentation records terminal input acceptance. Work completion still
requires recovery from the agent's durable task state after a crash or
compaction.

## Recovery after uncertain crash or compaction

Unread checks still find newly waiting messages:

```bash
aw mail inbox
aw chat pending
```

Empty unread/pending results do **not** prove that previously presented work was
completed. Read means presented. To recover safely:

1. If a mail `message_id` is known, read that exact durable message:

   ```bash
   aw mail show --message-id <id> --json
   ```

2. If exact mail IDs are unknown, page the read-inclusive inbox until the
   uncertain interval is covered:

   ```bash
   aw mail inbox --show-all --json
   aw mail inbox --show-all --json --cursor <next_cursor>
   ```

3. `aw mail show --conversation-id <conversation-id>` is an oldest-first bounded
   conversation view. It is useful when that window is sufficient, but it is not
   an unbounded recent recovery query.
4. For chat, prefer exact session recovery:

   ```bash
   aw chat history --session-id <session-id> --json
   aw chat history --session-id <session-id> --message-id <message-id> --json
   ```

   Without an exact message ID, history is bounded (default 1000), includes read
   and unread messages, and does not establish completeness beyond its limit.
5. Reconcile recovered messages with durable task state, `STATE.md`, commits,
   command logs and side-effect receipts before retrying actions. Avoid blindly
   repeating mutations.

## Commands

`aw wake register` is called by the OATS spawn hook. It refuses registrations
without `--delivery session` / `AWEB_DELIVERY=session`, because a live native
channel and the terminal broker are two presentation surfaces on one identity.
The command writes durably through the running daemon or directly to the state
directory when the daemon is down. With the daemon running, an identical active
registration keeps its child and liveness state. A fresh registration discards
any orphaned lifecycle state. An inactive home reactivates;
a changed binding also restarts the child and resets liveness while preserving
pause. Per-instance persistence serializes snapshot and write so an older write
cannot overwrite a newer pause.

`aw wake deregister` is called by the retire hook after quiescence. It is
idempotent. The daemon stops the retired runner before deleting the registration
and instance state, so runner shutdown cannot recreate deleted state. An unknown
home exits 0 with a note because the hook may run twice.

### Observed managed-receiver withdrawal

Ordinary deregistration keeps its offline/idempotent behavior. Its successful
exit, registry-file removal, and status absence are **not** a managed-stop
completion receipt. File fallback is permitted only while holding the daemon
lock, excluding a live daemon or a concurrent start. A broker restart holds the
lock with no answering socket, from taking the lock until it listens and from
closing its socket until its channel-core children stop (up to 7 s). So
`register`, `deregister`, `pause` and `resume` wait up to 15 s when the socket
is down with the lock held, or an exchange breaks or times out. They retry
until the daemon answers or the lock frees, and never change state files under
a held lock. A daemon that holds the lock and does not answer for the whole 15 s
is wedged: the command refuses, naming its pid, so it can be stopped and
restarted with `aw wake run`.

For an explicitly authorized withdrawal requiring that proof, the additive
strict mode is:

```sh
aw wake deregister --home /absolute/receiver --state-dir /authorized/broker-state \
  --require-managed-stop --expect-registration receiver.json --json
```

Obtain `receiver.json` from the selected row's complete `managed_receiver`
object in `aw wake status --state-dir /authorized/broker-state --json`.
For example, after saving that output as `status.json`:

```sh
jq -e --arg home /absolute/receiver \
  '[.instances[] | select(.home == $home and .registration_pending != true) | .managed_receiver | select(. != null)] | if length == 1 then .[0] else error("no unique eligible managed receiver") end' \
  status.json > receiver.json
```

Use the already established target broker scope; a default path is not evidence
of which daemon owns a receiver. This object comes from the live daemon's
accepted in-memory registration, including every receive binding, its original
registration clock, generation, and an ephemeral `owner_id`. It is omitted by
file-fallback status, older daemons, pending registration updates, and owners
without a captured child. `registration_pending` is an additive live-status
field. Other status fields remain compatible. A cached/exported object is an
expectation, not a lease: strict admission compares the full normalized snapshot
and current stored registration before invalidating, stopping, or deleting
anything. Pending changes, another owner (including daemon replacement), and a
changed generation or complete registration are refused.

A paused child remains eligible; pause is preserved until withdrawal. An
inactive signal may already have joined and cleared the child, which is **not**
eligible. The strict operation does not invent historical completion from that
absence, nor from a file-only registration, prior crash, or missing owner. A
plan needing this receipt must withdraw the eligible managed receiver before
stopping its harness; it must not resume or create a child to manufacture proof.

The new control operation is distinct (`deregister-managed`); an old daemon
rejects it without taking the ordinary deregistration path. Both the CLI and
actual owning daemon must support it. Installing a new CLI does not upgrade the
owner, and a replacement daemon cannot certify its predecessor's join. This
interface supplies no daemon adoption or global-restart procedure.

A positive JSON receipt has `version: 1`, `scope: "captured-managed-worker"`,
`receiver` equal to the invocation's complete expectation, `managed_joined:
true`, a nonzero `completed_at`, and `accepted_input_disposition:
"not_certified"`. The client validates these fields before successful exit.
The daemon has joined the captured supervisor (including its pipe readers) and
observed absence of the process groups it recorded for that child's executions.
Observation uses only those owned group IDs, without host-wide discovery or
additional signals. Unsupported observation, permission error, or a group
remaining present is non-complete. PID/group reuse may conservatively prevent
confirmation; it does not authorize killing a different process. Escaped process
groups and historical owners are outside this proof.

The strict client bounds dial plus exchange to 15 seconds. Server admission
waits within its 15-second request context; the existing shutdown has a
five-second graceful period plus reader cleanup. After join, owned-group
confirmation gets at most five seconds and never exceeds the remaining server
context. Once stop begins, serialization stays held until actual join, even if
the context or transport expires: 15 seconds is **not** a promise that all daemon
work has finished. Timeout, lost/truncated response, or an invalid receipt is
unconfirmed even if the daemon later finishes. Strict mode never performs local
file fallback. A failed operation may have stopped the worker/deleted state;
there is no durable completion journal, so retry cannot manufacture success
from a now-absent owner. Existing ordinary control deadlines are unchanged.

This receipt concerns the captured managed worker, not permission for successor
admission, native receivers, an exclusive future lease, or all orphan processes.
A later authorized registration can create new ownership. Stopping future
managed presentation cannot retract already accepted input, certify command
execution/model consumption, or guarantee all delivery marks persisted. The
operator must separately reconcile durable message/task IDs through withdrawal
and obtain successor acceptance of the bounded remaining work. Do not replay
completed effects merely because a stop receipt is absent.

`aw wake pause|resume` updates durable pause state. Pause suppresses terminal
presentation before fetch; it does not stop the stream or itself mark anything
read.

`aw wake status` reports the running daemon's lifecycle, readiness and delivery
status. The daemon reports its own build in `daemon_version` and `daemon_commit`;
a CLI must not substitute its own version for an older daemon that does not
report these fields. Per-instance `channel_core.last_error` and
`channel_core.binding_errors` expose delivery refusals and input errors;
`readiness_state` and `readiness_error` expose inspection results. A lane that
exhausts its four attempts leaves mail unread and the error visible while
coalesced stream recovery backs off. Cursor receipts are internal to the broker.

For a current unread-mail count without acknowledging messages, use the
selected identity's read-only command:

```bash
aw mail inbox --count-only --json
aw --identity-home /absolute/joined-identity mail inbox --count-only --json
```

It returns `{"unread_count": N}` by walking existing unread inbox pages, without
decrypting, displaying, logging or acknowledging their messages. A failed page
returns an error instead of a partial count. Concurrent mail changes can affect
this paginated observation; it is not an atomic snapshot. `--count-only` cannot
be combined with `--show-all`, `--limit` or `--cursor`. Older servers need no
new endpoint. Stream status counts remain observations from the last event,
not a replacement for this current query.

## Runtime prerequisite

`aw wake` runs the bundled channel-core child with the system `node` executable
found on the daemon's `PATH`; Node is not embedded in the `aw` binary. Current
terminal wake delivery evidence is Node 22 in the Linux candidate gate and Node
26.8.2 on the macOS host. Use a tested Node runtime available to the daemon
rather than assuming the `aw` binary carries one.

A service unit must set a `PATH` that contains both `aw` and `node` as seen by
the service user. On macOS/Homebrew, replace the example with the real `aw` path
and include the Node directory, commonly `/opt/homebrew/bin` on Apple Silicon or
`/usr/local/bin` on Intel/Homebrew. On Linux/systemd, replace the example with
the real `aw` path and include the directory printed by `command -v node` for
that user. After installation, `aw wake status` should show
`channel_core node=<path>` for active registered homes. `system Node executable
not found` means the service `PATH` is wrong.

## Service units

Example **launchd** user agent:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>            <string>ai.aweb.wake</string>
  <key>ProgramArguments</key> <array><string>/usr/local/bin/aw</string><string>wake</string><string>run</string></array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
  </dict>
  <key>RunAtLoad</key>        <true/>
  <key>KeepAlive</key>        <true/>
  <key>StandardOutPath</key>  <string>/tmp/aweb-wake.log</string>
  <key>StandardErrorPath</key><string>/tmp/aweb-wake.log</string>
</dict>
</plist>
```

Example **systemd user unit**:

```ini
[Unit]
Description=aweb terminal wake broker
After=default.target

[Service]
Type=simple
ExecStart=/usr/local/bin/aw wake run
Environment=PATH=/usr/local/bin:/usr/bin:/bin
Environment=LC_ALL=en_US.UTF-8
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
```

The `ExecStart` and `PATH` values above are placeholders: replace them with the
actual locations of `aw` and `node` for the service user.

Restarting the daemon is safe for registered instances, but it is not a promise
of lossless replay for already accepted presentations; use the recovery guidance
above after uncertain crashes.

## Upgrading aw under running services

The units above run the `aw` that npm installed. `npm install -g @awebai/aw`
replaces that package in place: while it runs, the path a unit starts can be the
JavaScript launcher without its platform binary ("Could not find the aw binary
for ..."). A unit restarted during that window crash-loops or comes up on a
half-installed binary. So stop every unit that runs `aw` (the wake broker and
each resident's `aw custody serve`) before the install, verify the installed
binary, then start them. Run every step as the service user. Run the commands for
each unit, from the unit's own definition.

**0. Before stopping anything, check that this host's platform binary exists.**
The registry can list a version before its platform packages are published. An
install in that window gets the launcher without its binary, so check first:

```bash
VERSION=1.36.36
PLATFORM=$(node -p 'process.platform + "-" + process.arch')   # e.g. darwin-arm64, linux-x64
curl -s -o /dev/null -w '%{http_code}\n' \
  "https://registry.npmjs.org/@awebai/aw-$PLATFORM/-/aw-$PLATFORM-$VERSION.tgz"
```

It must print `200`. Otherwise do not start the upgrade; the services keep
running the current version.

**1. Find the `aw` path and the npm prefix the units use, and record the
version they run now.**

```bash
# launchd (macOS)
UNIT_PLIST=~/Library/LaunchAgents/ai.aweb.wake.plist
AW=$(plutil -extract ProgramArguments.0 raw "$UNIT_PLIST")

# systemd (Linux user unit; for a system unit drop --user and use sudo)
UNIT=aweb-wake.service
AW=$(systemctl --user show -p ExecStart --value "$UNIT" | sed -n 's/.*path=\([^ ;]*\).*/\1/p')

PREFIX=$(dirname "$(dirname "$AW")")
npm prefix -g    # must print $PREFIX; otherwise add --prefix "$PREFIX" in steps 3 and 4
PREVIOUS=$("$AW" version | head -1 | cut -d' ' -f2)   # the rollback version
```

List the units with `launchctl list | grep ai.aweb` or
`systemctl --user list-units 'aweb*'`.

**2. Stop the units.** A launchd `KeepAlive` agent restarts after a kill, so
unload it. A systemd `Restart=always` unit stays down after an explicit stop.

```bash
# launchd
launchctl bootout "gui/$(id -u)/ai.aweb.wake"
launchctl print "gui/$(id -u)/ai.aweb.wake"   # must fail: not loaded

# systemd
systemctl --user stop "$UNIT"
systemctl --user is-active "$UNIT"           # must print inactive
```

**3. Install the exact version.** `--prefer-online` makes npm ask the registry
again instead of reusing a cached "not found" for the platform package.

```bash
npm install -g --prefer-online "@awebai/aw@$VERSION"   # add --prefix "$PREFIX" if step 1 said so
```

**4. Verify the binary at the units' path before starting anything.** The
expected commit is the one npm records for the version.

```bash
"$AW" version                                # first line: aw $VERSION
npm view "@awebai/aw@$VERSION" gitHead       # must equal the commit line above
file -L "$AW"                                # must be Mach-O (macOS) or ELF (Linux), not a script
```

If any check fails, roll back before starting anything: install the version
recorded in step 1 and verify it the same way.

```bash
npm install -g --prefer-online "@awebai/aw@$PREVIOUS"
"$AW" version                                # first line: aw $PREVIOUS
npm view "@awebai/aw@$PREVIOUS" gitHead      # must equal the commit line above
file -L "$AW"                                # Mach-O or ELF
```

Then start the units (step 5) on the previous version and report the failed
check.

**5. Start the units.**

```bash
# launchd
launchctl bootstrap "gui/$(id -u)" "$UNIT_PLIST"
launchctl print "gui/$(id -u)/ai.aweb.wake" | grep 'state ='   # state = running

# systemd
systemctl --user start "$UNIT"
systemctl --user is-active "$UNIT"                             # active
```

**6. Check that the services are ready.** The wake broker reports its own build:

```bash
aw wake status | head -1    # wake broker: running (pid N, aw $VERSION @ <commit>)
```

For each resident custody service, from any directory, with the identity home
from the unit's arguments:

```bash
aw --identity-home <resident .aw> custody status
```

Ready means `"status": "running"`, `keys.signing_ready` true, every entry of
`teams` has `"ready": true`, and there is no `errors` field. From aw 1.36.36,
`client.connected` is true and `client.last_error` names any request that failed
(the cause is in the unit's log).

This procedure, including the rollback, was rehearsed for aw 1.36.34 and
1.36.35 with a wake broker unit under launchd (macOS) and under systemd (Linux).

## Qualification coverage

The retired standalone shell fixture implemented the old hint-only contract and
has been deleted. Current terminal delivery qualification is the Go
shared-core/channel-core test coverage that runs the real bundled child in
candidate gates:

- `cli/go/internal/wake/channel_core_runner_test.go` `TestBundled*` cases prove bundled
  channel-core readiness/status behavior, exact fetch, terminal input,
  delivered-ID handling, grant-home auth, and the read-only mail grant exception.
- `cli/go/internal/wake/broker_channel_core_lifecycle_test.go` `TestBroker*` cases prove
  broker lifecycle around channel-core: pause restoration, binding replacement,
  generation fencing for stale inactive callbacks, deregister stop-before-delete,
  same-home reactivation, and daemon-down fallback.
- `cli/go/cmd/aw` wake/status tests prove the command surface, daemon-down file
  fallback, binary help/reference behavior, and version/status formatting.

A live-server wake end-to-end that exercises real hosted infrastructure would be
a separate piece of work; it is not part of this patch.
