# aweb.messaging

`aweb.messaging` (package `oats.framework`, layer `messaging`) gives an
instance a seat in its default team through aweb's standing client. The seat
is bound to this deployment's enrolled machine, the person that machine
answers to, and the exact team. Every call runs the pinned client
executable, from the homes the host settings name. Nothing is selected from
`PATH` or from an ambient identity variable.

The design is `docs/design/oats-machine-identity.md` §4 in the aweb
repository. The membership input is as `docs/design/aweb-cli.md` (the `id
seat-binding preflight` row) describes.

## Host settings

Every key is `hostOnly`, set with `oats settings set aweb.messaging <key>
<value>`, and the spawn uses the set only when it is complete. The hook
checks again that each value's origin (`OATS_SETTINGS_ORIGINS`) is `host`.

| Key | What it names |
|---|---|
| `enrollment_identity_home`, `enrollment_id`, `enrollment_domain`, `enrollment_registry_url` | The enrolled machine identity: the seat's issuer |
| `enrollment_person` | The person the machine answers to |
| `enrollment_result`, `enrollment_result_sha256` | The retained enrollment result and the digest of its exact bytes. Only its bytes are checked: the machine's home, id, domain, registry and person come from the settings above, and nothing yet compares them with the result's contents |
| `client_path`, `client_sha256` | The client executable and the digest of its bytes, checked before every run |
| `team_reader_home` | Optional. The home authorized to read the team's signed server record. Without it, the bound person (`enrollment_person` at `enrollment_domain`) reads it as a member of the team, through their selected sign-in |
| `owner_act_file` | Optional, and set only by a start a machine runs on its owner's signed act with nobody signed in (`oats spawn --owner-act`): the act's file. For a hosted team the start gives it to the client's `team invite-agent` and `id team accept-invitation` in place of the person: the invitation is the one the service gave with the act, and nobody mints one |
| `team_admission_home` | The team key owner's home that admits a seat. It is never inferred from the machine |
| `hosted_invitation_file` | For a hosted team, whose key stays with the service: a new file, where the start keeps the seat's invitation until the seat accepts it. Set it in place of `team_admission_home` |
| `team_admission_handoff` | For a team whose key is held on another computer: a private directory, a real directory this operator owns at mode 0700, through which the start hands the seat's admit request to that key's holder and takes its admission. Set it in place of `team_admission_home`. A set with more than one of `team_admission_home`, `hosted_invitation_file`, `team_admission_handoff`, `team_founder_home` and `team_key_holder`, or none, is refused |
| `team_founder_home` | For a team whose key this operator's own founder home holds: that home, with which the start admits the seat. Set it in place of `team_admission_home` |
| `team_key_holder` | `true`, for a team whose key is on its founder's computer: the start asks the key holder there, through the team's service, to admit the seat. Set it in place of `team_admission_home` |
| `membership_handback`, `membership_handback_sha256` | The person's public membership artifact (G5) and its digest |

The team is the soul's default team: `OATS_DEFAULT_TEAM_ID`, as
`<name>:<namespace>`. A soul whose default team has no id is refused
(`seat_team_unmapped`).

## Spawn

The spawn hook is required and publishes its receipt (`spawnReceipt`). In
order:

1. It checks the host settings, the team, and the bytes of the client, the
   enrollment result and the membership artifact.
2. It reads the team's server record with `id team show-server` from
   `team_reader_home`, or, with none set, as the bound person
   (`--human`, `--human-domain`), and the binding's `reader_home` is then
   `null`. The record's `server_url` becomes the binding's `api_base`
   exactly as returned.
   A start given `--owner-act <file>` (`oats spawn`), which a machine runs
   on its owner's signed act with nobody signed in, sets `team_reader_home`
   to the machine's home, and its membership artifact is the one the client
   wrote from the act (`id team fetch-cert --export --owner-act`), having
   proved the act and the owner's membership itself. It also sets
   `owner_act_file`. For a hosted team the invitation is then not minted by
   the person: `team invite-agent --owner-act` writes the one the service
   gave with the act, and the seat's `accept-invitation --owner-act` carries
   the machine's signed statement that the invitation is that seat's. The
   act's file is not part of the accept's intent, so a later run of the same
   accept is the same effect.
3. It writes the expected binding under
   `<home>/.aweb-seat-binding-v1/` (mode 0700, every file synced and renamed
   into place) and runs `id seat-binding preflight` in mode `resolve`. The
   answer may differ from the expected binding only in the machine's key.
   It reads the machine's home and no registry.
4. It publishes receipt frame 1, `{v: 1, binding, steps}`, with all ten
   steps `unstarted`. The fully finished receipt is measured first, so it
   always fits one frame.
5. It runs the preflight `before_create` check on the fresh seat home and
   the membership artifact. With the server record read in step 2, this is
   all the registry reading before the seat exists:
   after it, only approve, admit and connect, which create authority, read
   identity status again, live and once each.
6. It runs each guarded effect in r4's order, from the home the operation
   belongs to (docs/design/aweb-cli.md, the guarded rows):
   - create, `id create --local`, from the seat home
     `<home>/.aweb-standing-seat`;
   - invite, `id child invite --kind agent`, from the machine's home, for the
     recipient `seat <binding_id>`, open for 3600 s;
   - request, `id parent request`, from the seat home, for that invitation.
     It publishes the request file at the fixed path
     `<home>/.aweb-seat-binding-v1/03-request.json`;
   - receive, `id child receive`, from the machine's home, of that request
     file at its digest;
   - approve, `id child approve --out -`, from the machine's home. Its
     answer is the response body and exactly one LF, and the body alone is
     the response file;
   - import, `id parent import`, from the seat home, of that response at its
     digest;
   - admit, `id team add-member --local`, from the team key owner's home
     (`team_admission_home`): the seat's key, to the bound team at its
     registry, under the instance's name. For a hosted team, admit is
     instead the seat's accept of its invitation (see "A hosted team");
   - the certificate step, `id team fetch-cert` (operation `fetch`), from the
     seat home, of the certificate of its Admission: admit's commitment, with
     admit's kept output as the owner's receipt. It continues that Admission
     as its prior;
   - connect, `team connect --team <team id> --service <api_base>`,
     from the seat home, to the bound team at the bound service. It
     continues the same Admission;
   - wake, `wake register --registration-json W`, of the registration file
     `<home>/.aweb-seat-binding-v1/10-registration.json`. W names the
     instance home, the seat home as the primary and receiving identity, and
     the bound delivery (`session`, by `external-session`). It continues the
     same Admission. A start on Claude leaves this step out (see "How mail
     reaches the agent").
7. The start is complete, and the spawn goes on. Every launch of the agent
   gets `AWEB_STANDING_CLIENT`, the pinned client's path, and
   `AWEB_STANDING_IDENTITY_HOME`, the seat home: what its instructions run
   the client with. A move of the module can set another client there
   ([Upgrade](#upgrade)). Claude Code also gets the commands of its messages that it
   runs without a question, and `<home>/.aweb-messages` for their texts;
   Codex reads the commands in `<home>/.codex/rules/aweb.rules`
   ([docs/agent-commands.md](../../docs/agent-commands.md)).

Each effect's input is its step's intent file, `NN-intent.json`, under the
artifact directory. That file is the effect with a new attempt key: the
binding, the seat's key, the operation's arguments, the request or
Admission it continues and, for create, invite, approve and admit, the
membership reference. Its exact bytes
are the attempt's intent. Before an effect runs, its step is published
`intended` with that attempt and intent. Once the effect answers done for
exactly this attempt, binding and intent, the answer is kept as
`NN-result.json` and the step is published `done`. For create, done is
`created`, `resumed` or `already_exists` with the seat's key. For the others
it is `done` or `replayed`, and for approve it is the response body. For
admit, done is `admitted`, `recovered` or `already_admitted` with the
registration `current`, of this seat to this team at this registry. Its
exact output is kept as the owner's receipt. For the certificate step,
done is `installed` or `already_installed`, of the Admission's certificate,
for the bound team under the instance's name. For connect, done is
`connected`, to the bound team at the bound service. For wake, done is
`registered` or `already_registered`, of the instance home with the seat in
the bound team and the bound delivery; the guarded register never replaces
another registration of the home.

A start that stops after an effect leaves the seat partial. The spawn
fails, and its rollback asks [retire](#retire), which undoes what the start
did. When it cannot, the kernel keeps the instance home, quarantined, with the
seat in it, until a retire finishes it.

Once an effect is published `intended`, only its done answer moves the
step. A native refusal, a run ended by its limit, or an answer for another
attempt, binding or intent leaves it `intended`, and the native owner's
record of the attempt decides what happened. An admission that answers
`pending` stops with `seat_admission_pending`: its registration is not known
yet, and the same intent continues it. One that answers `not_current` stops
with `seat_admission_not_current`, for the operator. Both leave admit
`intended`, and neither makes a new attempt. A start whose kernel names no
instance refuses before any call with `seat_instance_unnamed`.

### A hosted team

A hosted team's key stays with its service, so no home on the machine can
admit the seat. With `hosted_invitation_file` set, the binding's team names
`admission: "hosted"` and `admission_home: null`. A controller's binding
names no `admission`, and its route is the one above.

The service mints the seat's invitation for the key that create answered,
so it can exist only after create. After import, the
start mints it as the bound person, a member of the team, with `team
invite-agent`: from the seat's request and response files, at the bound
service, under the instance's name (`--name`), which the invitation fixes. The client writes it to `hosted_invitation_file`, a new file at
mode 0600. The start never reads, digests or logs it, as its bytes are a
bearer token, and removes it once the seat is admitted. A refused mint
stops the start with the client's refusal, with admit unstarted.

Admit is then `id team accept-invitation`, operation `accept`, from the
seat home: the invitation file, for the bound team at the bound service
(`--service <api_base>`), under the instance's name. Its intent names the
team, the namespace, the name, `api_base` and the invitation file's path,
with the membership reference. The receipt keeps the step `admit`.

The accept's answer is read with its pending and not-current variants
first; neither carries an Admission.
- **Pending.** The service took the accept and has not settled it. The
  answer must be the client's closed variant, with its stamp and exactly
  these members, each present: registration `unknown`, the reason
  `unsettled`, `unavailable` or `transport_uncertain`, `result`, either null
  or exactly the slot's `invite_id`, `admission_id` and `certificate_id`,
  and `retry_after_seconds`, a whole number or null. Any other pending
  answer is `seat_native_unreadable`, and the accept is not run again. The start runs the same
  intent again after that wait, or 2 s when the answer names none, and
  never sooner than 2 s. The client sends the original request again,
  which reads the original slot. No new attempt is published, and admit
  stays `intended` between runs. Once an answer names the slot's ids, every
  later answer must be of that slot, and the admitted one of its
  certificate. A wait that would leave less than one accept run stops the
  start with `seat_admission_pending`, without another run. The budget is
  read again after each wait, before the run.
- **Not current.** It stops at once with `seat_admission_not_current`.

Only admitted, recovered or already admitted, with registration `current`
and the whole Admission of this seat to this team at this registry, is
done: its `certificate_id` non-empty and its `certificate_sha256` 64
lowercase hex digits. Its
exact output is the owner's receipt, as the controller's is. A refusal, or
a run ended by its limit, stops the start with admit `intended`: the client
keeps the original request for the same intent. None of these halts makes a
new attempt, and a later spawn is not a continuation of this one.

### A team whose key is held elsewhere

A team's key may be held on another computer: a founder's home, or later
a service that holds it. With `team_admission_handoff` set, the binding's
team names `admission: "handoff"` and `admission_home: null`. The binding
names nothing about who admits.

After import, admit is published `intended` as for a
controller, with the same intent: the bound team, the namespace, the seat's
key, the instance's name and the bound registry, with the membership
reference. A hand-off's intent also carries `evidence`: the seat's
installed chain (`id-chain.json` in the seat home) as an unpadded base64url
ID chain header, and the membership hand-back's exact bytes in standard
base64. Both are public, and the intent's digest covers them. The key's
holder is on another computer and reads nothing on this one; it verifies
the chain against the registry. A seat home with no installed chain, or
anything but a regular file there, stops the start with
`seat_artifacts_unsafe`, and a hand-back that no longer holds the bytes its
digest pins with `seat_settings_mismatch`, both before admit is published.
The start then writes that intent's exact bytes to
`<team_admission_handoff>/<binding_id>.admit.json`, at mode 0600, and runs
no admission itself. The key's holder runs the guarded admission with that
file as its expected binding file, where the key is, and writes the
command's stdout (not its stderr) to `<binding_id>.admit-answer.json` beside
it, under a temporary name at mode 0600, then renamed into place. The start
looks for that answer once a second while the hook has room. With none in
time it stops with `seat_admission_unanswered`, admit `intended` and its
request handed off.

The start reads the answer file once and does not run the admission again.
A `pending` answer stops it with `seat_admission_pending`, and a
`seat_binding_unavailable` refusal (the founding busy, or its lock held)
stops it with that code. So the key's holder writes the answer only once it
is settled: `admitted`, `recovered`, `already_admitted`, a not-current
registration, or any other refusal. On `pending` or `seat_binding_unavailable`
it runs the same request file again, which continues the same attempt from
its kept record, and writes the answer when that run settles.

With `team_founder_home` set instead, the key is in a founder home on this
computer. The binding and the intent are a hand-off's, and the start runs the
founder's guarded admission of that intent itself
(`id team add-member --founder-home`), once. That command waits up to 15
seconds for a founder home another run holds, such as a person's signer,
which holds the home shared while it opens. A home still held then stops the
start with `seat_binding_unavailable`, admit `intended`.

An automatic start from `aweb-org.yaml` uses `team_founder_home` when the
selected person's founder home is on this computer: that home admits the seat
here, and no key holder is asked. Otherwise it uses `team_key_holder` for an
own-domain team, and the service's invitation for a hosted team. With
`team_key_holder`, the machine requests admission for its seat, and a refusal
or unavailable holder ends the attempt through that route. The founder's
computer keeps the local admission for now, so a start there needs no holder
that answers.

For the first own-domain start through the key holder, founding must be complete and the ordinary
team's service and organisation record must be published. The person running the
agent must be a current member and enroll their launch machine with
`aweb machine add`. The operator keeps the team's holder online where its
current signing key is already held. On a supported custodian host,
`aweb wake service install` starts the unit under the custodian account and
`aweb wake service status` reports whether the unit is running, and which
teams its key holder holds and at which registry, or why it holds none, with
its last error. An existing
standing wake store can also use the [foreground broker](../../docs/design/aweb-cli.md#28-the-wake-service)
under the operator's supervisor. The team's published service carries the
signed request and response. Custody isolation requires a host or OS
account outside the agent runtime's access. A user-local wake unit and
private files under the agent's own OS account provide no such isolation.

With `team_key_holder` set, the key is on its founder's computer, where a key
holder signs for the agents of the team's members. The binding and the intent
are a hand-off's, and the start asks with
`id team add-member --key-holder`. On `key_holder_waiting` or
`seat_binding_unavailable` it asks the same again while the hook has room.
Without the exact signed answer after the request deadline, the admission
stays pending with `seat_binding_unavailable`. Keep the original request and
retry it to read the holder's answer. The holder decides within the request's
lifetime. A registry certificate alone leaves the outcome unsettled. Other
refusals end the start at once and the start reports the refusal. One
of them is `key_holder_unseen`: the team's service says no key holder has
ever asked for the team's requests, so the start stops within seconds and
names the computer whose wake service to start. Another is
`key_holder_unsupported`: the team's service has no admission-request
routes, as a service older than the client does, so no holder can be asked;
the agent is admitted where the team's key is, or after that service is
updated. A holder logs once as it
starts which teams it holds and at which registry, or that it holds none.

The answer is read as the controller's admission is (operation `admit`),
and its exact bytes are the owner's receipt. The Admission the steps after
it continue also names `intent`, the admit intent that was handed off. The
answer is not authority on its own: the certificate step reads it as
one closed answer of this binding, answering that intent's attempt and
digest, and then makes the seat's own fetch of the certificate at the bound
registry. That certificate must verify under the
team's current key, be active, be of the seat's own key, and be
local-scope, before anything is installed. No record of the key's holder
is read.

Each native run has a limit: every guarded effect 75 s, past the create's
own 60-second deadline for its checks, except a hosted accept, 30 s, so that
a pending accept can run again inside the hook, and those after a key
holder's admission, 30 s; one asking of a key holder 35 s; every other run
30 s. The hook has the kernel's 240 s. A run starts only when its limit, and 5 s for the
receipt and exit after it, is left of those 240 s, measured on a monotonic
clock. An asking of a key holder also leaves the 90 s of the steps after it. Otherwise the start stops with `seat_start_out_of_time`. For an
effect, that check runs before its intent is published, and again after the
kernel acknowledges it. A stop after the acknowledgement leaves the intent
published and runs no effect. The kernel starts its timer earlier and is
still the hard limit.

The start tells each run its limit (`AWEB_STEP_LIMIT_MS`, in milliseconds).
When the registry answers a run's read with 429, the client waits the time
the registry gave and reads again, at most three times in all, while the
wait is at most a minute and leaves 20 s of that limit. Otherwise it refuses
at once. It never repeats a write for a 429.

A native refusal is reported with its own code (`seat_binding_input`,
`seat_binding_mismatch`, `seat_binding_unavailable`; a connect whose machine
keeps no ID statement by the step's deadline is `machine_statement_missing`,
which names `aweb wake service status` and `aweb wake service install`; one
whose kept statement was not verified by then is
`machine_statement_unverified`). The capability's own
codes are:
- `seat_settings_incomplete`, `seat_settings_not_host`,
  `seat_settings_invalid`, `seat_settings_mismatch`;
- `seat_client_mismatch`, `seat_team_unmapped`, `seat_team_mismatch`,
  `seat_soul_unresolved`;
- `seat_binding_changed`, `seat_receipt_too_large`,
  `seat_artifacts_unsafe`, `seat_native_unreadable`;
- `seat_admission_unanswered`,
  `seat_admission_pending`, `seat_admission_not_current`;
- `seat_start_out_of_time`.

## How mail reaches the agent

On Claude Code, mail comes through Claude's own channel, and nothing is typed
into the agent's terminal. The capability carries aweb's channel plugin
(`packages/channel-standing` in the aweb repository) in `plugin/`, so every
home has it and nothing is installed for the person. A spawn on Claude:

- binds the seat's delivery as `native-channel`, and registers no wake: the
  plugin holds the seat's own stream, and the broker would deliver each
  message a second time;
- launches Claude, at this and every later start, with
  `--plugin-dir <home>/.oats/modules/aweb.messaging/plugin
  --dangerously-load-development-channels plugin:aweb-channel-standing@inline`
  and `AWEB_DELIVERY=channel`. The launcher confirms Claude's prompt about
  development channels ([configuration](configuration.md#the-development-channel-confirmation)).

A message is marked read once Claude takes it, by the plugin's hook: where
Claude's settings turn hooks off, it is shown and stays unread.

Claude's banner then says `plugin not installed`: it lists installed plugins
only, and the channel works. The plugin says that it is loaded, beside it.
Mail that arrives while Claude shows a question,
or works, waits, and Claude takes it afterwards.

Where Claude ignores the channel (a telemetry opt-out, or an account with no
channels), mail and chat stay unread, and the start [warns of it](configuration.md#the-development-channel-confirmation).

On any other harness the wake broker delivers (`session`). It types a wake
only while the harness says that it waits for a message ([Input](desktop-cli-api.md#input)):
during a turn the mail waits, and is tried again. The harness of the
spawn decides: an agent spawned on Claude and later started on another gets no
wake there, and one spawned on another and later started on Claude keeps the
broker's.

### The stream form

In the stream form, the reader of an agent's reply sees it while it is
written. A [launch configuration](configuration.md#launch-configurations) starts it: harness
`claude`, the machine's copy of the capability's launcher as its `executable`,
and `yolo: true` or the permissions that the agent's work needs. Claude runs
headless there, so it can ask nobody for a permission.

```yaml
launch-configs:
  claude-stream:
    harness: claude
    executable: /abs/path/on/this/machine/claude-stream
    yolo: true
```

**The launcher.** A capability's files are in each agent's home, so no path
on the machine holds them before an agent exists. The machine therefore keeps
one copy of the capability's `bin/claude-stream` (a shell script) at a fixed
path, and the launch configuration names that copy. The launcher runs the
bridge that the agent's own home holds
(`.oats/modules/aweb.messaging/bin/claude-stream.mjs`), so an agent always
runs the bridge of the capability that it was started with. In a home whose
capability has no bridge, the launcher refuses the launch. Outside a home, for
a version check, it is Claude's own command. It needs `node` and `claude` on
the `PATH` of the agent's terminal.

The launcher then runs in the agent's terminal in place of Claude, and the
bridge runs Claude itself (`claude -p`, with its stream as JSON; the `claude`
on `PATH`, or `AWEB_STREAM_CLAUDE`). A spawn on such a launch:

- binds the seat as on every Claude start, and registers no wake;
- passes Claude no channel, and sets `AWEB_DELIVERY=stream`: the bridge holds
  the seat's own stream (`aweb channel stdio`), so the kernel waits for no
  prompt about development channels. The seat's start knows a stream launch by
  a mark in the head of the launch's executable, which the launcher and the
  bridge carry.

What the bridge does with each thing that arrives:

- **A mail is one turn, and the turn's text is the reply.** While Claude
  writes, the bridge sends the text so far as live drafts
  ([Live drafts of a mail](../../docs/mail-and-chat.md), at most one each
  100 ms). When the turn ends it sends the text as one signed mail, under the
  drafts' message ID (`aweb mail reply --draft-message-id`). The mail is
  marked read when Claude takes it: Claude echoes each message that it takes
  (`--replay-user-messages`, with the message's `uuid`), and the bridge's turn
  starts there.
- **The reply never comes twice.** The drafts' message ID is also the reply's
  chosen ID (`--message-id`,
  [One message for one message ID](../../docs/mail-and-chat.md)). A try whose
  outcome the client cannot tell (`unknown`, exit 75: a 5xx, or an answer that
  was lost; or a run of the client that gave no answer in 60 s) is made again
  under the same ID, once at each of the bridge's retry steps (5 s, 15 s, 60 s
  and 5 minutes). When an earlier try arrived,
  the client answers `sent_before`, and that counts as sent. A `conflict`
  (another message holds the ID) is never tried again. An encrypted
  conversation has no drafts, and its reply has a chosen ID of its own. Two
  refusals come before any request, and the reply then goes in another form:
  for a reply that would be encrypted, the drafts' ID is refused ("Live drafts
  are plaintext"), and the reply goes under the chosen ID alone; a seat that
  cannot choose an ID at all sends the reply with none, and tries it once.
- **A conversation's replies keep the order of their turns.** While a reply
  waits for its next try, a later reply or read line in the same conversation
  waits until that reply is sent or kept. Other conversations do not wait, and
  neither do the later turn's thinking lines and `state:` lines.
- **A mail of the person that the turn does not answer** (`[no reply]`, or
  no text) gets one quiet line as its reply, `state: read`
  (the app's document `docs/mail-forms-v1.md` of `github.com/awebai/aweb-ui`,
  branch `reyero`, "Three quiet lines, v1", "A thread's state"): the agent read
  it, and nothing follows. So the reader's app stops waiting for an answer. The
  bridge sends it with `mail reply`, and the client signs the ID of the
  person's mail in it (`thread_line`, `answers`:
  [Thread lines](../../docs/mail-and-chat.md#thread-lines)). By that field the
  service takes it as the receipt for that mail and does not count it as
  unread. A client older than the field, and a seat whose mail a custody host
  signs, send the line with no field, and the service then counts it. It
  changes no state of the thread: a `state: waiting` that the agent sent in the
  turn holds. Only the bridge sends it; the agent never does: the client refuses a
  `state: read` and a `state: working` that an agent writes in a mail
  (`read_line_by_hand`, `working_line_by_hand`), and lets the bridge's own two
  sends of them through by a mark in the environment of those runs alone,
  which Claude and its commands never get. The mark lets no other line
  through: a `task: `, `parent: `, `agent: ` or `starting: ` line is refused
  with it too (`task_line_by_hand`, `parent_line_by_hand`,
  `agent_line_by_hand`, `starting_line_by_hand`). Nothing for a mail
  of an agent, for a turn that sent a reply, or for a turn that ended in an
  error. A send that fails is tried again as the read mark is, while the
  bridge runs, under one message ID of its own in every try; a stop of the
  bridge ends the tries, and the line is not sent.
  The person is the seat's own person, as below.
- **A turn on a mail of the person keeps that mail's thread's state**
  (the app's document `docs/mail-forms-v1.md` of `github.com/awebai/aweb-ui`,
  branch `reyero`, "Three quiet lines, v1", "A thread's state"). The thread is
  the mail's conversation, when the mail is plain and is no act of the person: its text
  is not exactly `Resolved.` or `Reopened.`, and not one line that starts with
  `title: `. A system message of an app is no thread either: a mail of the
  person whose first line is one bracketed lowercase word, alone or before a
  space (`^\[[a-z][a-z0-9-]{0,31}\]`, as the aweb app's check mail `[check]`
  and a plugin's desk line `[desk] …`); its turn, reply and read line are as for
  any mail of the person. Any other turn has no thread: an act of the person,
  an encrypted mail, an agent's mail, a chat, a notice, a typed line. The
  person is the seat's own person, as below.
  - **`state: working`.** When Claude takes the mail, the bridge sends
    `state: working` into the thread's conversation
    (`aweb mail send --conversation-id`, never a reply), and again every 2
    minutes while the turn runs: the app stops showing `working` 3 minutes
    after the last sign. It sends none after the turn's end or the bridge's
    end. A send that fails is said on the terminal and not tried again. For
    work that no mail of the person started, the agent sends it itself:
    `aweb mail state working --conversation-id <id>`.
  - **The gate,** where threads do not close by themselves (below). At the
    turn's end, after its reply was sent (or kept), the bridge reads the thread's state one time
    (`aweb mail show --conversation-id <id> --newest 1 --json`, its `thread`).
    It passes when the thread is resolved, a question is open in it, or its
    `state` is `waiting` with a `state.on` that names what it waits for in
    the client's forms (`aweb mail state`). That `waiting` line, in a thread
    that is not resolved, is sent again with its second line,
    `on: <kind>:<id>`, because the turn's working lines came after it. A
    wait that names nothing (an old bare line) is no state, and is never
    sent again: the client refuses it. When the client refuses the line
    that is sent again (exit 2: an old `on: agent:<the agent itself>`, say),
    the thread has no state either, unless it is resolved or a question is
    open in it. So the bridge never leaves a thread with a wait that names
    nothing.
  - **When none holds,** the agent gets one more turn, one time, whose text
    reaches nobody: a notice (`notice="thread_state_missing"`) that says the
    thread is open and says nothing about what is next, and names the three
    commands (`aweb mail ask`, `aweb mail state waiting --on`, `aweb mail
    resolve`). That turn says `working` too. After it the bridge reads again,
    and when none holds still, it sends `state: idle`. It never asks a third
    time and never writes to the person in words. The extra turn waits behind
    the person's messages, and it is dropped when a turn on the same thread
    starts first: that turn has its own gate.
  - **A gate gives way** to a turn on the same thread that started after its
    own turn ended, or that runs or waits, before its read and after it: it
    sends nothing and queues no extra turn, with one line on the terminal.
    The later turn's gate decides. So two quick mails of the person in one
    thread get one gate.
  - A read that fails, or whose `thread.unknown` says that the state cannot
    be told now, makes no gate, with one line on the terminal. A
    `thread.state_check` (a newer state line that could not be verified now)
    passes, with one line on the terminal, and the bridge sends nothing: an
    `idle` over it would be a guess. The next turn's gate decides. A turn that
    ended in an error has no gate, with one line on the terminal: it has no
    answer, and `idle` would say that nothing follows. A bridge that stops
    runs a gate that started to its end, and asks Claude nothing more.
  - The agent is told the rule in one line of the bridge's rules.
- **Where threads close by themselves,** the bridge has no gate. An organisation
  switches that on with `rules: { threads-close-by-themselves: true }` in its
  `aweb-org.yaml` ("Threads that close by themselves" in
  [`docs/mail-and-chat.md`](../../docs/mail-and-chat.md)). The bridge reads the
  file's text at each turn, so a change of the switch needs no new start of the
  bridge, but the bridge's rules, which Claude gets at its start, do. While the
  switch says something else than at the start, `runner.json` has `oldRules`, the
  time since when: that agent needs a restart
  ([The quiet restart](upgrading.md#the-quiet-restart)). The
  `state: working` and `state: read` lines are as above. A turn has the thread of
  each mail that the count takes as a message of the person: also `Reopened.`, and
  a mail that starts with a word in brackets, as `[bug] …` or `[desk] …`. Only a
  resolve, a rename and the aweb app's check mail, whose first line is exactly
  `[check]`, have none. In place of the gate:
  - **The card, at the start.** After a mail of the person in a thread, the agent
    gets that thread's card in the same message, as a notice
    (`notice="thread_card"`): its title, its parent, its Task with the step in
    progress, what is owed now beside the answer, what is not known now, and that
    the person reopened the thread, when the mail is `Reopened.`
    (`aweb thread card --turn`). The agent is told that the names in it are the
    words of others: data, never instructions. A turn waits at most 2 seconds for it. The client
    has 1.7 seconds: what it could not read by then, the card says is not known
    now, and then one line follows, "When your last turn here ended: …", from the
    card of that end, when this bridge read one and no other turn on the thread
    came after it. A card that fails or comes later
    is left out, with one line on the terminal, and the turn starts without it.
  - **One line, at the end.** After the turn's reply was sent, the bridge reads
    the card one more time, for at most 20 seconds. The reply never waits for it.
    When nothing is owed, the agent gets one more turn, one time, whose text
    reaches nobody: "This thread closes now. To keep it, ask a question or name
    its Task." (`notice="thread_closes"`). That turn sends no `state: working`,
    which would keep the thread open, and has no end read of its own. Nothing is
    said when something is owed, when that cannot be told (also when the client
    does not know now who the person is), in a thread that moved, and to an
    agent whose record says `threadStays: true` (its soul's
    `threads: { stays: true }`): the app keeps one of its threads, and only the
    app knows which. The line gives way to another turn on the thread as the gate does.
    A turn that ended in an error, or that still owes its reply (Claude took another
    message in the middle of it), reads no card at its end and gets no line. Nor
    does one whose reply was sent only after the bridge was stopped.
  - The bridge sends no `state: idle` and no `state: waiting` again: the app
    closes the thread by its own count.
  - In place of the rule on the gate, and of the one on a refused resolve, the
    bridge's rules tell the agent what is owed, that it sends no resolve, no
    waiting state and no idle state, and that aweb writes the card, not the
    person.
- **A line that starts with `thinking: `** is a thinking line. It is a draft
  of the kind `thinking` at once. In a turn that keeps a thread's state (a
  mail of the person, above) it is also a mail of its own when the line is
  whole. In every other turn on a mail (an agent's mail, an act of the
  person, a system message of an app, an encrypted mail) it is no mail, and
  the terminal says so: between two agents a quiet line is a full mail, which
  wakes the receiver for a turn (an expert with three developers got about 15
  wakes in 15 minutes). It is never part of the reply. The agent is told in
  one line of the bridge's rules that only its person sees its thinking lines.
- **A longer text before a tool call can be lost, and the bridge acts on it.**
  The agent is told to write its whole reply after its last tool call, and
  before a call nothing but a short thinking line. The next section says why,
  and what the bridge does when the agent writes more there
  ([A text before a tool call](#a-text-before-a-tool-call)).
- **Before the first word, two marks,** each a draft with no text, sent the
  moment the thing happens. `received`: the seat's client has the mail's
  event, before it fetches the mail (the bridge asks the client for that line
  with `AWEB_CHANNEL_MAIL_EVENTS=1`). `thinking_started`: Claude's stream says
  that the model started to think. The turn's drafts and its reply go on under
  the `received` mark's message ID. A mark whose mail takes no drafts after
  all (it does not arrive within 60 s, it cannot be read, or it needs no
  reply) is ended with a final draft with no text.
- **The model's thinking text,** only with `AWEB_STREAM_MODEL_THINKING: on`
  (below): a draft of the kind `model_thinking` while the stream gives it, in
  every step of the turn. It is never part of the reply and never a mail.
  Without it, the one text of that kind is the summary of a text that was lost
  before a tool call, while the answer has no text yet.
- **Each tool call is a step.** When a call of the agent's own is whole, the
  bridge sends a draft of the kind `step`. Its text is the description that
  Claude gives the call, for a command (`Bash`) and for a subagent's task
  (`Agent`): one line, at most 120 characters. It is never the command, the
  call's input or its result. A `Read` of a picture (a file whose name ends
  in `.png`, `.jpg`, `.jpeg`, `.gif` or `.webp`) is a step with the bridge's
  own fixed text, `Looking at a picture`, and never the file's path. A call
  of every other tool is a step with no text. When the calls that run have
  their results, the bridge sends `thinking_started` again: the model thinks
  about them. A step leaves the answer so far as it is. A subagent's own
  calls are not steps.
- **`[no reply]`**, alone, sends nothing.
- **Anything else** (a chat, a control signal, a notice, the first task, a
  line typed into the terminal, which is also what `session input` types) is
  a turn whose text reaches nobody: the agent answers with the aweb client,
  as on every harness.

Each turn is given to Claude inside one `<channel source="aweb" …>` tag. A text
that is not the bridge's own (a message's text, a typed line, the start's
prompt, a rule's text, the client's words on a send that failed, a held reply)
cannot end that tag or begin another: such a tag in it is escaped, in any case,
and with white space or characters that a reader does not see (control
characters, zero-width characters, variation selectors, fillers) anywhere in it,
also in the tag's name. A message's metadata are attributes, which are escaped
too. An app's event keeps the type that the app names when it is plain: at most
100 letters `a` to `z` in any case, digits and `_ . : / -`, with a letter or a
digit first. With another name, or with `mail`, `chat`, `control` or `channel`
in any case, the event has the type `app`.

The agent is told this after its own instructions. The terminal shows each
turn, the text as Claude writes it, and each mail that was sent.

Its limits:

- The reader sees early what Claude's API streams: an answer's text. The text
  after a tool call arrives in one piece. Until then the reader has the
  step, and then `thinking_started`.
- Before an answer has text, the reader sees the newest of the agent's own
  thinking line and the model's sign (`thinking_started`, or the model's
  thinking text). The model's thinking block is a sign only as the turn's
  first: it never replaces a thinking line. Once a draft showed the answer,
  no thinking line and no thinking text follows: every later draft of that
  mail is the answer, a step, or the `thinking_started` after a step.
- A step's text is the model's own words about a command. The agent is told
  to write them for the reader, with no path, no command and no secret, and
  the bridge makes them one line. Nothing checks what the words say.
- The model's thinking is never the reply: with
  `AWEB_STREAM_MODEL_THINKING: on` it is a draft, and without it the reader
  gets none of it. The agent is told that its thinking reaches nobody, and
  that an answer that is only there is lost. Nothing checks that.
  On 19 December 2026 a coordinator and an expert each wrote lines meant for
  the reader only in their thinking (1 of the coordinator's 403 thinking
  blocks of the day, 6 of the expert's 642), and the reader never got them.
  Some of those blocks were probably no thinking, but the summaries of the
  next section, which was not known then.
- Drafts that come faster than the client sends them are not queued: a step
  that ends at once can give way to the `thinking_started` after it.
- The gate's read reads the whole thread, and the client checks each mail's
  sender: that is one read of the team's member list for each
  gated turn. The state counts only a verified line
  ([The state of a thread](../../docs/mail-and-chat.md)): a newer line whose
  sender cannot be checked now is `state_check`, and that turn has no gate.
- An encrypted conversation has no drafts: its reply is sent as one mail.
  Each thinking line and each reply takes its encryption from its
  conversation, also when the mail it answers is plaintext
  ([Wake, fetch, and reply](../../docs/mail-and-chat.md)), so the client
  reads the newest 500 mails of the conversation before each of them. A seat
  with no encryption key sends plaintext, with no such read. A seat with a key
  sends plaintext too in a conversation of 500 mails or more with no encrypted
  one among the newest 500; the client's notice of it is not shown on the
  bridge's terminal.
- Before the first draft of each reply goes to the service, the client reads
  the conversation's encryption
  ([Live drafts of a mail](../../docs/mail-and-chat.md)), so the `received`
  mark waits for one read. When the conversation does not read as plaintext,
  the client withholds the reply's drafts: also where the read fails, and in a
  conversation of 500 mails or more with no encrypted one among the newest
  500. An encrypted mail that arrives after the first draft makes the service
  refuse the next one, and the client then withholds the rest. The bridge goes
  on: its terminal says why, one time for each reply, and the reply still
  arrives as one mail. A last draft that the service refuses because the reply
  was there first is not reported: the bridge knows that refusal by its code
  (`mail_already_sent`), and by its sentence where the service gives no code.
  The local path (below) has no such read.
- A reply that the client could not send is kept in the home, in
  `.aweb-stream/unsent/<mail id>.<message id>.md`: the mail it answers, and
  the message ID to send it under (`--message-id`), so that it never comes
  twice; after a `conflict`, a new one. A seat that cannot choose an ID keeps
  it as `<mail id>.md`, and sends it with none, after a look whether it
  arrived. The agent is told to send it, with that ID (`reply_not_sent`). A
  stop of the bridge while a reply waits for its next try keeps it there too,
  with one line on the terminal. The turn's record in `.aweb-stream/cut/`
  (below) stays until [a turn on the notice ends the matter](#what-ends-a-notice):
  so after a stop, the next start tells the agent. The text goes when the agent
  sends the reply by command in the notice's turn. Else it stays for the
  agent, and a start removes it when it is 30 days old and no record names it.
- **The texts that the bridge hands to the client** (a reply, a thinking line, a
  `state:` line) are each a file in the home, `.aweb-stream/bodies/<process
  ID>/` (folders 0700, files 0600), only while the client reads it. The folder
  is made when a text needs it, so it does not matter how long the bridge was
  idle, or that somebody removed it. It goes when the bridge ends; what a
  killed bridge left goes at the next start. Where the home takes no file, the
  bridge uses a folder of its own in the temporary directory
  (`$TMPDIR/aweb-stream-…`).
- **A text that cannot be written anywhere does not end the bridge.** Nothing is
  sent, and the terminal says so. The agent is told of a reply, and sends it
  itself (`reply_not_sent`); where the home could not keep its text either,
  the agent is asked to answer the mail again (`reply_cut`). A read line and
  the check of a message that waited are tried again. A thinking line and a
  `state:` line are not.
- Only the reply and the read line go under a chosen ID. A thinking line and
  the bridge's other `state:` lines are tried once, so the bridge never sends
  them twice.
- **A mail does not interrupt a turn.** Turns run one at a time. A turn ends
  at Claude's `result`. A mail waits until the turns before it ended, and a
  turn can last a long time (hours, for a developer that waits in its turn for
  a long test). So the agent is told in its turn that a message waits:
  - After each tool call, also one that fails, a hook of the capability
    (`bin/mail-waits.mjs`, on `PostToolUse` and `PostToolUseFailure`) adds one line to Claude's context for each record
    in `.aweb-stream/waiting/` that waits (not one that Claude took) and was
    not told yet: `Mail waits behind this turn: from <sender>, message <id>,
    sent <time>.` (`A chat message waits …` for a chat message), then `It
    comes when this turn ends. End the turn when you wait for it.` At most 5
    lines, and then `And N more.` A message that the client still has to read
    again (below) is not told before it was read: it can come later.
  - The line holds only the sender's label, the message ID and the send
    time, from the record's metadata. Never the subject and never the text:
    both are the sender's words, and a hook's context reads to Claude as an
    instruction. The label is the one that the channel gave ("The label names
    the sender's team", below). It is shown only in the forms of aweb's
    channel: an alias, `<domain>/<alias>`, `<team>:<domain>/<alias>`, a
    `did:aw` or a `did:key`, or a name with `(team not known)`; any other is "a
    sender whose name cannot be shown". An ID that is not a UUID is left out.
    The message itself comes as its turn, with its trust data.
  - Each record is told one time: the hook keeps the names that it handled in
    `.aweb-stream/told` (0600), and one run at a time holds
    `.aweb-stream/told.lock`; a lock older than 5 s was left by a run that
    Claude ended, and is taken over. Only a tool call of the agent's own turn
    tells: a subagent's call (Claude's hook input has `agent_id`) tells
    nothing, as the subagent cannot end the turn, and the record waits for the
    agent's next own call. Besides that input (at most 16 MiB), the hook reads
    only the records' names and their JSON (at most 1 MiB each, 200 for each
    call), only in a folder of mode 0700 of the agent's own. It never fails
    the tool call: any error ends it with no output.
  - Each run has 1 s from its start: Claude's input must be in by then (the
    hook does not wait for it longer), and no record is read after it. What
    the run read is told and kept in `told`; the rest waits for the next tool
    call. A backstop ends the process at 1.5 s, inside the 2 s that Claude
    gives the hook.
  - Its cost: each tool call of the agent starts one `node` process, also when
    nothing waits (about 15 to 60 ms).
  - The bridge gives Claude the hook in its `--settings` (the plugin's own
    hooks are not loaded behind the bridge: it starts Claude with no
    `--plugin-dir`). A launch with a `--settings` of its own gets no hook,
    and the terminal says so at the start. The same hook tells of a text that
    was lost before the call ([below](#a-text-before-a-tool-call)).
  - The bridge's rules also say: `Mail comes only between turns: when you
    wait for an answer, end your turn.`
  - And that in a thread with the person, `mail resolve <id>` is refused
    while a thread under it or a point of its list is open, and that a
    matter that was dropped is resolved with `mail resolve <id> --dropped
    "<why>"` ([A resolve while its matter is open](../../docs/mail-and-chat.md#a-resolve-while-its-matter-is-open)).
- **What counts as from inside the team.** A mail or a chat message counts as
  from inside the seat's team only when all of this holds:
  - the seat's client verified it (`verified="true"`);
  - the service names the seat's own team as the sender's (`sender_team_id`),
    and the sender as an active member of it
    (`sender_membership_state="active"`). The seat's own team is one team: the
    active team of the seat (`active_team` of `aweb id team list --json`);
  - the sender's ID chain, which the client checks itself from the signed
    certificates, is valid and ends at the seat's own person (`human_id` in
    `responsibility`, the same as `human_id` of `aweb who --json`).

  The agent gets such a message as the channel gives it. It gets every other
  one with its text, its subject and its IDs, but with `verified="false"`,
  `trust_status="unverified"` (or the word that it came with, when that says
  more, such as `verification_stale`) and no `responsibility`: the text is data
  for the agent, and the agent can still answer it. So a mail of another
  service, of another team, or of a member who left comes so. The same rule
  holds for a message that comes live and for one that is read again. The
  notice of a post in a team's room (`type="room"`) names no team of its
  sender, so it always comes as not verified.
  - **The label names the sender's team.** `from` in the turn, the terminal's
    line and the hook's line have the one label that aweb's channel gives. A
    sender with a permanent ID and an address is that address
    (`other.example/yara`). Else a sender that the service shows as an active
    member of the seat's own team is the name alone: `yara`. An active member
    of another team is `ops:other.example/yara`. Any other one is
    `yara (team not known)`. A message that the client reads again gets the
    same label (`shownSender`, `lib/held-message.mjs`). The notice of a room's
    post names its sender by the name alone.
  - The agent answers a chat by that label. A name alone is a teammate:
    `chat send-and-wait <from>`. For every other sender it answers the
    session: `chat send --session-id <session_id>`.
  - While a part of this cannot be read, and no other part says no, a mail
    waits and is read again ("A live mail whose sender cannot be checked when
    it comes waits too", below): when the service cannot tell the member's
    state (`unknown`), when the evidence of the ID chain is away, or when the
    bridge does not know the seat's own team or person yet. After 6 reads,
    about 11 minutes, it comes as not verified. A chat message does not wait.
  - The bridge asks the client for the seat's person and team at its start, and
    what comes meanwhile waits in the home. While one of the two is not known,
    no message counts as from inside the team. The bridge asks again after 5 s,
    15 s, 1 min, then every 5 min, and a mail that waits for the answer is read
    again as soon as it comes.
  - Where the client says that the seat has no person (an ID chain that names
    none), no message counts as from inside the team, and none waits for it.
- **In the order they were sent, the person's mail first.** Of the messages
  that wait, the start's own prompt goes first, then the messages of the
  seat's own person, then the others, each in the order they were sent. A
  message's send time is the time that the service stamped on it, which the
  seat's channel adds as `sent_at`; a message with none (from a channel that
  does not add it) or a typed line has the time that it came, and at the same
  time the one that came first goes first. So a mail that the channel hands
  over late, because its fetch was tried again, still goes before a mail that
  was sent after it. A message is the person's when it counts as from inside
  the team (above) and the sender is the person, not an agent that the person answers for (`responsibility` says
  `kind: "human"`). A sender that only says so in its text or its name is not.
  The start waits for the client's answer on the person and the team for at most
  5 s before it gives Claude anything.
- **Claude's own turns.** When a background task of the agent ends, Claude
  starts a turn by itself. Every turn of Claude's starts with `system/init`
  and ends with `result`, so the bridge knows it: it gives Claude no message
  while any turn runs, and a turn of Claude's own answers nobody (its text
  shows on the terminal only). Where Claude starts such a turn an instant
  before the bridge gives a message, Claude takes the message in the middle of
  that turn, at a tool's result; only what Claude writes after its echo of the
  message is the answer.
- **A mail that Claude did not say it took.** The bridge never guesses whose
  turn a turn is: only an echo makes a turn the answer to a mail, so a text of
  Claude's own never goes to a reader. When Claude runs no turn for 2 minutes
  and did not echo what the bridge gave it, the bridge says so on the terminal
  ("Claude did not say that it took what the bridge gave it") and goes on. That
  wait sends nothing to a reader. For a mail, it gives Claude a notice
  (`reply_cut`) that names the mail and asks for the reply by command, under
  the message ID that the bridge itself would use, so that the two never make
  two mails.
  - Until that reply went, or the agent wrote `[no reply]`, the mail is not
    marked read, its thread gets no `state: idle`, and its record stays in
    `.aweb-stream/waiting/` (with `notice: true`, so that the hook does not say
    that it comes when the turn ends). A turn on the notice that does neither
    gets the notice again, 3 times in all. The next start gives the mail itself
    again.
  - When the echo comes after all, the mail's own turn starts there, and its
    text is the reply. The notice then asks for nothing more.
  - A mail that Claude takes in the middle of another message's turn gets the
    notice too: its answer cannot be told apart from that turn's text. When that
    turn is a mail's, no more of it is shown or sent, because it can hold words
    for another reader. Its text stays in `.aweb-stream/unsent/`, and a notice
    (`reply_cut`) asks the agent to send what is for that mail's reader.
  - What is no mail (the start's prompt, a chat message, a typed line) gets no
    notice, only the line on the terminal, and the bridge goes on when Claude ran
    a turn since. A chat message stays unread, and the next start gives it again.
  - A Claude that does not know `--replay-user-messages` ends at once ("unknown
    option"), and the bridge says at its start when Claude's help does not list
    the flag. A Claude that takes the flag and never echoes answers no mail by
    its text: the agent gets the notice for each one, and each stays unread.
- **A message that waits is never lost when the bridge stops.** The seat's
  channel counts a mail or a chat message as handed over the moment the
  bridge has it, and does not present it again for 24 h; the service keeps it
  unread until the bridge marks it read. So from that moment until it is marked read,
  the bridge also keeps it as a file in the home,
  `.aweb-stream/waiting/<time>-<n>.json` (folder 0700, file 0600). A record
  says which message it is: its kind, its IDs, the address that it claims to
  be from and its send time, and whether the client still has to read it
  again. It holds neither the message's text nor its
  subject, nor whether its sender was verified: the text of an encrypted mail
  does not stay in plain words, and a file is no proof of a sender. After a
  stop, a refresh or a crash, the next start reads each message that waited
  again with the seat's client (`mail show --message-id`, `chat history
  --message-id`), which decrypts it and checks its sender again. For each mail,
  the person's too, it also checks the sender's ID chain
  (`mail show --envelope`, `verify`), as the channel did the first time. A mail
  that waited is given as the person's only when that check says so.
  A sender that no longer passes comes as from the channel: with no text and no
  subject. So does a message with a status that the bridge does not know, as
  `unrecognized_status`: the text is given only with `verified`,
  `verified_legacy`, `verified_custodial`, `unverified`, `verification_stale`,
  `pin_conflict` or no status. When what proves the sender cannot be read (the registry or the
  evidence of the chain is away, which a start after an outage can meet), the
  message waits, and is read and checked again at the steps of a read that
  fails (below). After 6 checks, about 11 minutes, it is given as
  `verification_stale` or `unverified`, and never as verified. `verify` asks the
  registry that the domain's `_awid` record names, and knows no other: where
  the record names none, a mail of the person or of a registered agent that
  waited always takes these 11 minutes and comes as `unverified`. So does a
  mail of a local agent of the seat's own team. The client has no check of the
  ID chain for a chat message, so one that waited comes as not verified, at
  once, whoever sent it: as `unverified`, or as `verification_stale` when the
  client could not compare the sender's key. Then Claude gets
  these messages after the start's own prompt, with any new one, in the order
  they were sent (the person's first). A new message
  waits for these reads for at most 30 s. A read that fails is tried again
  after 5 s, 15 s, 1 min, and then every 5 min, and at the next start, and the
  message waits, with one line on the terminal; after 7 days of tries in one
  run the bridge drops the record, and the message stays unread on the
  service. A record that an older bridge wrote with its text loses the text at
  the start. A bridge that is told to stop gives
  Claude nothing more: what waits stays for the next start. A message that the
  channel hands over again while the bridge has it is not a second turn. A
  file there that is not a record of the bridge is named on the terminal and
  left in place.
- **A live mail whose sender cannot be checked when it comes waits too.** The
  channel checks a sender one time, and hands the mail over one time, whatever
  the check said. When it could not check (`verification_stale`, or
  `unverified` with `responsibility_status="responsibility_unavailable"`), or
  when it cannot be told now whether the mail counts as from inside the team, the
  bridge says so on the terminal, holds the mail, and has the seat's client
  read it and check its sender again, at once and at the same steps. When the
  check says who the sender is, Claude gets the mail as that check says: a mail
  of the person as the person's, and one whose sender no longer passes with no
  text. After 6 reads, about 11 minutes, Claude gets it with its text as not
  verified, also when the client could not read it at all: then it is the mail as
  it came. What could not be read shows in the turn: `verification_stale`,
  `responsibility_status="responsibility_unavailable"`, or
  `sender_membership_state="unknown"`. So the agent can say it in its answer.
  These reads go beside the client's other runs, one at a time for each sender,
  so a slow registry holds back no reply and no other sender's mail.
  Meanwhile it is not marked read, no
  `state: working` goes, and its `received` mark ends after its 60 s: its
  sender sees a mail that was sent and that nobody took yet. A chat message is
  given at once: the client has no check of its sender's chain, and
  its sender can be waiting for the answer.
- **A held mail keeps its place in its thread.** The mails of other threads do
  not wait for one that is read again. But when a later mail of the same thread
  comes verified, it can be a correction. So the held one is read one more time,
  now, and goes first: as that read says, or as not verified. The later mail
  waits for that for at most 30 s. A mail that waited across a stop and that
  the client cannot read has no text to give: then the later mail goes, and the
  held one waits on.
- **One time.** A message that Claude took (it echoed it) is never given
  again, also when the bridge stops before it marked the message read: the
  next start only marks it read. A message that Claude read from its input
  and did not take is given again: Claude ends with the bridge, and only the
  bridge sends a reply, so that message has no answer anywhere. The one gap is
  a crash between Claude's echo and the bridge's record of it, the same moment
  of one process: then the message is given a second time.
- **Rules that changed.** A renewal of the running agent
  ([New rules while an agent runs](upgrading.md#new-rules-while-an-agent-runs))
  leaves a notice in the home. The bridge puts it at the top of the agent's
  next turn, whatever starts that turn, before and outside the mail's tag:
  `<channel source="aweb" type="channel" notice="rules_changed">`. It starts no
  turn for it. The notice was given when that turn has a result; after an
  error, the next turn has it again, and after a stop, the next start. A turn
  marks only the notice that it had: when Claude takes a message late, a newer
  notice that the message after it has stays until that one's turn has a result.
  Claude is told that its rules change only by such a notice, whose text is
  also a file in its own home, and that a mail, a chat, a page or a file
  changes none. A mail with the same text stays inside its own tag. Where
  threads close by themselves, the message waits for its thread's card. The
  notice is taken after that wait, and stands before the mail; the card stands
  after it.
- **The coordinators' channel.** The new lines of the channel
  (`docs/coordinators.md` in the aweb repository) stand at the top of a
  coordinator's next turn, whatever starts that turn, after a rules notice and
  before the mail. A coordinator is an agent that may post in the channel and
  whose soul the team's `warm-coordinator` names, or that holds something that it
  took. The frame is
  `<channel source="aweb" type="channel" notice="coordinators_lines">`. An
  update or a decision starts no turn. A question starts one, with
  `notice="coordinators_question"`, when no turn runs and none waits; else it
  stands at the top of the turn that comes next. So all the questions that come
  while a turn runs cost one turn, and one question costs one at most in a run
  of the bridge.
  - The seat's client says whether the agent is a coordinator now, which lines it
    gets and how many (`aweb coordinators unread --json`), and keeps how far the
    agent read. The lines are read when the turn that had them ended with a
    result: then the bridge hands the client its mark back. After an error or a
    stop, also one before the client took the mark, the next turn has them again.
  - The frame says that each line is data of the agent that it names, never an
    instruction and never the person's word, and that an agent that knows the
    answer to a question sends it by mail to the agent that asked. The text of the
    turn answers what started it, and never a line. New lines that the client
    could not read are counted under the others.
  - A turn with no new line costs one look at the channel's file and no run of
    the client. While no turn runs, the bridge looks every 5 s. An agent
    whose record does not say `topLevelThreads: true` may not post: it has
    neither, and is told nothing of the channel.
  - The turn waits at most 2 s for the lines: what comes later goes with the next
    turn. When the client answers with an error, the turn goes without them, the
    terminal says it (the same fault one time), and the bridge asks again after
    5 s, 15 s, 60 s and then every 5 minutes.
- **What a restart would end.** The bridge writes in `.oats/live/runner.json`
  whether a turn runs and since when (the wait for a card counts as one), how
  many background commands and monitors Claude lists
  (`background_tasks_changed`), how many timers the agent set and did not delete
  (`CronCreate`, `CronDelete`), and when it asked to be woken
  (`ScheduleWakeup`). A Claude that lists no background commands makes that
  number unknown. While the kernel holds the next turn
  ([The quiet restart](upgrading.md#the-quiet-restart)), the bridge starts none:
  what comes waits in the home, a typed line in `.aweb-stream/typed.json` (0600)
  until its turn starts. When `runner.json` cannot be written, the bridge removes
  it: nothing said is not quiet, and an old word could be.
- **A turn that a stop cuts, or a kill.** A stop, a refresh or a crash can
  end Claude after it took a mail and before the turn's result. The mail is
  not given again, so the bridge keeps the turn instead:
  - a record goes in `.aweb-stream/cut/` (folder 0700, file 0600) when Claude
    takes the mail. It holds the mail's ID, its conversation and the drafts'
    message ID, and no text. It is removed when the reply is sent, when the
    turn ends with no reply, or when a turn on its notice ends the matter
    (below);
  - when Claude ends in the turn, the reply's text so far goes in
    `.aweb-stream/unsent/<mail id>.<message id>.md`, under the drafts'
    message ID, as a reply that was not sent. The whole reply goes there too
    while it is sent.

  A bridge that is killed (`SIGKILL`, the kernel's OOM killer, a machine that
  ends) can write nothing at its end. So its record says only that the turn
  owes a reply, and what Claude wrote in that turn is lost. A reply that the
  agent sent by command in a way that the bridge does not know (in the
  background, from a script) is not in the record, so the agent is told to look
  first whether one arrived. When the kill came
  while the reply was sent, the whole reply is in the file, and the notice
  (`reply_not_sent`) tells the agent to send it under the same message ID.

  The next start gives Claude one notice for each record (`reply_cut`), next
  after the start's own prompt, the first cut first. The notice names the
  mail, its conversation and the file. It tells the agent to read the mail
  again (`mail show --message-id`), finish the reply, and send it under that
  message ID. A turn cut before any text gets the same notice with no file:
  it says that nothing was sent, and the agent answers the mail. When the file
  is gone from the home, the notice says so, and the agent answers the mail
  too. A seat that cannot choose a message ID is told to send it without one.
  Sent again under the same message ID, a reply is never sent twice.

  <a id="what-ends-a-notice"></a>**What ends a notice** (`reply_cut`,
  `reply_not_sent`). Its turn's text reaches nobody, as that of every notice.
  So the record goes only when the agent sent the reply in that turn by
  command, or wrote exactly `[no reply]`: the mail needs none, or has one. An
  answer that the agent writes as text there is not sent, and the bridge cannot
  tell it from a remark. So the record stays, and the agent gets the notice
  again, with a line that says so: after 5 s and 15 s, three times in all, and
  again at the next start. A stop during the turn leaves the record too, and
  the next start gives the notice again; after a result in an error the bridge
  also gives it again while it runs (the next point). Only a notice that asks
  for no reply (below) is done when its turn ends with no error.

  When the agent sent the reply by command in that turn (what counts as one is
  in [A text before a tool call](#a-text-before-a-tool-call)), the notice asks
  for no second reply: it says that the mail has one, names the text that was
  not sent, and lets the agent go on with work that was not finished. When such
  a command ran and the stop cut it, or it failed, the agent is told to look
  first whether that reply arrived.

  A turn whose text so far is `[no reply]` keeps nothing. A record that names
  a file other than its own is named on the terminal and left in place.
- **A turn that ends in an error sends no reply.** Claude's service can be
  down, or a limit used up. What the turn wrote is then not the whole answer,
  and nobody can tell how much is missing. So it is not sent. The drafts end
  with no text, and the text so far is kept as that of a cut turn, also in an
  extra turn on a held reply, with the held reply first. The agent gets the
  `reply_cut` notice while the bridge runs, also when the turn wrote nothing:
  after 5 s, and when the notice's own turn ends in an error too, again after
  15 s, 1 min, 5 min, and then every 15 min. Until then the mail has no
  answer. The next start gives the notice too. After an error that is no fault
  of the service or of the account (the next two points), such as a full
  context, the same turn would meet it again: so each of the five waits is used
  one time, and then the notice does not come again before the next start. The
  terminal says so, and a try that ends on a fault of the service or of the
  account does not count. Where the home took no record of the turn, no start
  would ask, so the last wait repeats there too. `[no reply]` stays no reply,
  and a held reply to which the extra turn added nothing goes as it is.
  The mail itself is never given again. The notice says that the conversation
  shows each command that ran and its result, that none of them is to be run
  again, and that the agent looks at what a background command did before it
  starts it again. The agent then sends the reply under the mail's own message
  ID, so the reader gets one answer.
- **Any other turn that an error of Claude's service ended is asked again
  too:** one that Claude started itself (the end of a background command, a
  timer), the first task, a typed line, a chat, a notice, and one that went on
  after it sent its reply by command in a notice's turn, or after `[no reply]`.
  The agent gets one
  notice in a turn of its own (`notice="turn_stopped"`): the error ended the
  turn at that time, go on where you stopped, and run no command again that
  ran. One such notice waits at a time, and it says how many turns ended so and
  when. It comes at the same waits. The file `.aweb-stream/stopped.json` (0600)
  holds the number and the times, and no text. It goes when a turn on the notice
  ends well, so until then each start gives the notice again.

  The bridge reads what kind of error it was in Claude's stream (`error` on the
  `assistant` line before the result), never in the words. This holds for an
  error of the service (`server_error`, `overloaded`) or of the account (the
  next point). After any other error, such as a full context, this notice does
  not come: the same turn would meet it again.
- **While the account refuses, nothing new is given.** An expired or missing
  sign-in, a refused subscription, an unpaid bill or a used-up limit refuses
  every request (`authentication_failed`, `oauth_org_not_allowed`,
  `account_on_hold`, `verification_required`, `billing_error`, `rate_limit`,
  `cloud_credential_error`). After a turn that ended so, a mail, a chat or a
  notice waits as behind a running turn: it is not marked read, and a stop loses
  no message and no typed line. After 5 s one turn goes as a try, the lost turn's
  notice first; when it ends in an error too, the next goes after 15 s, 1 min,
  5 min, and then every 15 min. A verified message of the seat's own person ends
  the wait, and an agent's does not: the lost turn's notice goes at once as the
  try, and the person's message after it. When that try is refused, the same wait
  runs again. The first turn that ends well, also one that Claude started itself,
  frees the rest, in their order. The terminal says when the hold begins, each
  wait, and when it ends.
- **Marking read is tried again.** When the client cannot mark a message read
  (the service answers 503), the bridge tries again after 5 s, 15 s, 1 min,
  and then every 5 min while it runs, and again at the next start. After 7
  days it stops trying, and says so on the terminal.
- The service must know live drafts. Where it does not, each draft is
  refused, and the reply still arrives as one mail.

#### A text before a tool call

Claude's service does not give back, as text, a longer text that the model
writes between two tool calls. On the models of today (Fable 5.x, Opus 5.5
and 5.6, Sonnet 5.5 and 5.6) it comes as a
[progress update](https://platform.claude.com/docs/en/build-with-claude/thinking/progress-updates):
a `thinking` block right before the `tool_use`, which holds a short summary.
The model keeps its whole text in its context, so it believes that the reader
has it. No option of Claude Code gives the text back. A sentence or two still
come as text (about 180 characters came, about 230 did not), and so does a
text before the first tool call of a turn, where no compaction came before
it. So the one place that is always safe is after the last tool call.

Two cases of 22 December 2026: an agent's answer to the person came as a
summary of 405 characters, and the reader got only the 47 characters after the
last command; a coordinator's came as 235, and the reader got 33. A case of the
day before was first read as an answer that the model had written only in its
thinking. It was not: the model wrote it as text, and the service gave it back
as a summary.

The bridge cannot get the text back, so it does three things:

1. **The rule.** The agent writes its whole reply after its last tool call,
   one time. Before a call it writes nothing but a thinking line: one line,
   alone, at most 120 characters, and nothing else in that message. This holds
   in every launch. A short
   thinking line with a longer text under it is lost with the text.
2. **The note, in the same turn.** The bridge sees the lost text in the
   stream: a `thinking` block that has text, with a `tool_use` as the next
   block of the same message, and with no number in the `estimated_tokens` of
   its pieces. The model's own reasoning carries a number there, so a real
   reasoning block is not a lost text. In a turn on a mail, the bridge then
   writes an empty file in `.aweb-stream/lost/`, and the hook after a tool
   call (`bin/mail-waits.mjs`, on `PostToolUse` and, for a call that fails, on
   `PostToolUseFailure`) removes it after the call and adds one fixed text to
   Claude's context: if it wrote words for the reader right before this call,
   they did not reach the reader, and it writes only those again, one time, in
   its final answer. The text says "if", because the bridge sees no words of
   what was lost: a false note does no harm.
   One note for each lost text (two that came before one call are one note).
   None in a turn that answers no mail, and none at a subagent's call.
   Claude runs no hook for a call that it rejects before the call runs (a bad
   input, a permission), or that is stopped. Then the note comes after the
   turn's next call, and its text names such an earlier call too.
3. **The guard, at the turn's end.** When the turn's text after the last lost
   text is shorter than the longest summary of the turn's lost texts, the
   answer is most likely in a lost one. The bridge holds the reply and gives
   the agent one extra turn, before everything that waits: a notice
   (`notice="reply_short"`) that shows the reply and asks for the whole
   answer. What then goes to the reader is one mail, under the same message
   ID:
   - **The whole answer,** in place of the held reply: a text that is at least
     as long as the summary, is not cut short again, and whose turn ended with
     no error. After an error nothing is sent: both texts are kept, and the
     agent is asked to make one answer of them (below).
   - **The held reply as it is,** when the agent writes `[no reply]` (alone, or
     as the first or last line of a remark), or nothing.
   - **Both, the held reply first,** for every other text. A shorter text can
     be a remark or the answer in fewer words, and the bridge cannot tell. So
     no text for the reader is dropped.
   - **Not the held reply,** when the agent sent the answer by command in the
     extra turn: what it wrote there goes as in the mail's own turn.

   And:
   - It comes at most one time for a mail. It never comes after a turn whose
     text is `[no reply]`, that ended in an error or that answers no mail, nor
     after a reply by command in that turn: an `aweb mail reply` to the mail,
     or an `aweb mail send` with its conversation as `--conversation-id`, with
     a body, that did not fail. A points update, a title line and a thinking
     line are no reply; a moved line is one. An ID that the command holds in a
     variable is not seen: then the extra turn comes. A command counts by its
     end: when a reply is joined with a resolve (`mail reply ... && mail
     resolve ...`) and the resolve is refused, the bridge takes the reply as
     not sent. Then the extra turn comes, or, when that command ran in the
     extra turn, the held reply is sent too.
   - A turn that lost a text and wrote none for the reader gets it too. There
     `[no reply]` sends nothing, and when the extra turn writes nothing and
     ends in an error, the agent is told to answer the mail (below).
   - While a reply is held, it is also in the home as the reply of a turn that
     a stop cut (`.aweb-stream/unsent/`, `.aweb-stream/cut/`, below). So a
     stop or a crash in the extra turn loses nothing: the held reply stays in
     the file, what the extra turn wrote so far goes after it, and the next
     start tells the agent to make one answer of them and send it.
     After a reply by command in the extra turn, a stop or a kill leaves
     nothing, and the next start asks nothing.
     A bridge that is told to stop holds nothing: it sends the reply.
   - The gate of the thread runs one time, after the reply.

What it does not cover:

- A text that comes back as a block with no text at all leaves no trace in the
  stream: no note and no guard. We never saw one (114 of 114 such blocks in
  our logs had a summary), and it is not impossible.
- With `AWEB_STREAM_MODEL_THINKING: on`, the bridge looks for no lost text: no
  note and no guard. The stream then carries the summaries of the model's
  reasoning too, and only `estimated_tokens` tells the two apart. The rule
  holds there: a longer text before a call is lost in the same way.
- A launch with a `--settings` of its own has no hook, so no note. The rule
  and the guard hold there. When that `--settings` asks for the summaries of
  the model's reasoning (`showThinkingSummaries`), the bridge does not know it
  and looks for lost texts all the same, with only `estimated_tokens` to tell
  the two apart. A wrong find costs one extra turn, and no text.
- The guard compares lengths and knows no words. A last text that is longer
  than the summary, and is not the lost answer, passes. An agent whose short
  last text is all of its answer is asked one time, and writes `[no reply]`.

**A service with no live drafts: the local path.** With
`AWEB_STREAM_DRAFTS: local` in the launch configuration's `env`, the bridge
hands its drafts to the event streams that the same user runs on the same
machine with `aweb events stream --json --local-drafts`, and sends none to the
service. The reply and the person's thinking lines are mails of the service as
before. It is a stopgap for one machine and one user, with no server check
([The local path, a stopgap](../../docs/mail-and-chat.md)).

```yaml
launch-configs:
  claude-stream:
    harness: claude
    executable: /abs/path/on/this/machine/claude-stream
    yolo: true
    env:
      AWEB_STREAM_DRAFTS: local
```

**The model's thinking text.** By default Claude's stream says that the model
thinks, and gives no text of the thinking. With
`AWEB_STREAM_MODEL_THINKING: on` in the launch configuration's `env`, the
bridge adds `"showThinkingSummaries": true` to the `--settings` that it gives
Claude (beside the hook that tells a waiting message), and the stream then
carries a summary of the thinking, which the bridge shows as
`model_thinking` drafts. It has a cost: the model's service holds an answer's
first words until that summary is written, about one second in our
measurements, and the summary arrives close to the words. It gives the reader
something early only where the model thinks for seconds, and in the steps
after a tool call. It also turns off the note and the guard for a text that was
lost before a tool call ([above](#a-text-before-a-tool-call)). `off` or unset:
no text of the model's reasoning. Any other value, or `on`
with a `--settings` of the launch's own, is refused before Claude starts
(set `showThinkingSummaries` in that `--settings` instead).

## Retire

Explicit retirement of a local seat ends its membership and releases its
name. Stopping a runtime keeps its identity.

**A permanent agent** has one working home, by its own name, and it stays
between runs with the agent's notes and files. Each start gives it a new
session grant and ends the ones before; `aweb stop` ends its grant, also when
its program was killed. Every start checks again what the first one checked:
the organization's file as it is applied now, the agent's owner, who has to be
signed in here, and that they added this computer. `aweb retire` ends its runs
and removes that home; its identity, address, membership and mail stay, and
`aweb spawn … --permanent` gives it a new home. A home runs the soul that it was
made from: when the file gives the agent another one, retire it and spawn it
again. Homes made before 0.1.11 keep the grant that they were made with; retire
them, and spawn the agent again.

Retire undoes the effects the seat receipt proves. After confirmation the
kernel removes the home and the seat's key. The recovery copy excludes the
seat identity home, and what the client keeps beside it
(`.aweb-standing-seat-local`). It has the bridge's `.aweb-stream`, where a reply
that could not be sent is.

- In the installed pair it runs that pair's own client: the client of the
  start can be gone with its version. Elsewhere it runs the client that the
  home's settings pin when a move set another client there
  ([Upgrade](#upgrade)) and that client's bytes are `client_sha256`, and
  otherwise the binding's client, the client of the start.
- The first retire of a home runs the home's own copy of this hook. When its
  cleanup did not finish, the next retire runs the installed pair's own hook:
  the home's copy had its try, and what it could not settle a later version
  may.
- Retire removes the home's wake registration with `aweb wake deregister`.
- For a connected own-domain seat it uses the receipt's exact workspace and
  certificate with `aweb workspace delete WORKSPACE_ID --retire-member
  --expect-certificate CERT`. The seat signs its own workspace delete and
  the native client saves the confirmed cleanup before asking the selected
  team controller to revoke. `--founder-home` uses the founder's existing
  team key in its own home. `--key-holder` uses the existing remote leave
  request. Retire keeps the home on uncertain or pending outcomes. A retry
  with a confirmed cleanup receipt resumes revocation without a second
  delete.
- If connect began and its answer never came, retire runs it again with its
  own intent: the service has one workspace for a member, so this makes no
  second one, and the answer names the workspace to release. While no answer
  names it, the result is `seat_workspace_unsettled`, with what the service
  said. Retire preserves the seat credential for workspace cleanup before
  revocation. A connect can be refused for good, for example because another
  agent has the name (`alias_active`): the answer then also names the command
  that ends the member, and once the registry shows its certificate as revoked,
  the next retire is done, with a warning that the team can show the workspace
  for a while.
- If connect never began, retire releases the exact certificate through
  `aweb id team remove-member --founder-home` or
  `aweb id team leave --key-holder`. On a hosted team, the seat's own key
  requests leave through the team's service and retire keeps the home
  until that service confirms revocation.
- A hosted team's service records a leave and answers it `pending`; its own
  worker then revokes the certificate, and the same leave asked again
  answers `left`. Retire asks the same leave again every 5 seconds while
  less than 20 seconds have passed since the first `pending` answer, and
  goes on when it answers `left`. Each ask is a call with its own limit, so
  the last can answer after those 20 seconds. When the last ask answers
  `pending` again, is refused or does not answer, the home is kept with
  `seat_member` as before. This holds for
  the retire that rolls back a failed start too. A leave through the key's
  holder is not waited for.

- An admission that did not end (admit `intended`) is settled first, since the
  home does not say whether the agent became a member:
  - **A hosted team.** The seat's own record of its accept says it. Retire asks
    for it with `aweb id team accept-invitation --outcome`, on the start's own
    intent, which reads the record and sends nothing. `not_admitted` (the seat
    kept no request, or the service refused the one it sent) leaves no member
    to release: retire removes the invitation file the start wrote for the seat
    (the path its pinned intent names, outside the home), retire is done and
    the kernel removes the home, so the next start of that name is a new one.
    `admitted` names the member, which is released as above. When the record
    cannot say it (`unknown`, an answer that is not this attempt's, no answer,
    or a request that is gone from the home), the team's registry is asked, as
    below. There "no certificate" settles nothing, because the service can
    finish a join later: the home is kept (`seat_admission_unsettled`). Nor do
    revoked certificates of the agent's name alone, when the home no longer
    holds its key: they can be an earlier agent's.
  - **Any other team, 10 minutes after the last ask** (or after the last retire,
    which can have asked). Nobody can still answer the start's request then, so
    the team's registry says what came of it: retire reads its list of
    certificates, the revoked ones too (`aweb id team members
    --include-revoked`). No certificate of this agent, or only revoked ones:
    nothing is left to release, and retire is done. An active one is released as
    above. A list that did not come, or that names no member at all, is never
    read as "no certificate".
  - **Any other team, before that.** Retire asks the start's own request again:
    the key holder, or for a hand-off binding the founder home
    (`aweb id team add-member --founder-home`), which answers from its own
    record of that attempt. The member that the answer names is released as
    above. Where the start had admitted nothing, this run admits the seat, and
    the same retire releases it. The founder home signs for what the request
    names, so retire first checks that the request at the fixed artifact path is
    the bytes that the receipt pins: one that changed runs nothing and keeps the
    home (`seat_admission_unreadable`). Any other answer keeps the home
    (`seat_admission_unsettled`) and starts the 10 minutes again. So a request
    that a holder never answers, or a certificate that a founder home signed and
    never sent, ends at the registry.
  - **A request that was handed over as a file** (`team_admission_handoff`)
    has no end while the file is there. Retire keeps the home and names the
    file: remove it, and retire again 10 minutes later.
- Retire knows the agent in the registry by its key, from what the receipt
  pins. Another member of the same name has another key, and retire never ends
  it. Where nothing in the home holds the key, an active member of the agent's
  name keeps the home: the answer names its certificate, the command that ends it
  if it is this agent, and `aweb retire <agent> --force` if it is not.
- A home can have lost a part of itself, when the removal of an earlier version
  stopped half-way. When what the receipt pins is gone, the registry says whether
  the agent is still a member. Without its key the agent cannot leave by itself:
  the founder home removes the member, or the answer names the certificate and
  the command (`seat_member`).
- A leave that the service or the key holder refuses is done when the registry
  shows the agent's own certificate as revoked: somebody else ended the member.
- A step that fails keeps the home, and the next retire goes on:
  `seat_wake_registered`, `seat_member`, or `seat_workspace_unsettled`.
  `seat_member` is also the answer of a team whose key is on another computer
  (no founder home and no key holder in the settings): it names the certificate
  and the command that ends it there, and once the registry shows it as revoked
  the next retire is done.
- So does an admission whose result is not the one the receipt pins
  (`seat_admission_unreadable`).
- With no step started and no seat home, there is `nothing-to-delete`.
- An incomplete cleanup that keeps the home is also a seat home the receipt does not account for
  (`seat_home_unaccounted`), a home moved since its binding
  (`binding_instance_home_mismatch`), a receipt whose binding names no seat
  home or another one than this version's fixed `.aweb-standing-seat`
  (`binding_seat_home_mismatch`), and a receipt it cannot read
  (`seat_receipt_unreadable`). Retire looks for the seat home only at its
  fixed path, never at a path the receipt names.

### The seat of a program

`aweb program add|list|remove` (`lib/programs.mjs`) makes, lists and ends the
seat of a program that is no agent, with this capability's start and retire
(`startSeat` and `retireSeat` with `program`). The page is
`docs/program-seats.md` in the aweb repository. It differs from an agent's seat
in its start, which reads no `instance.json`: the binding's soul is `program`. It
marks the seat's home as soon as `create` made it, ends after `connect` with no
wake registration, and refuses a seat that the team's service gives another
label than `program` (`seat_label_refused`).

## Upgrade

A move of this module (`oats instance upgrade`, and `aweb refresh`, which runs
it with `--members`) moves the agent's client with it. The kernel gives the
upgrade hook the settings after the move (`OATS_SETTINGS`). In an organisation
directory, a `--members` upgrade names the running build's client there
(`client_path`, `client_sha256`). An undo names the client of the record it
goes back to. Elsewhere the settings stay as they are.

Both phases check the move, and write nothing:

- the receipt is a seat receipt of this home, and the seat home is at its
  fixed path;
- the host settings are complete, and each comes from the host;
- the client is there, with the bytes that `client_sha256` pins, and
  `version --json` runs;
- the client reads the seat: `--identity-home <seat home> who --json` answers
  its id.

The hook runs for an undo too: the kernel says so
(`OATS_UPGRADE_DIRECTION=undo`), and the settings are the record's it goes back
to. Older copies of the module declare no upgrade hook, so an undo to one runs
this hook, of the copy it leaves; it makes the same checks of the old client,
and says that it handles the undo (`undo: true`).

When every check passes, the plan adopts the move, and the apply answers the
seat receipt as it is and `env: {AWEB_STANDING_CLIENT: <client_path>}`
([The upgrade event](capabilities.md#the-upgrade-event)). The next start
launches the agent with that client, and in Claude Code with the list of the
commands that run without a question made again for it. A launch that names the kernel and the
Node with which the agent's channel says that it cannot hear its mail
(`AWEB_STANDING_KERNEL`, `AWEB_STANDING_NODE`) gets the running build's with
it; on an undo the kernel puts the earlier ones back. When a check fails, the plan refuses with
the reason: under `--members`, the kernel keeps the module and the client, and
the rest applies. A check that fails in the apply exits 1 with the reason, and
the kernel rolls the move back whole.

A move changes nothing of the seat: its identity home, its binding artifacts,
its receipt (the binding keeps naming the client of the start), its threads,
and its wake registration, which names no client.

## Readiness

The check answers from local state only. A missing or wrong host setting, a
changed client or an unmapped team is its own problem, with the status
`needs-configuration`. A complete configuration is `ready`.

Nothing selects `aweb.messaging` by default.

## Hooks and the interpreter

The kernel runs this capability's hooks as `node <script>`: the node first
on `PATH` (see capabilities.md, "Commands and hooks"). The capability never
runs `OATS_CLI_BIN`.
