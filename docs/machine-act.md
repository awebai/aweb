# Machine act: `aweb.machine-act/1`

Status: **experimental public contract**, on `one-organisation` (aweb-aein.5,
aweb-aein.27). Owner: the aweb OSS servers lane. This document is the source of
truth for the request a machine's owner signs so that the machine starts or
stops an agent, or says what it runs, with nobody at its terminal; and for the
machine's signed answer. Its vector is
[`docs/vectors/machine-act-v1.json`](vectors/machine-act-v1.json), and its Go
authority is `cli/go/aweb/awid/machineact.go`, which regenerates the vector
byte for byte. The machine's half is `cli/go/aweb/cmd/aweb/machine_act.go`
(the checks and what each act runs) and `machine_act_service.go` (the record of
the service it asks, and the loop). The acts that sign a person in to a harness
on the machine have their own document,
[machine-act-harness.md](machine-act-harness.md) (aweb-aein.12).

The rulings are Protocol coordination's, on the cards aweb-aein.5 and
aweb-aein.27.

## The model

A machine is an ID whose parent is a person (`aweb machine add`). That person
is its owner. An act is the owner's instruction, signed with the owner's
current key, for exactly one machine. A service relays acts and answers. The
machine trusts nothing the service says: every fact that decides whether an
act runs is proved by the machine itself, from the act's signature and from
the registries, before anything runs.

The machine asks; nothing connects to it. Its wake service calls the service
named in its act service record, gives the answers it holds, and takes the
acts that wait for it.

## The three signed texts

Each is canonical JSON (`docs/vectors/canonical-json-v1.json`), signed with
Ed25519 over a prefix followed by the exact bytes. A signature travels as
standard-alphabet base64 **without padding**, exactly 86 characters. Times are
`YYYY-MM-DDTHH:MM:SSZ`, with no fraction and no offset. `request_id` and
`nonce` are lowercase UUIDs.

| Text | Prefix | Signed by |
| --- | --- | --- |
| act | `aweb.machine-act/1\n` | the owner's current key |
| answer | `aweb.machine-act-answer/1\n` | the machine's current key |
| list statement | `aweb.machine-act-list/1\n` | the machine's current key |

`act_sha256` is the lowercase hex SHA-256 of the act's prefix and bytes: the
same bytes the owner signs.

## The act

Every act has `v` (1), `type` (`aweb.machine-act`), `act`, `machine` and
`owner` (each a `did:aw`), `request_id`, `issued_at` and `expires_at`. The list
of acts is closed, and so is each act's field set: an unknown act, a missing
field or a field that is not the act's is `act_malformed`, before any network
read.

| `act` | Its own fields |
| --- | --- |
| `agent.start` | `team_id`, `soul`, `harness`, `name` |
| `agent.stop` | `team_id`, `name` |
| `machine.describe` | `reply_key` |

`expires_at` is at most 300 seconds after `issued_at`. The machine allows 30
seconds of clock skew at either end. `reply_key` is an X25519 public key, 32
bytes in unpadded standard base64 (43 characters). The patterns of `soul`,
`harness` and `name` are in the vector's cases. The sign-in acts are five more
entries of the list ([machine-act-harness.md](machine-act-harness.md)); a new
act is one more entry, and changes none of the checks below.

## The checks

The machine makes them in this order, and stops at the first that fails:

1. The bytes are an act of the closed list: `act_malformed`.
2. `machine` is this machine: `not_this_machine`.
3. `owner` is the parent in the machine's installed chain: `not_the_owner`.
4. The time is within the act's window: `expired`.
5. The owner's current key is read at the machine's registry, with the status
   of the machine's own chain: the owner is a valid person at that key, and
   the machine a valid agent under them. Both are kept for at most 60 seconds.
   `owner_key_unavailable` when they cannot be read, or when the owner's ID or
   the machine's is revoked: no act of a revoked owner runs.
6. The signature verifies under that key: `signature_invalid`.
7. The `request_id` is new. The machine keeps one record for each
   `request_id` it has seen, on disk, until 90 seconds after the act expires.
   The same bytes again get the kept answer, and nothing runs twice. Other
   bytes under a seen `request_id` are `replayed`. An act seen and not
   answered, because the service stopped while it ran, is answered
   `failed`/`interrupted` and is not run again.

A refusal at 1 to 6 is not kept: nothing proves the act is its owner's. It is
given once, and again only if the service lists the act again.

Then the act runs.

## What each act runs

### `agent.start`

1. **The owner is a member of the team now.** With the act the service gives
   `membership`: the owner's certificate in `team_id`, exactly as that team's
   registry serves it. It asserts nothing by it. The machine proves that the
   certificate is for exactly `team_id`, names the owner globally at the
   owner's current key, is registered, unrevoked and signed by the team's
   current key (the certificate's public status, read at that moment at the
   team's registry), and that the owner and the machine are still valid, by
   the status of the machine's own chain, read at that moment at its registry.
   An owner whose ID is revoked fails here though the certificate's own status
   still reads active. A failure is `team_not_allowed`, with the failing check
   in the answer's `check`: `membership_missing`, `handback_invalid`,
   `handback_mismatch`, `handback_digest_mismatch`, `member_mismatch`,
   `certificate_revoked`, `certificate_unregistered`, `team_key_not_current`,
   `certificate_bad_signature`, `registry_unavailable`, `owner_not_current` or
   `machine_not_current`.

   A private team's certificate is served by its registry only to the team's
   key, a member's key or the service's token, so the machine cannot fetch it;
   it is handed over and proved. A service holds the certificate only for a
   team whose key it holds. For a team whose key is on its founder's computer
   there is no `membership`, the answer is `membership_missing`, and the
   person starts the agent at the machine, signed in (aweb-aein.29).

2. **The directory.** A machine whose record names no organisation's
   directory, or the one the machine made, makes it in the home, named after
   the organisation's first label, with the definition a join leaves a person,
   or adds the act's team to its own definition; the record then names it. A
   definition there that is the person's own is never written: a team it does
   not list is `definition_team_unlisted`. A team no directory can be made
   for is `machine_start_directory`. A directory a person recorded elsewhere
   is used as it is, and a team its definition does not list is
   `team_not_allowed`.

3. **The agent.** No agent of that name: the framework's `spawn`, with the
   `request_id` as its idempotency key. One of that name, stopped, that this
   machine started with the same soul, harness and team: the framework's
   `start`. One that is running: `already_running`. Any other of that name:
   `name_taken`. The framework's own refusals `soul_unknown` and
   `harness_unsupported` are passed on. The outcome is `started`.

#### A start with nobody signed in

The framework's start asks the client who the person is, and reads their
membership of the team: `aweb id team fetch-cert --export`, as the person
signed in on the machine. A rented machine has nobody signed in. So the
machine hands the act to the start it runs: `spawn … --owner-act FILE`, and
the framework passes the file to that one question, `fetch-cert --owner-act
FILE --export OUT`. The framework believes nothing in the file and reads
nothing from it. The client answers from it only after proving all of this
again:

- the file is the one this machine wrote for that act, in the directory
  beside the acts it has seen in its wake service's store, of mode 0700,
  the file 0600: a copy elsewhere, or any other file, is
  `owner_act_not_handed`;
- checks 2 to 6 of [the checks](#the-checks), on the act in it;
- the machine has seen that act and has not answered it, which is to say it
  is running it now: otherwise `owner_act_not_running`. An act the machine
  was never given is in no seen store, and one it has answered is finished;
- the team asked about is the act's: otherwise `team_not_allowed`;
- the owner's membership, as in step 1, from the certificate in the file.

It then writes the same membership artifact a person's own read writes, and
names the act's owner as the person. The file holds the act, its signature,
the certificate and whether the service gave an invitation; none of it is
secret, and the invitation itself is not in it. The machine removes the file
when the framework's run returns. The boundary is the machine's operating
system user: while an act runs, any process of that user can ask for this
answer. That user already holds the machine's key, so it gains nothing. The start reads the team's server record
from the machine's home (`team_reader_home`), since no person is there to
read it. A `spawn` without `--owner-act` is as it was.

For a team whose key a service holds, the service gives an `invitation`
with the act, for a seat that does not exist yet. The start does not mint
one. The machine writes that invitation for the seat (`aweb team
invite-agent --owner-act FILE`, the act proved again, the team the act's,
the service the invitation's own), and when the seat accepts it (`aweb id
team accept-invitation --owner-act FILE`) the machine states, once, which
seat it is for:

```
"aweb.machine-act-seat/1\n" + canonical JSON of
{"v":1,"machine":…,"request_id":…,"token_sha256":…,"subject_did_key":…,"made_at":…}
```

signed with the machine's key, sent as `machine_statement` and
`machine_signature` beside the token in the seat's accept. `token_sha256` is
the lowercase hex SHA-256 of the invitation as the service gave it,
`subject_did_key` the seat's key, `made_at` the time of the first accept.
The machine signs it only for the act it is running, that act's invitation
and that act's name. The seat is the local identity every start makes; the
accept is otherwise the one a person-minted invitation takes, with the
act's name as the seat's alias. Before accepting, the client holds the
service's description of the invitation to the team, the service, this
machine as its creator, the owner, the act and its name. A later run of the
same accept sends the same bytes, and the service answers it as the first.

#### Why a seat was not admitted

When the service does not admit the seat, the seat's accept leaves a code
for the machine: one line, the code, in a file of mode 0600 beside the act
the machine handed to the start, in the same directory of the machine's own.
The machine reads it only when the framework's start has failed, as its own
private regular file and never through a link, and removes it with the act.
A code in the list below is the answer's: `refused`, with that code.
Anything else there is `failed`, `start_unexplained`: the machine passes on
no text it does not know. With no file, the failure is the framework's own
code, as before.

The accept leaves a refusal's code only when the seat's own record has
settled that the seat was not admitted: no request was kept, and so none
sent, or the service refused the first send of it. A seat that was not
admitted leaves no home on the machine: the framework's rollback asks the
same record (`aweb id team accept-invitation --outcome`, which sends
nothing) and removes the home, with the invitation written for it. So the
owner's next start of that name is a new start, with a new seat, a new key
and the invitation the service gives with it. Nothing on the machine is
retried.

A request that was sent and has no final answer settles nothing: the
service answered it with a wait and the start gave up, or the same request
sent again was refused, which says nothing of what the first send did. The
start then answers `failed`, `seat_admission_unsettled`, whatever code the
last answer carried. The seat's home is kept, as the framework keeps it,
and holds its name on this machine (below, "What a failed start left").

| `code` | The service's reason | Starting again |
| --- | --- | --- |
| `invitation_expired` | the invitation expired before the seat accepted it | can succeed as it is |
| `statement_stale` | the machine's statement was too old when it arrived | can succeed once the machine's clock is right |
| `invitation_revoked`, `invitation_unknown`, `invitation_already_accepted` | the invitation given with the act is not one the service takes | can succeed: the next start comes with its own invitation |
| `seat_key_already_a_member` | the seat's key already holds an invitation in the team | can succeed: the next start makes a new seat, with a new key |
| `name_taken` | the team already has a member of this name | the same answer while that member holds the name: start the agent under another name |
| `not_the_bound_machine` | the machine's statement is not under the key the registry shows now for the invitation's machine, or names another machine or act | the same answer unless what the registry shows of the machine has changed, as after its key was rotated |
| `human_condition_mismatch` | the seat's nearest person, as the registry shows now, is not the act's owner | the same answer unless what the registry shows of the machine's person has changed |
| `commitment_mismatch` | the seat the client built is not the one the invitation was made for | the same answer: a defect of the client, to report |
| `team_not_in_service_custody` | the service does not hold the team's key | the same answer: the holder of the team's key admits its seats |
| `malformed`, `possession_unproved` | the service could not accept what the seat's client sent it | the same answer: a defect of the client, to report |
| `admission_refused` | the client's own code, not the service's: the service answered the seat's admission as refused, and the client does not pass its reason on | a new start is a new invitation and a new admission: the same answer while its cause holds |

#### What a failed start left

When the framework's start has failed and no code of the seat's answers
it, the machine reads the framework's status once more and answers `failed`
with what is there:

| `code` | What is left | Starting again |
| --- | --- | --- |
| `start_left_nothing` | nothing: a step of the start failed after it began, as the seat's connect to the team's server after the service admitted it, and the framework took the start back whole, the seat's leave of the team at the service with it | can succeed as it is |
| `seat_not_released` | the home, which holds the name: the seat is a member of the team and has not been removed from it, as when the service answered its leave pending or did not answer | succeeds once the seat is no longer a member; until then the same answer |
| `seat_admission_unsettled` | the home, which holds the name: the seat's request to the service has no final answer (above) | succeeds once the service gives that request a final answer; until then the same answer |
| `start_home_kept` | the home, which holds the name, for a reason the machine has no code for | the same answer while the reason holds; the machine's log has the framework's words |

A framework's code other than `E_REQUIRED_HOOK_FAILED`, with nothing left,
is the answer as before, and so is any code when the status could not be
read.

A home is "kept" when the framework's status lists it with
`rollbackIncomplete`: its rollback, or a retire of it, could not complete.
The reason is the one the seat's retire gave the framework there
(`seat_member`, `seat_admission_unsettled`). The machine takes a kept home
of the start's name for that start's own only when the framework's marker
in it names that start: a marker a start's rollback wrote carries the
idempotency key the start was given (`spawn.idempotencyKey`), and the
machine gives every start its act's `request_id` as that key. A home of
that name another start kept, before this one or in its place, is not this
start's: when it took the name first the answer is the framework's as
before (`E_INSTANCE_NAME_TAKEN` is `name_taken`). For its own the machine
writes a record, `<name>.json` of mode 0600 in a directory of its own beside
the acts it has seen: the act's `request_id`, the name and the `binding_id`
of the seat the home was made with.

A start of a name whose home is kept reads the framework's plan of a retire
of that home (`retire <name> --plan --json`), which shows the home's marker
(`facts.rollbackIncomplete`) and has a revision that binds it. It clears the
home when all of these hold of the marker in that plan, and otherwise is
`refused`, `name_taken`, and runs nothing:

- the machine has its record of that name, the marker names the start the
  record names (`spawn.idempotencyKey` is the record's `request_id`), and
  the record's `binding_id` is that of the marker's seat;
- that seat is the machine's own;
- the marker says that start sent no launch (`spawn.launchDispatched` is
  `false`), and names this name. A marker that does not say, as one a
  retire wrote or an older framework's, is not cleared.

So a home of an agent that ever ran, one a person stopped and one the
machine has no record for are never removed by a start. The machine then
applies the framework's own retire under that plan's revision, with the
act's `request_id` as its idempotency key (`--plan-revision`,
`--idempotency-key`). The framework reads the plan again while it holds the
home's claim and refuses, having done nothing, when it is not the plan the
machine read: a home that took the name since has another marker or none.
Only the framework's receipt of that retire, for that name, revision and
key, saying the home was removed, counts as removed: then the start goes on
as a new start. Anything else, a refused plan, a retire that did not
complete, an answer that is not that receipt or none, leaves the home as
it was as far as the machine knows: no start is run, the record stays, and
the answer is `failed` with the code above of what the status then says
holds the name, or `framework_unanswered` when the status lists no such
home. Nobody runs a command on the machine for this: the owner's next
start asks again.

The team's service answers a seat's leave pending and completes it some
seconds later. The framework's rollback of a failed start asks the leave
again: 5 seconds after a pending answer, as long as less than 20 seconds
have passed since the first one. So such a start ordinarily leaves nothing
and answers `start_left_nothing`. Each ask is a call of its own with its
own limit, so the last one can begin just inside those 20 seconds and
answer after them, and the start's answer comes as much later as the asks
took. A home is kept, and the above applies, when the last ask did not
answer that the seat has left (it answered pending again, was refused, or
did not answer), or when the seat's request has no final answer.

#### What a start reads at the registry

A start runs the client in several processes: the machine's service, then
the commands the framework runs for the seat. Each needs the identity status
of the machine and its owner, and the registry allows one address 60 such
reads a minute.

Three of them create authority, and read that status at the registry
themselves, whatever was read a moment ago: the machine, before it runs the
start; the machine's approval of the seat's ID; and the seat's accept of its
invitation. That is a start in a team whose key a service holds. Where the
team's key is on this computer the seat accepts no invitation: the team's
key admits it (`aweb id team add-member`), and that admission is the third
read. Every other read is served by what a process of the machine
read in the last 60 seconds: the proof of the act in each process that is
handed it, the owner's membership for the start, `aweb who` and the
seat-binding preflight. The machine's processes keep that one answer in
`id-status/` in the machine's home, a private directory holding one file an
answer ([id-certificates.md](id-certificates.md) §4). A file there is used
only when it and the directory belong to the OS user running the client and
are closed to every other, and it is exactly what this client would have
written: otherwise the client reads the registry, as it does when there is
no file. `aweb who` and the preflight, which write nothing, read the
directory and leave nothing in it. Removing the directory loses nothing.

So a machine reads that status three times a start and at most once more a
minute: 19 starts a minute from one address (3 × 19 + 1 = 58 of the 60). The
team's server reads it once for each seat that connects, from its own
address.

### `agent.stop`

The agent of that name that this machine started in that team is stopped
through the framework's `stop`; the outcome is `stopped`. None of that name,
one already stopped, one this machine did not start, or one of another team:
`not_running`. A team the directory's definition does not list:
`team_not_allowed`. A machine with no directory: `no_organization_directory`.

### `machine.describe`

A read. It passes every check and the seen store as the others do: the page
asks with a new `request_id` each time. The outcome is `answered`, and the
answer's `sealed` is the body, sealed to `reply_key` and bound to this act
(`SealMachineAct` in `cli/go/aweb/awid/machineact_seal.go`, vector
`docs/vectors/machine-act-seal-v1.json`: to the page, this machine, this
owner, act `machine.describe`, this `request_id`). The body,
canonical JSON before sealing:

```json
{
  "agents": [{"name": "dev-1", "soul": "developer", "harness": "codex", "team_id": "main:example.com", "running": true}],
  "souls": [{"soul": "developer", "harnesses": ["codex", "claude"], "team_ids": ["main:example.com"]}]
}
```

- `agents` are the agents the framework's status lists in the machine's
  directory whose seat this machine issued: the same test `agent.stop`
  applies. An empty array means none.
- `souls` are the souls the framework offers there. `team_ids`, sorted, is
  the teams that offer the soul; a soul no team offers is not listed.
  `harnesses` is every harness an `agent.start` of the soul would take on
  this machine: the soul's own first, then the framework's others in the
  framework's order (the list follows the framework's, and grows when it
  does). The framework decides each: the machine asks it for its preview of
  the spawn a start would make (`spawn SOUL --harness HARNESS --preview`),
  which makes nothing, and lists the harness only when the preview takes
  it. So a harness is left out when the command the framework would run for
  it is not there, by the machine's launch configurations where they name
  one, and when the soul names a launch configuration of another harness.
  Only the framework's refusal of the launch leaves a harness out: a
  preview that does not answer, or fails for another reason, makes the
  whole describe `failed`/`status_unavailable`, never a shorter list.
  Whether a harness is signed in is `harness.login.status`'s to say, not
  this list's. A soul whose own harness the framework does not know is
  listed with none. The list is advice: `agent.start` checks again.
- A machine with no directory answers `{"agents": [], "souls": [], "reason":
  "no_organization_directory"}`. `reason` is present only then.
- A status that cannot be read is `failed`/`status_unavailable`, never an
  empty list. A body over 64 KiB is `failed`/`too_large`, and nothing partial
  is given.
- The machine reads the framework at most once a second for one owner, and
  seals what it last read to each act's own key. A describe runs nothing and
  changes nothing.

## The answer

`request_id`, `act_sha256`, `machine`, `outcome`, `answered_at`, and:

| `outcome` | With |
| --- | --- |
| `started`, `stopped` | nothing |
| `answered` | `sealed`, optional: unpadded standard base64 of the seal |
| `refused` | `code`, and optionally `check` |
| `failed` | `code` |

`code` and `check` match `^[A-Za-z][A-Za-z0-9_]{0,63}$`. A failure's code is
the machine's own (`interrupted`, `not_launched`, `framework_unanswered`,
`status_unavailable`, `too_large`, `start_unexplained`,
`seat_admission_unsettled`, `start_left_nothing`, `seat_not_released`,
`start_home_kept`) or the framework's, as it gives it, such as
`E_SPAWN_INCOMPLETE`. An `act_malformed` answer to bytes the machine could not
read has no `request_id`.

## The service's part

Any service may carry a machine's acts. What it has to do is all in this
document, and it holds no key of the machine or of its owner.

- It answers `POST <its origin>/api/v1/machine-acts`, as "The wire to the
  service" says.
- It reads the machine's current key at the machine's registry. It takes a
  call only when the list statement verifies under that key
  (`awid.VerifyMachineActList`), names the service's own origin as
  `service_url`, was made near the service's own time, and carries a `nonce`
  the service has not taken from that machine before. How near is the
  service's to set: the machine makes a new statement for every call. It
  remembers a nonce it took until no statement made at that `made_at` can
  pass its window any more, counting what it allows on each side of its own
  time. It checks the nonce and records it in one step, so that of two calls
  with one statement it takes one.
- It lists to a machine only the acts whose `machine` is that machine, each
  exactly as its owner signed it.
- It keeps an answer only when all of these hold. The answer verifies under
  the machine's current key: `awid.VerifyMachineActAnswer` checks the
  signature and the answer's form, and none of the rest. Its `machine` is the
  machine whose statement the call carries. Its `act_sha256` is that of an
  act the service listed to that machine, computed by the service from the
  bytes it listed, and its `request_id` is that act's. An answer with no
  `request_id`, which a machine gives to bytes it could not read as an act,
  is matched by `act_sha256` alone, and is never named in `confirmed`, which
  holds `request_id`s.
- A call it does not take it answers with a status that is not 2xx. The
  machine acts on nothing in such an answer: it keeps its answers, shows the
  failure in `aweb wake service status`, and asks again as below.

What crosses is the machine's signed statement, its owner's signed acts and
the machine's signed answers, with what "The wire to the service" names
beside an act. No account of the service's is named by either side.

## The wire to the service

The machine calls `POST <service>/api/v1/machine-acts` with

```json
{"statement": "<list statement>", "signature": "<86 characters>", "answers": [{"answer": "...", "signature": "..."}]}
```

The list statement is `{v, machine, service_url, made_at, nonce}`: `service_url` is the service's origin, so a statement made
for one service is no use at another. `answers` are the answers the machine
holds that the service has not confirmed. The service answers

```json
{"acts": [{"act": "...", "signature": "...", "membership": "...", "invitation": "..."}], "confirmed": ["<request_id>"], "ask_again_in": 5}
```

`act` is the act's exact canonical JSON as a string. `membership` and
`invitation` come only with `agent.start`: the owner's certificate, above, and
the seat's invitation to a team whose key the service holds, which the
start's seat accepts (above). Listing consumes
nothing: an act is listed until the service holds its answer. An answer is
given again until the service names its `request_id` in
`confirmed`. `ask_again_in` is whole seconds: after a 2xx answer the machine
waits that long before it calls again, held between 1 and 300, except where
it calls again at once: to give an answer it has just made, and after a
batch confirmed in part (below). The machine's limit for one call is 75
seconds.
After any answer that is not 2xx, and after a call that gave none, as one a
deploy dropped, it keeps its answers and asks again after a wait drawn at
random, evenly, between 1 second and a bound: 5 seconds after the first
failure, doubling with each one more, to 5 minutes. So machines whose calls
fail in the same instant do not call back together: a thousand of them make
their first calls over four seconds, some 250 in each, and their next over
nine. An answer that is 2xx resets the bound, and the machine waits as
after any 2xx answer.

One call's body, the bytes of the whole JSON object as sent, is at most
1,048,576, and it carries at most 50 answers. Both numbers bind both sides.
The machine gives the answers the service has not confirmed oldest first, by
`answered_at` and then by `request_id`, as many as fit both bounds and always
at least one; the rest go in later calls. One answer always fits: what is
sealed is at most 64 KiB before it is sealed. When a call left answers out
and the service confirmed at least one of those it carried, the machine calls
again at once; otherwise it waits as after any call. The service refuses a
call over either bound whole, with 413 `call_too_large`, and keeps nothing
from it. The service confirms each
answer it carried and handled, whether or not it kept it; an answer the
machine keeps and the service did not confirm is sent again. An answer the
machine does not keep is given in exactly one call and is not sent again,
confirmed or not: a refusal at checks 1 to 6, which is given anew only if
the service lists the act again, and the answer to bytes the machine could
not read as an act, which has no `request_id` and so cannot be confirmed.
When the bound leaves such an answer out of a call, it waits, in its
place by age, until a later call holds it.

## The act service record

`act-service.json` beside the machine's home (`~/.config/aw/machine-local`,
the home's path with `-local`) holds `{version: 1, service_url, directory}`.
It is configuration and no part of the identity, and it is not in the home:
a released client refuses a home that holds a name it does not know, and a
machine's service is updated before its agents are. Removing the machine
removes it. There is no default service: a machine
with no record asks nobody. `service_url` is an https origin (http for a
loopback host). `directory` is optional. `aweb machine add` writes the record
for the service the person is signed in to, with the organisation's directory
it runs in, if it runs in one; `aweb machine act-service URL [--replace]`
writes it by hand. A record that names another service, or another directory,
is replaced only with `--replace`. `aweb wake service status` says which
service the machine asks, for which directory, whether the definition there is
one the machine made itself, and the last failure.
