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

When the service does not admit the seat, the seat's accept leaves the
service's code for the machine: one line, the code, in a file beside the act
the machine handed to the start, in the same directory of the machine's own.
The machine reads it only when the framework's start has failed, and removes
it with the act. A code in this list is the answer's: `refused`, with that
code. Anything else in the file is `failed`, `start_unexplained`: the machine
passes on no text it does not know. With no file, the failure is the
framework's own code, as before.

A seat that was not admitted leaves no home on the machine: the framework's
rollback asks the seat's own record whether it was admitted (`aweb id team
accept-invitation --outcome`, which sends nothing) and removes the home when
it was not. So the owner's next start of that name is a new start, with a new
seat, a new key and the invitation the service gives with it. Nothing on the
machine is retried.

| `code` | The service's reason | Starting again |
| --- | --- | --- |
| `invitation_expired` | the invitation expired before the seat accepted it | can succeed as it is |
| `evidence_unavailable` | the service could not read what it checks the seat against, and the start gave up waiting | can succeed as it is |
| `statement_stale` | the machine's statement was too old when it arrived | can succeed once the machine's clock is right |
| `invitation_revoked`, `invitation_unknown`, `invitation_already_accepted` | the invitation given with the act is not one the service takes | can succeed: the next start comes with its own invitation |
| `seat_key_already_a_member` | the seat's key already holds an invitation in the team | can succeed: the next start makes a new seat, with a new key |
| `name_taken` | the team already has a member of this name | the same answer while that member holds the name: start the agent under another name |
| `not_the_bound_machine` | the service does not hold the invitation for this machine and this act, under the machine's current key | the same answer unless what the service holds of the machine has changed |
| `human_condition_mismatch`, `commitment_mismatch` | the owner or the seat is not the one the invitation was made for | the same answer unless what the service holds of them has changed |
| `team_not_in_service_custody` | the service does not hold the team's key | the same answer: the holder of the team's key admits its seats |
| `malformed`, `request_unauthenticated`, `possession_unproved` | the service could not accept what the seat's client sent it | the same answer: a defect of the client, to report |
| `admission_refused` | the client's own code, not the service's: the service answered the seat's admission as refused, and gave no code | the same answer |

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
`status_unavailable`, `too_large`, `start_unexplained`) or the framework's, as it gives it, such as
`E_SPAWN_INCOMPLETE`. An `act_malformed` answer to bytes the machine could not
read has no `request_id`.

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
`confirmed`. `ask_again_in` is whole seconds, which the machine holds between 1
and 300. The machine's limit for one call is 75 seconds. After any answer that
is not 2xx it keeps its answers and asks again after 1 second, doubling to 5
minutes.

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

`act-service.json` in the machine's home (`~/.config/aw/machine`) holds
`{version: 1, service_url, directory}`. There is no default service: a machine
with no record asks nobody. `service_url` is an https origin (http for a
loopback host). `directory` is optional. `aweb machine add` writes the record
for the service the person is signed in to, with the organisation's directory
it runs in, if it runs in one; `aweb machine act-service URL [--replace]`
writes it by hand. A record that names another service, or another directory,
is replaced only with `--replace`. `aweb wake service status` says which
service the machine asks, for which directory, whether the definition there is
one the machine made itself, and the last failure.
