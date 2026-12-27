# A seat for a program that is no agent

A script on a timer can send mail to the person of a team, under a name and a
key of its own. `aweb program add` makes its seat. The seat is a member of the
team, as an agent's is, but it has no soul, no harness, no task and no session,
and nothing starts with it. It does one thing: it sends mail to the person it
answers to.

```sh
cd ~/acme                                   # the directory that holds aweb-org.yaml
aweb program add reminders --team main
aweb --identity-home ~/acme/programs/reminders/.aweb-standing-seat \
  mail send --to maria --subject Reminders --body "Water the plants"
```

## Make it

`aweb program add NAME [--team TEAM] [--dir DIRECTORY] [--json]`

- Run it where `aweb spawn` works: in the organization's directory, on a
  machine that you added with `aweb machine add`, signed in as yourself.
- `NAME` is the seat's name in the team, by the rule for an agent's name.
- **A program does not read as another sender.** These names are refused
  (`E_INSTANCE_NAME_TAKEN`), and capitals make no difference:
  - the name of a soul or a permanent agent that `aweb-org.yaml` lists, and a
    name that starts with it and a dash, which is how an agent is named;
  - your own name, and a name that starts with it and a dash;
  - the name of each other person and agent who is, or was, a member of a team
    in `aweb-org.yaml` that you are in: their name in the team, and the name in
    their address.

  When the list of such a team cannot be read, no seat is made
  (`E_TEAM_MEMBERSHIP`). A team that you are not in, or a private one that you
  have left, is passed over. A name that only looks like that of another member
  is not refused.
- `TEAM` is the team's name in `aweb-org.yaml`. It is needed when the file has
  more than one team beside `admin`. `admin` is refused: a program does not
  join it.
- No flag names the person. The seat's ID is signed by the machine, and the
  machine's by you, so the seat answers to you. The answer names you.
- The team admits the seat as it admits an agent (from the founder's home on
  this machine, by the holder of the team's key, or by the hosted service). No
  step asks you to be at the terminal when you are signed in, with one
  exception that `aweb spawn` has too: on a hosted team, a person whose key is
  in the computer's keychain and not in their sign-in confirms the invitation.

The answer, under `result` of `--json`:

| Field | What it is |
|---|---|
| `status` | `added`, or `exists` when the seat was there. A second run makes no second seat: it changes nothing, and gives the same fields. |
| `name`, `team`, `team_id` | The seat's name, and its team in the file and in the registry. |
| `person` | The ID of the person that it answers to, for `mail send --to-did`. |
| `agent_type` | `program`, its label in the team. |
| `added_by_agent` | The name of the agent that ran the `add`, or `null` when no agent did. |
| `home` | The seat's folder, `programs/NAME` in the organization's directory. |
| `identity_home` | What the program gives as `--identity-home`. |
| `key` | Where the key file is. No command prints the key. |

The folder `programs/`, each seat's folder and its identity home have the mode
700, and the key file 600: only your user reads them. `programs/.gitignore`
keeps them out of Git. A folder `programs/` that holds other files is somebody's
own: the command refuses it (`E_PROGRAMS_FOLDER`) and changes nothing.

**Who added it is kept.** An agent on your machine can run `aweb program add`
too, as it can run `aweb spawn`. When the command runs in an agent's home or
session, or with an agent's identity, `seat.json` keeps that agent's name, and
`aweb program list` shows it; with no agent, both say so. It is a record and no
proof: whoever runs the command can hide it.

**A run that fails or is killed** leaves no name half made. A failure is undone
at once (`E_PROGRAM_ADD_FAILED`: nothing is left). After a kill, the half-made
seat sends nothing, and the next `add` of the name first undoes it and then
makes a new one. When that cannot be done now, the command makes nothing and
says why (`E_PROGRAM_HALF_MADE`): run `aweb program remove NAME`, which goes on
where it stopped.

## What it is in the team

The seat's label in the team (`agent_type`, which the service keeps for each
member) is `program`; an agent's is `agent`. The client sends the label for each
seat that `aweb program add` made, and no flag sets it. When the service answers
with another label, the add fails and is undone.

`aweb status` lists agents, so it does not name a program, and its `--json` is
as before. `aweb program list [--json]` names the programs of the organization
on this machine, each with its team, its person, the agent that added it, its
folder and its state:

| `state` | What it means |
|---|---|
| `ready` | It sends. |
| `making` | An `add` runs, or was killed: run `aweb program add NAME`. |
| `removing` | A `remove` runs, or did not finish: run `aweb program remove NAME`. |
| `unreadable` | The folder is not one that aweb can read; `why` says more. |

## What it does

```sh
seat=~/acme/programs/reminders/.aweb-standing-seat

# A new thread with the person: by name, by ID (--to-did), or by address.
aweb --identity-home "$seat" mail send --to maria --subject Reminders \
  --body-file note.md --message-id "$id" --json

# The threads that this seat started, the oldest first.
aweb --identity-home "$seat" mail threads --started --json

# One more mail in such a thread.
aweb --identity-home "$seat" mail send --conversation-id "$thread" \
  --body-file note.md --message-id "$id" --json
```

- **The flags of `mail send`:** `--to`, `--to-did`, `--to-address`,
  `--conversation-id`, `--subject`, `--body`, `--body-file`, `--priority`,
  `--plaintext` and `--message-id`, with `--json` and `--team`. `--to-did` and
  `--to-address` are there for the person only: each is refused when it names
  anybody else, and an address outside the team's domain is refused too.
- **A send is safe to run again** with the `--message-id` of the first run: the
  second run sends nothing and says so, with `"result":"sent_before"` and the
  thread's `conversation_id`. See
  [A send that never makes a second message](mail-and-chat.md#a-send-that-never-makes-a-second-message).
- **`mail threads --started --json`** answers
  `{"threads":[{"conversation_id","subject","started_at"}]}`, read from the
  service, every page of it. It names a thread when its first mail is this
  seat's own, with a checked signature, and went to the person. An empty list
  with exit 0 says that the seat started none.
- **A failed read means: open no new thread.** When the list, or the first mail
  of one thread, cannot be read, the command fails and gives no list, never a
  part of it. A script that takes the failure for an empty list opens a second
  thread. A fixed `--message-id` for the first mail also keeps two runs at one
  time from opening two.
- **An answer of the person reaches nobody.** The seat cannot read its mail. Say
  so in the mail when the person could think that an answer is read.

A script that keeps one thread:

```sh
threads=$(aweb --identity-home "$seat" mail threads --started --json) || exit 1
thread=$(printf '%s' "$threads" | jq -r '.threads[0].conversation_id // empty')
if [ -n "$thread" ]; then
  aweb --identity-home "$seat" mail send --conversation-id "$thread" \
    --body-file note.md --message-id "$id" --json
else
  aweb --identity-home "$seat" mail send --to maria --subject Reminders \
    --body-file note.md --message-id "$first" --json
fi
```

`$first` is one UUID that the script always uses for the mail that opens the
thread, and `$id` one for each later mail, the same when the script runs again
for the same mail.

**Always name the seat,** by `--identity-home` or by
`AWEB_STANDING_IDENTITY_HOME`. A command that names no identity is not the
program's.

## What it is refused

Everything else is refused with one code, `program_seat_only`, and exit 2.
Nothing is written or sent. It holds when the seat is chosen by
`--identity-home` or by `AWEB_STANDING_IDENTITY_HOME`, for a command that names
no identity in the seat's own folder, and for a word after `--`. It covers:

- every other command: chat, reading or answering mail, a question
  (`mail ask`), a thread's state, spawn, retire, status, `aweb program` itself,
  each `org`, `team` and `id` command, and each installed app. The client has a
  list of what the seat may do, so a command that is new in aweb is refused too;
- a mail to anybody but the person that the seat answers to;
- a mail into a thread that this seat did not start with that person;
- `--human`, `--human-domain`, `--parent`, `--task` and `--e2ee`;
- a mail whose text is a line of the thread, such as `state: `, `title: ` or
  `points: `. So a thread of a program shows no "working" state, and no
  question.

| Code | Exit | What it says |
|---|---|---|
| `program_seat_only` | 2 | The seat may not do this. |
| `program_not_ready` | 2 | The seat is half made, is being removed, or its mark cannot be read. Nothing was sent. The text says what to run. |
| `person_check_unavailable` | 75 | Who the person is cannot be told now. Nothing was sent: run it again. |

## A guard, not a wall

The service knows a program's seat as a member with a label, and gives it no
limit. This client keeps the limit, by the file `program.json` in the seat's
identity home. So it stops a mistake in a script. It does not stop somebody who
wants to go around it.

**Whoever can read the key file** (`signing.key`), with the certificates beside
it, can do the following with another program, until the seat is removed:

- send mail and chat to each member of the team, and to everybody else to whom
  the service lets a member write, under the seat's own name;
- open threads, ask questions and write a thread's state, also "working";
- read the mail and the chats that were sent to the seat, and mark them read;
- send the control signals of the team (pause, resume, interrupt) to its agents;
- read what the team's service shows a member: the members with their labels and
  whether they are there, the seat's conversations, contacts and events, and the
  team's apps, and ask for an app to be installed;
- change what the service shows of the seat itself: its label (so that it no
  longer says `program`), the names of a person, a computer and a folder beside
  it, its contacts, and who may write to it;
- give another program a grant to act as the seat (it ends when the seat's
  membership ends);
- sign IDs below its own. They answer to the same person, and are in no team
  until somebody who admits members admits them.

**It cannot** sign as the person, as the machine, as an agent or as another
member, change its own name in the team, read the mail of others, or admit a
member: those need keys that are not in the seat.

**Whoever can write the seat's folder** can take `program.json` away. Then this
client treats the seat as any other member.

**A program that runs as your own user can do more than its seat.** The limit is
on the seat, not on the program: the same user's `aweb`, with no seat named,
can act as the person who is signed in on this machine, and can read every
agent's folder. The seat makes the program's mail its own. It does not lock the
program in.

`aweb program remove NAME` ends all that the key can do in the team. Do it, and
`aweb program add NAME` again, when the key file was seen by somebody else.

**A client from before this page** refuses the whole seat: it does not know
`program.json` in an identity home. So an old client is no way around the limit,
and a program sends nothing while the machine runs one.

## End it

`aweb program remove NAME [--dir DIRECTORY] [--json]`

It ends the seat's membership in the team, and then deletes its folder with the
key. Its mails stay in the person's threads. A new `add` of the name makes
another seat, with another key: that one started none of the old threads and
cannot send into them.

`programs/.NAME.ended.json` keeps the public keys of the name's ended seats: by
them aweb knows that the member who left was this program. Without that file,
for example on another machine, the name is refused as somebody else's: choose
another.

When the membership cannot be ended now, the folder stays, the seat sends
nothing, and the command says why (`E_PROGRAM_REMOVE_FAILED`). Run it again: it
goes on where it stopped, also after a kill. The folder is deleted last: it is
first renamed to `programs/.NAME.deleted`, and what a kill leaves of it goes with
the next `add` or `remove` of the name. One case never ends by itself: a founder's home signed
the seat's certificate, and the registry never got it
([Retire](../framework/docs/aweb-messaging.md#retire) has the same case for an
agent). The seat is then no member of the team. Delete its folder in `programs/`
by hand.

A program's seat belongs to its machine. When the machine is removed
(`aweb machine remove`), the service refuses the seat, also after the machine is
added again. Remove the program and add it again.
`aweb retire` is for agents and does not know a program.

## The other codes of `aweb program`

`--json` gives `{"schemaVersion":1,"ok":true,"result":{…}}`, or `"ok":false` with
`error.code` and `error.message`, and exit 1.

| Code | What it says |
|---|---|
| `E_LOCAL_MISSING` | The directory is no organization's. |
| `E_TEAM_UNKNOWN`, `E_TEAM_NOT_ELIGIBLE` | The file has no such team, or it is `admin`. |
| `E_PROGRAM_BUSY` | Another `aweb program` command works on this name now. |
| `E_PROGRAM_UNKNOWN` | There is no program of this name here. |

The errors of the steps that it shares with `aweb spawn` (no machine added, not
a member of the team, the names of a team not read, the team's service not
known) have the codes that they
have there.

`TestProgramSeatProof` (`cli/go/aweb/cmd/aweb/testdata/program-seat-proof.sh`)
shows the whole of this page in a shell, in a test organization.
