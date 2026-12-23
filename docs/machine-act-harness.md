# Machine acts: signing a harness in

Status: experimental. Part of `aweb.machine-act/1` ([machine-act.md](machine-act.md)).
Vector: [vectors/machine-act-seal-v1.json](vectors/machine-act-seal-v1.json).

A machine's owner signs a harness (Codex, Claude Code) in on that machine
with the account they already have, from a page, without a terminal on the
machine. Five acts of `aweb.machine-act` do it. This document is their
contract: what the owner signs, what the machine runs, what it answers, and
what a page that shows the answer must and must not do.

## The rule

The harness's own sign-in command runs on the machine, unmodified, as the
user the agents run as. The machine carries the command's text to its owner
and, where the command asks, one typed line back to it, sealed at both ends.

- No aweb code opens, copies or moves a harness's credential file. Whether
  a harness is signed in is the exit of the harness's own status command.
- The machine reads nothing in the command's text. It knows three things:
  the command runs, it ended with exit 0, it ended otherwise.
- The command's text is kept in the machine's memory only, and leaves it
  only sealed to the reply key of the act that asks. It is never written to
  a log, a file or the machine's state. A typed line is opened, written to
  the command's standard input followed by a newline, and dropped.
- The service that carries the acts and the answers holds no key: it sees
  which machine, which harness, that a sign-in started and ended, and
  sealed bytes.

## The acts

Each is an `aweb.machine-act` with the envelope, the signature, the checks
and the refusals of [machine-act.md](machine-act.md). Each has a closed set
of its own fields; `team_id`, `soul` and `name` are not among them. An
unknown field, or a missing one, is refused `act_malformed`.

| `act` | Its fields | The answer's `state` |
|---|---|---|
| `harness.login.start` | `harness`, `method`, `reply_key`, `replace` (optional) | `running` |
| `harness.login.input` | `login_id`, `sealed`, `reply_key` | the sign-in's |
| `harness.login.status` | `login_id` or `harness` (exactly one), `after`, `reply_key` | the sign-in's, or the harness's |
| `harness.login.cancel` | `login_id` | `cancelled` |
| `harness.logout` | `harness`, `reply_key` | `ended_ok` or `ended_failed` |

- `harness` and `method` name an entry of the machine's closed list
  (below). An act never carries a command.
- `reply_key` is a fresh X25519 public key made by the page: the 32 raw
  bytes in standard base64 without padding. It is inside what the owner
  signs, so the carrier cannot replace it. Its private half stays in the
  page's memory. A key that is not 32 bytes, or that gives an all-zero
  shared secret, is refused `act_malformed`.
- `replace` is `true` or absent. Without it, a start for a harness whose
  own status command says it is signed in is refused `already_signed_in`:
  some harnesses sign out before they sign in.
- `login_id` is made by the machine at a start: 128 random bits, base64url,
  22 characters. It is valid only for the owner whose start made it.
- `sealed` is the line the owner typed, sealed to the machine (below). The
  sealed body is at most 1000 characters, a line of at most 702 bytes.
- `after` is a byte offset into the command's text, an integer from 0.

## The closed list

| `harness` | `method` | The command | Standard input |
|---|---|---|---|
| `codex` | `chatgpt-device` | `codex login --device-auth` | closed |
| `claude` | `claudeai` | `claude auth login --claudeai` | a pipe, for the typed line |
| `claude` | `console` | `claude auth login --console` | a pipe, for the typed line |
| `pi` | `chatgpt-device` | `pi auth login openai-codex --no-browser` | a pseudo-terminal, 200 columns wide, that nothing is written to |

| `harness` | Status command (exit 0: signed in) | Sign-out command |
|---|---|---|
| `codex` | `codex login status` | `codex logout` |
| `claude` | `claude auth status` | `claude auth logout` |
| `pi` | `pi auth check --provider openai-codex` | `pi auth logout openai-codex` |

No entry runs `claude setup-token`, or a command of pi's that prints a
credential, and pi has no entry for an Anthropic account. A command under a
pseudo-terminal prints through it, so its lines end in CR LF and may hold
escape sequences: they are carried as the bytes they are, and a page shows
them as text. A command runs in the home of the
service's own user with `HOME`, `USER` and `PATH` and nothing else. Its
standard output and standard error are one text, in the order written.

An input for a method whose standard input is closed is refused
`method_unsupported`.

## One sign-in at a time, and how long it lasts

- One sign-in for each harness at a time. A start, or a sign-out, while one
  runs is refused `login_in_progress`.
- A command still running 15 minutes after its start is stopped. From that
  moment the sign-in is `stopped`, its text is gone and it takes no line,
  however long its command takes to end, and nothing the command prints
  afterwards is kept. It ran out of time, and can be started again once its
  command has ended: until then a start is refused `login_in_progress`.
- No text outlives those 15 minutes: that of a sign-in that ended sooner is
  gone then too.
- A sign-in that has ended, however it ended, is forgotten 5 minutes after
  the end, or when a new sign-in of that harness starts. After that its
  `login_id` is refused `login_unknown`.
- Each harness's commands run one at a time. A harness whose command does
  not answer holds no other harness's sign-in; a status or sign-out command
  that has not answered in a minute is ended, and the act fails
  `harness_unanswered`.
- A sign-in's command leads a process group of its own. A cancel, the
  limit and a wake service that stops ask that group to end, by the process
  id that was started: the command and what it started, since an installed
  command may be a wrapper, and nothing the machine did not start. Five
  seconds later it is ended if it has not.
- Once the command has ended, by itself or because the machine asked, what
  is left of its group is ended and seen to be gone before the sign-in is
  said to have ended: an ended sign-in has left nothing running. A cancel
  is taken while the command runs, and answered once the group is gone. One
  that arrives after the command has ended is refused `login_ended`, even
  if a status still says `running` for the moment the machine takes to ask
  the harness what came of it.
- A group is signalled only while the command that leads it has ended or
  runs and has not yet been collected by the machine, so that the group's
  id cannot have become another process's: the machine sees the command's
  end first, ends what is left of the group, and only then collects the
  command. After that no group is signalled. The machine then looks, for
  at most five seconds and without signalling, until no process has the
  group's id; it does not claim to tell its own group from a later one
  that took the same id.
- The text is gone at the 15-minute limit also when the command had ended
  by itself a moment before and the machine was still asking the harness
  what came of it; the sign-in keeps its own outcome.
- The group is a guarantee on macOS and Linux, where the wake service is
  installed. A machine on Windows, or one that cannot see a command's end
  before collecting it, ends the command alone and not what the command
  started, and says so in the wake service's log.
- An input or a cancel for a sign-in whose command has ended is refused
  `login_ended`.
- The machine keeps the last 64 KiB of a command's text.
- When the service stops, it ends every sign-in command it started.

## The answer

The machine's signed answer to an act it carried out has the outcome
`answered` and, beside the fields of every answer:

| Field | In the answer to | |
|---|---|---|
| `state` | all five | below |
| `signed_in` | start, input, status by `login_id`, cancel, once the command has ended | `true` or `false`: the exit of the harness's status command, run once after the end |
| `login_id` | start, input, status by `login_id`, cancel | in clear: the seal binds it |
| `sealed` | start, input, status by `login_id`, logout | the command's text, sealed to the act's `reply_key` |
| `from`, `end` | with `sealed`, except logout | the offsets of the first byte returned and of the end of all the command has printed |

- `state` of a sign-in: `running`, `ended_ok` (exit 0), `ended_failed`
  (any other end), `cancelled`, `stopped` (ended by the machine at 15
  minutes; its answer carries no text).
- `state` of a harness (status by `harness`): `signed_in`, `not_signed_in`,
  `login_running`. This answer carries no text.
- Start returns the text from offset 0. Status returns the text after
  `after`. Asked again with the same `after`, it returns the same bytes.
  `from` later than `after` says the oldest bytes went. Input returns the
  text from the offset at which the line was written: a page keeps its own
  cursor and asks status from it.
- An answer whose state is an ended one holds the text to its end.
- More than one status by `harness` a second is answered with the last
  answer's state, without the status command being run again.

Refusals beside those of every act, each with nothing run:
`method_unsupported`, `login_in_progress`, `login_unknown`, `login_ended`,
`already_signed_in`, `seal_key_unavailable`, `seal_key_stale`,
`seal_invalid`. A failure is
`harness_not_installed` (the harness's command is not one this machine
would start, for a sign-in, a status or a sign-out: it is not on the wake
service's PATH or at its path, or it is a file that may not be executed;
the page says that the harness is not installed here), `not_launched` (the
sign-in command was found and could not be started, as a script whose
interpreter is missing) or `harness_unanswered` (the status or sign-out command could
not be run, or did not end in a minute).

The wake service finds a harness's command on its own unit's `PATH`.
`aweb wake service install`, which `aweb machine add` runs, puts there the
directory of each listed harness it finds, and names each one it does not
find.

## The seal

One construction, both ways: HPKE base mode (RFC 9180) with
DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, the construction
of aweb mail and chat. Each sealed body is one seal with a fresh sender key.
On the wire it is the sender's 32-byte encapsulated key followed by the
ciphertext and its tag, in standard base64 without padding.

The `info` and the associated data are the same bytes: the canonical JSON of

```json
{"type":"aweb.machine-act.seal/1","dir":"to-page","machine":"did:aw:...","owner":"did:aw:...","act":"harness.login.status","request_id":"...","login_id":"...","after":57}
```

- `dir` is `to-page` for a command's text and `to-machine` for a typed line.
- `request_id` is the act being answered (`to-page`) or the act that
  carries the line (`to-machine`).
- `login_id` is there when the act or its answer has one; `after` when the
  act has one and the answer has text (status by `login_id`).

So a body opens only for its machine, its owner, its act and its request:
it cannot be moved to another act, typed into another sign-in, or given as
the text at another offset.

- `to-page` is sealed to the act's `reply_key`. The plaintext is the
  command's bytes alone.
- `to-machine` is sealed to the machine identity's active encryption key,
  which the machine publishes at the registry with an assertion signed by
  its own key and naming its `did:aw`
  ([e2e-messaging-contract.md](e2e-messaging-contract.md)). A page checks
  that assertion, read at the registry for this act, before it seals. The
  plaintext is the typed line alone, with no newline.
- The seal binds the act's `request_id`, so whoever seals a typed line
  makes that act's `request_id` first: a service that signs an input for a
  person whose key it holds takes the `request_id` from the page.
- A machine has that key from its creation, and one made before machines
  had one is given it by its act loop
  ([identity.md](identity.md)). Until the key's assertion is published the
  registry gives none, and an input is refused `seal_key_unavailable`,
  whatever it holds: the page shows no line to type in, and says that this
  machine cannot take a typed code yet. `aweb wake status` says why. Every
  other harness act is answered meanwhile.
- A line that does not open under the machine's active key, but does under
  one it has replaced, is refused `seal_key_stale`: the page reads the
  assertion again and seals again. Any other body that does not open is
  refused `seal_invalid`. One that is not a seal's shape is `act_malformed`.
- The machine seals first, and then signs its answer: the signature covers
  the ciphertext and everything beside it.

The machine keeps its signed answer, with the sealed body, in its record of
the act until the act has ended, as it does for every act, so that the same
act is given the same answer. That body opens only with the private half of
a key that lives in a page's memory.

## What a page does with it

These are requirements of the contract, not advice. The page is to the
sign-in command what a terminal is, and no more.

- It shows the command's text exactly as printed. The label of the input
  line is the command's own line. Nothing restates or restyles the vendor's
  sign-in.
- It makes a link clickable only when its host is in the closed list for
  that harness: `codex`: `auth.openai.com`; `claude`: `claude.ai`,
  `claude.com`. A line holding a link to any other host is shown as plain
  text, with: "This link was not made clickable because it does not go to
  <vendor>." A machine must not be able to use the page to send its owner
  elsewhere.
- What the person types is sealed in the page to the machine and sent as
  `harness.login.input`, and nowhere else. No aweb code parses, keeps or
  logs it.
- It never has a field for a password, a token or a setup token.
- When the harness's state is `signed_in`, the first click on "Sign in"
  sends nothing: the page says that signing in again signs this machine out
  first, and a second button sends the start with `replace: true`.
- It asks for a status at most once every 2 seconds, while its panel is
  open.
- It names the vendor's product in plain text only.
