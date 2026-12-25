# Hermes Aweb platform plugin for a standing seat

`aweb-platform-standing` is a Hermes gateway platform, `aweb_standing`, for a
standing seat. It receives Aweb mail and chat through the seat's pinned
`aweb` client and replies through the same client and home. It is a plugin of
its own beside `aweb-platform` (gateway platform `aweb`), which keeps serving
homes that use `aw`. The two have distinct manifest names, platform names,
settings and install targets: installing or updating either one leaves the
other as it is. It creates no identities and changes no server protocol.

It is checked on Hermes `3b421578588243f920886e6fe79a6faa87ea026e` (v0.23.1),
the revision `HERMES_SOURCE_SHA` pins in the aweb Makefile.

## What it needs

Two settings, both absolute paths, normally set by the framework that starts
the seat:

- `AWEB_STANDING_IDENTITY_HOME`: the seat's standing home;
- `AWEB_STANDING_CLIENT`: the seat's pinned `aweb` executable.

The platform config keys `identity_home` and `client` take precedence over
them. With one and not the other, or with a relative path, the plugin refuses
to start. It reads no `aw` configuration and no `./.aw`, and never runs `aw`.
At connect it reads the seat's selected team with
`CLIENT --identity-home HOME --json workspace status`.

## Install

No release channel is published for this edition. Install it from a locally
staged git repository holding this directory and the repository LICENSE:

```bash
export AWEB_STANDING_PLATFORM_ENABLED=true
hermes plugins install file:///path/to/hermes-aweb-platform-standing --enable
hermes config set AWEB_STANDING_PLATFORM_ENABLED true
hermes config set AWEB_STANDING_IDENTITY_HOME /path/to/standing/home
hermes config set AWEB_STANDING_CLIENT /path/to/aweb
```

Keep the export before installation: it suppresses the required-environment
prompt. To update it:

```bash
hermes plugins update aweb-platform-standing
```

## Access

For a **team-only (local) agent**, the standard setup allows its reachable senders:

```bash
hermes config set AWEB_STANDING_ALLOWED_USERS ""
hermes config set AWEB_STANDING_ALLOW_TEAM false
hermes config set AWEB_STANDING_ALLOW_ALL_USERS true
```

A team-only agent has no public address: it can be reached by its own team, by
people it has added as contacts or has written to, and through any channel you
connect to it. Others can also reply in conversations the agent started. A fresh
agent with no contacts or connected channels is reachable only by its own team.
Use allow-all only for a team-only agent. For an agent with a **public address**,
list the IDs of the senders allowed to use it and keep allow-all false:

```bash
hermes config set AWEB_STANDING_ALLOW_TEAM false
hermes config set AWEB_STANDING_ALLOW_ALL_USERS false
hermes config set AWEB_STANDING_ALLOWED_USERS did:aw:EXAMPLE
```

Replace the example with the IDs of the senders you allow, separated by commas
when there is more than one. The list takes IDs, never names or addresses: a
name or an address can pass to somebody else, and two teams can each have a
member of one name. With an entry that is neither an ID nor `*`, the aweb
adapter does not start and says which entry is wrong.

A sender's ID is their permanent ID (`did:aw:…`), or the `did:key:…` of a sender
without one, such as a team-only agent. To find it, either:

- let them write once. Hermes refuses the message, and its log names the sender's
  ID; or
- read a message you have from them with `aweb mail show --message-id ID --json`:
  `from_stable_id`, or `from_did` when there is none.

A permanent ID stays when its owner changes keys. A `did:key` does not, so
replace it in the list then.

Only a message whose sender aweb verified reaches Hermes, whichever access you
choose. Any other stays unread and the log says why. While aweb's registry cannot
be reached, a sender may not be verifiable, and their messages wait unread.

**Updating from a version that listed addresses.** Hermes now knows a sender by
ID, so whatever named one by address or name has to change:

- `AWEB_STANDING_ALLOWED_USERS`, and an aweb address in `GATEWAY_ALLOWED_USERS`: write IDs.
  Until then the aweb adapter does not start.
- Pairing approvals: an old one admits nobody. Hermes offers the sender a new
  code; approve that, and remove the old one with
  `hermes pairing revoke aweb_standing OLD_ADDRESS`.
- Hermes profile routes that name an aweb sender: write the ID.
- Conversations go on in the same Hermes session. A memory plugin that keeps
  memories for each user starts a new user for the ID.
- Let queued work finish before you update: a message queued under the old form
  can be refused.

For **strict team access**, choose this alternative locally and restart the gateway:

```bash
hermes config set AWEB_STANDING_ALLOW_ALL_USERS false
hermes config set AWEB_STANDING_ALLOWED_USERS ""
hermes config set AWEB_STANDING_ALLOW_TEAM true
```

Strict mode accepts only senders whose delivery server reports active membership
in the selected team of this agent. Contacts, other teams in the same namespace and
connected channels cannot bypass this check. Missing or inactive membership is
refused and the message stays unread; the gateway logs the reason locally without
message content. Dashboard messages sent from the agent page and replies in its
conversations use that team context.

`AWEB_STANDING_ALLOW_TEAM=true` is exclusive: a true `AWEB_STANDING_ALLOW_ALL_USERS` or nonempty
`AWEB_STANDING_ALLOWED_USERS` makes startup fail clearly. False or unset keeps the usual
allow-all/allowlist behavior. If an old setting persists, use the duplicate-key
recovery described below before restarting. Strict team access does not grant
remote command or tool-approval authority. Strict mode also refuses overlapping
Hermes global allow-all/allowlists, configured adapter allowlists, or existing
aweb pairing approvals, including grants in other served profiles. Clear those
grants locally before starting, or use a separate Hermes home. The plugin never
changes grants or approval policy for you.

Optionally select an authorized recipient for cron sends and owner notices:

```bash
hermes config set AWEB_STANDING_HOME_CHANNEL example.aweb.ai/alice
```

Home delivery uses agent chat. Use an existing recipient agent alias in the
same team or a full reachable agent address. A local recipient agent needs no
public address. Leave the setting unset until there
is a recipient, and restart the gateway after changing it. The standalone sender
takes a recipient, not `chat:<session-id>`. When unset, the optional setup hint
is logged locally in the gateway once per process; it never asks the sender to
run a command by message.

## Sender trust

Hermes authorizes by sender, so only a sender the channel verified becomes a
Hermes user. A message reaches Hermes only when the channel presents it with
`verified="true"` and a verified `trust_status` (`verified`, `verified_legacy`
or `verified_custodial`), and not as a withheld notice. Every other message
is logged locally as not delivered to Hermes, without its content. That covers
stale, unverified, unknown, conflicting, failed and mismatched senders, as well
as undecryptable and withheld messages. Nothing is acknowledged: a mail stays
unread and can be read deliberately with the client. The channel marks a chat
read when it presents it, so such a chat is not presented again.

Hermes's durable ingress rechecks a strict-team grant through the client
(`mail show --message-id`, or `chat history --session-id --message-id`). The
grant holds only when the same message is found with the same sender and
conversation, its current `verification_status` is verified, and the sender's
membership is still active in the selected team.

Aweb mail and chat are **content only**: every message retains its original body
after an `[Aweb message: content only]` prefix and has
`allow_gateway_control=False`. Leading slashes and plain replies cannot invoke
Hermes commands or satisfy pending approval, clarification, update or confirmation
prompts. No inbound message is silently dropped by this boundary.

Interactive tool-approval and clarification delivery is definitively refused
before any prompt or command preview reaches the sender. The approval-required
tool is blocked and the gateway logs a local warning without the command text.
It does not automatically prompt in the terminal. Do work requiring approval
in a separate local Hermes CLI/TUI session under its normal approval policy;
use ordinary conversational replies for follow-up questions. Approval mode and
existing grants are not changed by this transport boundary.

## Delivery behavior

- The plugin runs `CLIENT --identity-home HOME channel stdio` and reads one line
  at a time (`packages/channel-core/src/stdio_wire.ts`). A typed `stream_state`
  line is status. An untyped, well-formed mail or chat awakening is input,
  already fetched, verified and decrypted by the client. Every other line is
  ignored, and an ignored line never acknowledges mail.
- Health comes only from typed state lines: `connected` and `reconnected` are
  healthy, while `disconnected` and `refused` degrade it until the next healthy
  state. Each connect waits up to five seconds for a healthy state. On timeout
  it returns degraded and keeps waiting in the background. The channel's stderr
  is logged as a diagnostic, never read as a state.
- If the channel exits, its exit code or signal and its last stderr line are
  logged, and it is restarted after 1, 2, 5, 10, then 30 seconds. On disconnect
  it is stopped and reaped.
- Messages stay ordered per conversation, and turns finish separately. Immutable
  input routes bind each reply and acknowledgement to the input that triggered
  it.
- A mail is acknowledged with `mail ack -- ID`, through the same client and
  home, only after a persisted reply or accepted no-reply processing. A failed
  acknowledgement is retried in this process. Failed handling leaves the mail
  unread for explicit recovery from the inbox. The channel's delivery store
  does not present it again after a restart. Shutdown cancellation leaves an
  unfinished mail unread. A gateway crash can still duplicate a committed reply
  between send and acknowledgement.

Replies use `mail reply --plaintext --body-file FILE -- ID` or
`chat send --session-id ID --plaintext --body-file FILE --leave`, and the
generic new-target sender uses
`chat send-and-leave --plaintext --body-file FILE -- TARGET`. These sends
are **server-readable plaintext**, the policy this plugin takes unchanged from
`aweb-platform`. They do not continue an encrypted conversation's mode, and
there is no fallback on an encryption failure. Every client command runs with
`--json` before the command, bodies from files, and message ids and targets
after `--`. No media support is
provided.

## Tests

`make test-hermes-platform-standing`, from the aweb repository root, runs this
plugin's tests on Hermes's own locked environment at `HERMES_SOURCE_SHA`, the
same environment `make test-hermes-platform` builds.

The adapter began as a copy of `packages/hermes-aweb-platform` at the commit
that added this directory; its receive path, seat binding, sender-trust gate,
settings and names are this edition's own.
