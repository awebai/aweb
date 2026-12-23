# Threads: what an app parses, version 1

`aweb.threads` is the capability of `oats.framework` that holds aweb's default
rules for agents that work with a person in threads. Its text
([the rules](../oats-package/capabilities/aweb-threads/injects/aweb-threads.md))
says what an agent does. This page says what an app that shows those threads
parses, and what it does by itself. It is the one place of each convention
below: an app parses exactly what this page says, and a change to it is a
change here first.

An organisation with a compatible kernel and `aweb.messaging` can
select `aweb.threads` under `defaults.capabilities` or on an individual
soul. These are person–agent thread rules. An organisation that wants
the starter roles adds the optional `aweb.threads-starter-roles`
capability to the souls that use those roles. Each team decides which
souls it has and what each soul can do.

## Verified lines

The first-line conventions in this document apply only to mail whose
signature verifies and whose sender is the conversation's agent
participant. This rule applies to `parent:`, `view:`, `thinking:`,
<<<<<<< HEAD
`state:`, `starting:`, `title:` and `moved:`. An app shows mail as an
ordinary message when either check fails. It cannot change the thread's
title, parent, view, work state or move target on the strength of that mail.
The one exception is the person's rename: a verified mail of the person
whose whole body, trimmed, is one `title: ` line ("The quiet lines").
=======
`points:`, `state:`, `starting:`, `agent:`, `task:`, `title:`, `moved:` and
`dropped:`. An app shows mail as an ordinary message when either check
fails. It cannot change the thread's title, parent, view, points, work
state, agents, Task or move target on the strength of that mail.
The one exception is the person's rename: a verified mail of the person
whose whole body, trimmed, is one `title: ` line ("The quiet lines").

A mail may also carry its line as a typed signed field, `thread_line`
([mail and chat, "Thread lines"](../../docs/mail-and-chat.md#thread-lines)).
When the field is present it is authoritative and must match the body line:
a mail whose field and body disagree, or whose field is no line, is an
ordinary message, whatever its body says.
>>>>>>> origin/one-organisation

## A thread

A thread is one aweb mail conversation between a person and one agent. Its
subject is its title. It has one matter, and a goal only when the person wants
a result. aweb holds two facts of its state: whether it is resolved
(`"$AWEB_STANDING_CLIENT" mail resolve`, `"$AWEB_STANDING_CLIENT" mail reopen`), and whether a question is open in
it (`"$AWEB_STANDING_CLIENT" mail ask`, one at a time).

**What needs the person.** An app's list of threads marks only the threads
that need the person: an open question. Inside a thread, the question says
what to do. The person can pick a choice or close the question with a verified
plain reply to the agent. They can also resolve the thread and leave the
question dropped without an answer. An agent that could not do its task asks;
"failed" is the state of an agent that broke (its process ended in an error),
never of a task.

## The view

A view is a mail of the agent in the thread whose body, after any white space
at its start, begins with the line `view:` (lowercase, a colon, then the end
of the line). It shows where the thread stands. What it holds comes from the
agent's capabilities and its task: there is no fixed form and no list of
stages, and a capability that gives an agent a view says what it holds.

- **The goal** is optional: the first line after `view:` that is not empty,
  when it starts with `goal: `. Its text is the rest of that line, white
  space at both ends taken off; at most 140 characters, and an app cuts a
  longer one.
- **The body** is the rest, after the goal line when there is one: a reply
  like any other, in Markdown, or the app's visual parts where the app draws
  them. At most 2000 characters.
- **An app shows the newest view** of a thread at its top. It never lists a
  view as a message, never uses it as the thread's last line, and never marks
  the thread unread for it. A view with no goal and no body takes the view
  away.

## The thinking line

This convention applies when the app draws thinking lines.

A thinking line is a mail of the agent in the conversation of the person's
message: a reply to that message. Its body, after any white space at its
start, begins with the ten characters `thinking: ` (lowercase, a colon, one
space).

- **The text** is the rest of that first line, each run of CR characters made
  one space, white space at both ends taken off. At most 120 characters
  (Unicode code points): an app cuts a longer text at 120.
- **The detail** is optional: all the lines after the first, white space at
  both ends taken off, in Markdown. At most 2000 characters.
- A line break is LF; CRLF counts as LF.
- **It is never a message of the thread.** An app does not list it, does not
  use it as the thread's last line, and does not mark the thread unread for
  it. A line whose text is empty is dropped.

The app decides when and how it shows progress. A thinking line is a
display convention and carries no timing promise.

## A link to a thread

A Markdown link whose target is `thread:` and a conversation ID points at
another thread of the same person. An app opens that thread from it, also
when the thread is archived. An agent writes one in two cases: when it opens
a new thread for a new matter, in the thread where the matter came up; and
when a matter moves to its owner's thread, as the last message of the old
thread:

For example, write “Continues in” followed by `[Login page on a phone]`
and `(thread:0d3f6c1e-8a57-4b0e-9a36-5f2f1f0c7b12)` without a space
between the label and the target.

## The parent of a thread

A thread can work for another thread, its parent. It is a fact of the work,
which the agents give, and not which agent started which. The parent is a
mail line. In the child conversation the agent sends an ordinary mail with
`parent: <conversation_id>` on the first line (lowercase, a colon, one
space). The identifier is a lowercase UUID, as aweb prints it. The newest
valid line holds, and `parent: none` clears the parent. Later lines in that
mail are ignored, and a value that is neither sets no parent. The identifier
grants no access. An agent gives a parent only where the app parses the
line.

**What the client does.** The client gives the parent
to an app: the `thread` object of `aweb mail show --json` has
`parent_conversation_id` when the thread has a parent
(`aweb mail threads --state --json` too). An agent sets it with `--parent` on
`aweb mail send` and `aweb mail ask`; when opening a new thread with
`--parent <id>`, the client sends the `parent: <id>` line first as the
opening mail and then sends the message or question into that conversation
(`docs/mail-and-chat.md` says how). Before it sends, the client refuses a
parent that is the thread itself, or whose chain of parents leads back to
the thread, and it refuses `parent_requires_agent` (exit 2) for a person and
for an agent that its check finds is not one. When that check cannot be made
now (DNS, the registry's route, its refusal or its rate limit), it sends
nothing and exits 75 with `parent_check_unavailable`: an agent runs the same
command again. A parent that it cannot read (another agent's
thread with the person) is sent with no loop check. On read it gives no
`parent_conversation_id` for a stored parent line that names the thread
itself or comes back to it. Beside `parent_conversation_id`, the `thread`
object has `parent_source_id`, the message ID of the last verified parent
line, whether it set or cleared the parent: a parent with its source is a
set parent, and neither means no verified line yet. `parent_check` is
`{message_id, status}`. An app reads it so: no parent and no `parent_check`
is a verified clear; any `parent_check` is not a clear, and its status says
why: `unavailable`, the line's evidence could not be got; `cycle`, the
parent was read and refused, because it would close a loop (the thread
keeps the dropped line as its source). When a newer parent line's evidence
could not be got now (DNS, the registry's route, its refusal or its rate
limit), the parent and its source stay, and `parent_check` names that line,
status `unavailable`. A `parent: none`
whose evidence could not be got sets it too, and takes nothing away. A
later verified line removes it. Both are absent when they have no value;
the HTTP status of the failed read is never in them. They are in every
output of the thread state (`mail show`, `mail threads --state`, and the
answers of ask, answer, withdraw, resolve and reopen); `aweb mail sync`
prints no thread state. A thread with `parent_check` and no parent may still
have one: an app keeps the parent that it held, and does not take such a
thread as a top thread.

The client reads a parent only from a verified mail of the thread's own
agent: the one agent that the person's thread is with. Read as that agent,
only its own lines count, and only in a thread with its own person (the
`human_id` of `aweb who`). Read as the person, only the lines of the other
participant count, when the signed mail and the sender's ID verify as an
agent. A person's mail that starts with `parent: ` is a message, and so is an
unverified one; a line of any other sender sets nothing. In a thread that the
person is in, the parent line is a line like the quiet lines below: the
client leaves it out of its own text output and unread counts, and it is
never the thread's last line. It hides a mail only when the mail counts as a
line: it is verified, and it is the thread's agent's mail to the person (or
the person's one-line rename). A mail that starts with a key and is not
verified, or is a third sender's, is a message: shown and counted. Between
two agents it is a message, as every mail is
(`docs/mail-and-chat.md`, "Lines are not messages"): shown and counted, and
it gives no parent. The mail
stays in `messages` of the `--json` output, so an app that lists a person's
messages leaves it out itself.

What an app does with it:

- It shows a thread under its parent, by the titles. A thread with no parent
  is a top thread, and an app nests nothing by which agent started which.
- The parent counts only when it is another thread of the same person, and
  no thread becomes its own parent through it, directly or through others.
  Else the thread has no parent.
- A child that is resolved is hidden under its open parent, whoever resolved
  it: its agent, or the person with the app's archive. The app shows at the
  parent how many children are done, and one command shows the done
  children and hides them again; shown, the done and the open children are
  one list by time. How the count is drawn, and when it shows, is the app's
  design.
- When the parent is resolved, all of them leave the list together. A
  resolved child that gets a new message is open again, and shows again.
- An app may draw three levels at most, and puts a deeper thread at the
  third.
- An app that does not draw the parent shows the line as a message. So an
  agent gives a parent only where its app nests by it (the rules, "A
  thread").

The organisation chooses which threads are on top. The optional starter
roles (`aweb.threads-starter-roles`) put one thread of the maintainer on top
for each big thing, with the plan's thread and the others under it.

## Who may hold a top-level thread

Which agents may hold a top-level thread with the person (a thread with no
parent) is a fact of their soul, in its `soul.yaml`:

```yaml
threads: { topLevel: true }
```

It is a boolean: `true`, the soul's agents may hold one; `false`, they may
not. A soul without the key says nothing: not known, never `false`. Any other
value, and any other key under `threads:`, is refused as every bad soul key
is ([souls-and-instances.md](souls-and-instances.md)). Each team has at least
one soul with `true`: its coordinator.

- **What a client reads.** An agent's row of `aweb status --json` has
  `topLevelThreads`, `true` or `false`, when the agent's soul has the key:
  the value of the soul as it was spawned, or, after `aweb refresh`, of the
  refreshed soul ([the row](desktop-cli-api.md#row-top-level-threads)). The
  row has no `topLevelThreads` when the soul has no key, also after a
  refresh, and for an agent spawned before aweb knew the key until an
  `aweb refresh` records its soul's value: not known, never `false`, and the
  client decides by its own rule. The text of `aweb status` does not show
  it.
- **What `aweb org check` says.** After the file is valid, it reads the souls
  each team offers, from this host's cache only: it reaches no remote, changes
  nothing in the cache, and reads each repository at the head this host last
  read. It warns, and does not fail, for each team of `aweb-org.yaml` that
  lists souls and none of them with `threads.topLevel: true`:
  `Warning: team <team>: no soul may hold top-level threads.` A team that
  lists no soul gets no warning. When a team may take a soul from a repository
  or a package this host has not read (a start of an agent here reads it), the
  check says `Not checked: whether team <team> has a soul that may hold
  top-level threads: this host has not read <what>.`, and exits 0. Under
  `--json`, `warnings` holds each warning, and `top_level_threads` the read:
  `{"teams": [{"team", "topLevelThreads", "unread"}]}`, where
  `topLevelThreads` is `null` and `unread` names what was not read for a team
  that is not known, or `{"teams": null, "error": {"code", "message"}}` when
  the souls could not be read at all.
  A team's `warm-coordinator` must be a soul that says `threads.topLevel: true`:
  the check fails when it says otherwise, and says `Not checked: whether
  <soul>, the warm coordinator of team <team>, may hold top-level threads: this
  host has not read <what>.` when that is not known. The team's row then also has
  `warmCoordinator: {"soul", "topLevelThreads", "unread"}`, for that one soul.
- **What the client refuses.** A spawn in an organisation's directory also
  records in the agent's home the souls of its team that say
  `threads.topLevel: true` (`teamTopLevelThreads`, sorted, `[]` for none),
  and `aweb refresh` writes it again when the file or a soul changed it
  ([A spawn tied to a thread](desktop-cli-api.md#a-spawn-tied-to-a-thread)).
  The aweb client reads both records from the agent's own home, and refuses
  a new thread with the person that names no parent (`aweb mail send --to
  <the person> --subject` or `aweb mail ask --subject`, with no `--parent`)
  with `thread_needs_parent` for an agent whose soul says `false` while its
  team has a soul that says `true`: that agent asks its coordinator for the
  parent. It refuses nothing for an agent whose soul says `true` or has no
  key, or whose team has no soul with `true`, nor where either record is
  missing. The kernel enforces nothing by it.
- **The thread an agent works for.** `aweb spawn --for-thread
  <conversation_id>` with `--thread-title <title>` (the agent opens its own
  thread under that one) or `--doing <what it does there>` (it opens none,
  and `--for-task <slug>` may name its Task) records the tie in the agent's
  home, for its whole life. An `aweb status --json` row says it as
  `forThread`, and the agent's state at that read as `liveState`
  (`working`, `idle`, `stopped`, `failed`, or `null` for not known), so an
  app can draw the agent in that thread's panel
  ([the rows](desktop-cli-api.md#row-for-thread)). The `starting:` and
  `agent:` lines that go with it are the client's.

## Who may hold a top-level thread

Which agents may hold a top-level thread with the person (a thread with no
parent) is a fact of their soul, in its `soul.yaml`:

```yaml
threads: { topLevel: true }
```

It is a boolean: `true`, the soul's agents may hold one; `false`, they may
not. A soul without the key says nothing: not known, never `false`. Any other
value, and any other key under `threads:`, is refused as every bad soul key
is ([souls-and-instances.md](souls-and-instances.md)). Each team has at least
one soul with `true`: its coordinator.

- **What a client reads.** An agent's row of `aweb status --json` has
  `topLevelThreads`, `true` or `false`, when the agent's soul has the key:
  the value of the soul as it was spawned
  ([the row](desktop-cli-api.md#row-top-level-threads)). The row has no
  `topLevelThreads` when the soul has no key, and for an agent spawned before
  aweb knew the key: not known, never `false`, and the client decides by its
  own rule. The text of `aweb status` does not show
  it.
- **What `aweb org check` says.** After the file is valid, it reads the souls
  each team offers, from this host's cache only: it reaches no remote, changes
  nothing in the cache, and reads each repository at the head this host last
  read. It warns, and does not fail, for each team of `aweb-org.yaml` that
  lists souls and none of them with `threads.topLevel: true`:
  `Warning: team <team>: no soul may hold top-level threads.` A team that
  lists no soul gets no warning. When a team may take a soul from a repository
  or a package this host has not read (a start of an agent here reads it), the
  check says `Not checked: whether team <team> has a soul that may hold
  top-level threads: this host has not read <what>.`, and exits 0. Under
  `--json`, `warnings` holds each warning, and `top_level_threads` the read:
  `{"teams": [{"team", "topLevelThreads", "unread"}]}`, where
  `topLevelThreads` is `null` and `unread` names what was not read for a team
  that is not known, or `{"teams": null, "error": {"code", "message"}}` when
  the souls could not be read at all.
- **What the client refuses.** A spawn in an organisation's directory also
  records in the agent's home the souls of its team that say
  `threads.topLevel: true` (`teamTopLevelThreads`, sorted, `[]` for none)
  ([A spawn tied to a thread](desktop-cli-api.md#a-spawn-tied-to-a-thread));
  only the spawn writes it. The aweb client reads both records from the
  agent's own home, and refuses a new thread with the person that names no
  parent (`aweb mail send --to <the person> --subject` or `aweb mail ask
  --subject`, with no `--parent`) with `thread_needs_parent` for an agent
  whose soul says `false` while its team has a soul that says `true`: that
  agent asks its coordinator for the parent. It refuses nothing for an agent
  whose soul says `true` or has no key, or whose team has no soul with
  `true`, nor where either record is missing. The kernel enforces nothing by
  it.
- **The thread an agent works for.** `oats spawn --for-thread
  <conversation_id>` with `--thread-title <title>` (the agent opens its own
  thread under that one) or `--doing <what it does there>` (it opens none,
  and `--for-task <slug>` may name its Task) records the tie in the agent's
  home, for its whole life. An `aweb status --json` row says it as
  `forThread`, and the agent's state at that read as `liveState`
  (`working`, `idle`, `stopped`, `failed`, or `null` for not known), so an
  app can draw the agent in that thread's panel
  ([the rows](desktop-cli-api.md#row-for-thread)).

## A points update

A points update is a mail of the agent in the thread whose body, after any
white space at its start, begins with the eight characters `points: `
(lowercase, a colon, one space). Every line after the first is the thread's
list of points, as the app draws it. What the list holds is the app's: this
page fixes only the key. It is never a message of the thread, never its last
line, and it never marks the thread unread. The newest update with a list
holds. A line break is LF; CRLF counts as LF.

## The quiet lines: a thread's state, a thread that starts, a thread's title

More mails with a marked first line, like the parent line. Each is a
mail in a thread's conversation whose body, after any white space at its
start, begins with its key (lowercase, a colon, one space). Every line after
the first is dropped, but for the one second line that `state: ` and
`agent: ` name below: a reader that knows only the first line still reads
the line. It is never a message of the thread, never its last
line, and it never marks the thread unread. The newest line of its key
holds. It folds no thinking lines and ends no wait, but for `state: read`
below. A line break is LF; CRLF
counts as LF. An app that does not draw one shows it as a message, so an
<<<<<<< HEAD
agent sends one only where its app draws it. In a thread that the person is
in, the client leaves the thread's agent's verified line out of its own text
output and unread counts, as it leaves out the parent line, and keeps it in
`--json`; between
two agents every mail is a message (`docs/mail-and-chat.md`, "Lines are not
messages"). The person's one-line `title: ` rename does not close an open
question.
=======
agent sends one only where its app draws it. The person's one-line
`title: ` rename does not close an open question.
>>>>>>> origin/one-organisation

**`state: `** After the verification and participant checks, read one
word after the key, `working`, `waiting`, `idle` or `read`. Drop a line with
a different state. `read` is the stream bridge's receipt for one message of
the person's, sent as a reply to it when the turn on that message ends with
no answer; its typed field names that message (`answers`, [mail and chat,
"Thread lines"](../../docs/mail-and-chat.md#thread-lines)), as a mail's
reply-to is not signed. An app takes it only when that message is the person's, in the same
thread. It ends the wait for that one message: an app shows
no waiting line under it, and folds the turn's thinking lines into one row.
It is no state of the thread: it is never the newest state, and a `waiting`
before it still holds. Only the bridge sends it. The rest of the line, trimmed, is the note: plain text, cut at
120 characters. For each thread an app shows "needs you" while a question is
open (that needs no line, and it wins); else working, waiting with the note,
or nothing. A thinking line and a live draft are signs of `working` too.
The app decides how long it shows that state. An agent message clears
`working` and leaves `waiting` as it is.

A waiting line names what it waits for in its second line. That line, with
the white space at both ends taken off, is `on: ` and one thing:

| The second line | What the thread waits for | The ID's form |
| --- | --- | --- |
| `on: thread:<conversation_id>` | another thread | a lowercase UUID |
| `on: agent:<name>` | an agent that has the work | `^[a-z0-9][a-z0-9-]{0,63}$` |
| `on: task:<slug>` | a Task | `^[a-z0-9][a-z0-9-]{0,63}$`, never `none` |

A second line that is missing, of another form, or `on: task:none` names
nothing: the line is still a waiting line, with its note. The wait ends
when the thing that it names ends. A thread never waits for the person
with a line: an open question says that. `working` and `idle` have no
second line.

**`starting: `** Check the agent participant of the parent conversation.
After the key comes `<the new agent's name> | <title>`. Split at the first
` | `, with each
part trimmed, the title cut at 60 characters. A line with no ` | `, an empty
name or an empty title is dropped. The app shows at once a child row under
the parent with that title and "Starting", until a thread of that agent with
that parent exists or the app ends its starting display.

**`title: `** After the key comes the new title. Trim it and cut it to
60 characters. Drop an empty title. The newest line sets the app's display
title: a line of the verified agent participant, or the person's rename, a
verified mail of the person whose whole body, trimmed, is that one line,
which the person's app sends. The mail subject stays the one set by the
first message. A rename by the person is an act: the agent does not answer
it.
<<<<<<< HEAD
=======

**`agent: `** An agent that works for the thread and opens no thread of its
own (a developer, a reviewer, a helper). After the key comes
`<the agent's name> | <what it does there>`. Split at the first ` | `, with
each part trimmed, what it does cut at 60 characters. A line with no ` | `,
an empty name or nothing that it does is dropped. Its second line is
optional: with the white space at both ends taken off, `task: ` and the slug
of the agent's Task (`^[a-z0-9][a-z0-9-]{0,63}$`). The thread's own agent is
never an agent line of it. Each name's newest line holds.

**`task: `** The Task of the thread. After the key comes a Task's slug
(`^[a-z0-9][a-z0-9-]{0,63}$`) or `none`, which says that the thread has no
Task. Any other value is dropped. The newest line holds.

**`dropped: `** The thread's matter was dropped, and why. After the key
comes the reason: the rest of the first line, trimmed, cut at 120
characters. A line with no reason is dropped. The newest line holds. An
agent sends it before it resolves a thread whose work is not done; a message
of the person after it makes it stale, and the matter is open again.
>>>>>>> origin/one-organisation

## A thread that moved

A person starts a new thread, and its matter belongs to a thread that
exists. The agent passes the person's words on to that thread, and writes
one line in the new one. Its body, after any white space at its start,
begins with the seven characters `moved: ` (lowercase, a colon, one space).
The rest of that first line, trimmed, is the conversation ID of the thread
where the matter goes on. Ignore later lines. After the verification and
participant checks, count it only when the target is another thread of
the same person; the newest holds. It is never a message of the thread, it
folds no thinking lines, and it ends no wait. A line break is LF; CRLF counts
as LF.

What an app does with it:

- When the line arrives while the person looks at the thread, the app says
  where the message went ("Sent and moved to" with the target's title, as a
  link), and one key, Enter, opens the target, at the message that holds the person's words
  where the app can find it. The app never takes the person there by itself,
  and never follows a second moved line from the target.
- A thread whose moved line counts is never a row of the list, also not
  among the done threads. Opened later by a link, it shows one quiet row
  with the same words, which opens the target.
- A moved thread has no box to write in: the person writes in the target. A
  message of the person that still comes there (sent in the same seconds, or
  from another client) changes nothing for the app: the agent passes its
  words on to the target, and answers there.
- A new thread is a normal, empty thread page from the start: it shows the
  agent's live signs; with a title line it stays in place under its new
  title; with a moved line it shows the words above.

A link to a thread (`thread:<conversation_id>`) opens any thread of the same
person; a target that is not the person's is drawn with no link.

## A quoted part

A message of the person that starts with quoted lines (`> `) is about that
exact part of the agent's plan, view or message. An app's "Add to chat" puts
the selected part there, as quoted lines at the start of the person's message.

## The person's acts

Resolve and Reopen reach the agent as verified thread acts whose
bodies are `Resolved.` and `Reopened.`. The agent treats the mail as the
person's act only when its signature verifies, its `from_stable_id`
matches the `human_id` returned by `who`, and it reached the agent's
own identity.

## The archive

Archive is a state of the person's list that the app keeps. The agent
resolves a thread when its matter is done. The app owns when and how
to archive it.

## The live draft

When a bridge supplies live drafts, the app can show the words while
the agent writes. The final mail replaces the draft. In stream form
(`AWEB_DELIVERY=stream`), follow the bridge's rules for sending.

The event is `message_draft`:

| Field | What it holds |
|---|---|
| `conversation_id` | The thread. |
| `message_id` | The message that is being written. The final mail reuses this ID, so an app puts the mail where the draft was. |
| `in_reply_to` | The message of the person that it answers. |
| `seq` | A number that grows with each event of one message. |
| `kind` | `text` for the answer, `thinking` for a thinking line. |
| `text` | The words so far. |
| `final` | True on the last event of the message. |

A draft is never stored and is never a message of the thread: the mail is.
