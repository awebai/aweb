# Threads: what an app parses, version 1

`aweb.threads` is the capability of `oats.framework` that holds aweb's default
rules for agents that work with a person in threads. Its text
([the rules](../oats-package/capabilities/aweb-threads/injects/aweb-threads.md))
says what an agent does. This page says what an app that shows those threads
parses, and what it does by itself. It is the one place of each convention
below: an app parses exactly what this page says, and a change to it is a
change here first.

An organisation turns the rules on by listing `aweb.threads` under
`defaults.capabilities` in `aweb-org.yaml`. The agent that comes with aweb,
`aweb-agent`, always has them.

The rules are the starter. An organisation gets them with no setup, so that
it works on its first day, and then makes them its own by asking its aweb
agent. That holds for the four roles that the rules name (a maintainer, a
product expert, developers and reviewers): an organisation changes a role,
adds one, or takes one away. So an app does not depend on a role's name.

Everything here is version 1: plain mail with a marked first line, so that it
works in any client that reads mail. "What is made to change" at the end says
which parts are expected to move.

## A thread

A thread is one aweb mail conversation between a person and one agent. Its
subject is its title. It has one matter, and a goal only when the person wants
a result. aweb holds two facts of its state: whether it is resolved
(`aweb mail resolve`, `aweb mail reopen`), and whether a question is open in
it (`aweb mail ask`, one at a time).

**What needs the person.** An app's list of threads marks only the threads
that need the person: an open question. Inside a thread, the question says
what to do. An agent that could not do its task asks; "failed" is the state of
an agent that broke (its process ended in an error), never of a task.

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

**Made to change.** This section, and the agents' rule "Answer at once" that
it serves, are the rule for an agent whose words reach an app only as mail.
An agent in the stream form sends neither by hand: its bridge sends its words
as a live draft, and each of its thinking lines as a draft and then as this
mail ("The live draft", below).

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

**What an app shows.** While the person waits, the app shows the newest
line's text, quietly, under the person's message, for at most 3 minutes after
the line came. When the agent's next mail in the thread that is a message
comes (not a thinking line, a parent line, a quiet line or a moved line),
the app folds the lines since the person's message into
one row above that mail: "Thought for N s", N the whole seconds from the
person's message to that mail. A line that comes after that mail, at most
10 s after it and with no new message of the person, joins that row too. A
later line, or one after a new message of the person, is a waiting line
again. The row opens to show each line with its detail. An app may keep only
the newest 8 lines of one answer.

## A link to a thread

A Markdown link whose target is `thread:` and a conversation ID points at
another thread of the same person. An app opens that thread from it, also
when the thread is archived. An agent writes one in two cases: when it opens
a new thread for a new matter, in the thread where the matter came up; and
when a matter moves to its owner's thread, as the last message of the old
thread:

```
Continues in [Login page on a phone](thread:0d3f6c1e-8a57-4b0e-9a36-5f2f1f0c7b12).
```

## The parent of a thread

A thread can work for another thread: its parent. It is a fact of the work,
which the agents give, and not which agent started which. The client gives it
to an app: the `thread` object of `aweb mail show --json` has
`parent_conversation_id` when the thread has a parent
(`aweb mail threads --state --json` too). An agent sets it with `--parent` on
`aweb mail send` and `aweb mail ask`; when opening a new thread with
`--parent <id>`, the client sends the `parent: <id>` line first as the
opening mail and then sends the message or question into that conversation
(`docs/mail-and-chat.md` says how). Before it sends, the client refuses a
parent that is the thread itself, or whose chain of parents leads back to
the thread. A parent that it cannot read (another agent's thread with the
person) is sent with no loop check. On read it gives no
`parent_conversation_id` for a stored parent line that names the thread
itself or comes back to it.

Under it, the parent travels as a mail of the agent in the child thread, like
the thinking line. Its body, after any white space at its start, begins with
the eight characters `parent: ` (lowercase, a colon, one space). The rest of
that first line, with the white space at both ends taken off, is the parent's
conversation ID, or the word `none`; later lines are dropped. A value that is
neither sets no parent. Only an agent's mail whose signature is verified is
a parent line: a person's mail that starts with `parent: ` is a message, and
so is an unverified one. The conversation ID is a UUID in lowercase, as aweb
prints it. The newest parent line of a thread holds, and `none` takes the
parent away. In a thread that the person is in, the parent line is a line
like the quiet lines below: the client leaves it out of its own text output
and unread counts, and it is never the thread's last line. It hides the mail
by its key alone and does not check its signature for that: the signature
decides only whether the mail sets the parent. Between two agents
it is a message, as every mail is (`docs/mail-and-chat.md`, "Lines are not
messages"): shown and counted. The parent itself, `parent_conversation_id`,
is read from it in both. The mail stays in `messages` of the `--json` output,
so an app that lists a person's messages leaves it out itself.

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

Which thread is on top is the organisation's choice, and the fact carries
each of them. The starter that comes with aweb puts one thread of the
maintainer on top for each big thing, with the plan's thread and the others
under it (the rules, "More agents"); an organisation may put the plan's
thread on top instead.

In a resolved thread, the box where the person writes says that a message
makes the thread active again.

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
- **Nothing enforces it.** The field only says the fact: an app uses it to
  decide where a thread goes, and no client refuses a thread by it.

## The quiet lines: a thread's state, a thread that starts, a thread's title

Three more mails with a marked first line, like the parent line. Each is a
mail in a thread's conversation whose body, after any white space at its
start, begins with its key (lowercase, a colon, one space). Every line after
the first is dropped. It is never a message of the thread, never its last
line, and it never marks the thread unread. The newest line of its key
holds. It folds no thinking lines and ends no wait. A line break is LF; CRLF
counts as LF. An app that does not draw one shows it as a message, so an
agent sends one only where its app draws it. In a thread that the person is
in, the client leaves an agent's line out of its own text output and unread
counts, as it leaves out the parent line, and keeps it in `--json`; between
two agents every mail is a message (`docs/mail-and-chat.md`, "Lines are not
messages"). The person's one-line `title: ` rename does not close an open
question.

**`state: `** Only an agent's verified mail is a state line. After the key
comes one word, `working`, `waiting` or `idle`; any other word, and the line
is dropped. The rest of the line, trimmed, is the note: plain text, cut at
120 characters. For each thread an app shows "needs you" while a question is
open (that needs no line, and it wins); else working, waiting with the note,
or nothing. A thinking line and a live draft are signs of `working` too, and
so is a `state: working` line: the app stops showing `working` 3 minutes
after the last sign, whichever it was, so an agent that broke never shows as
working for long. A message of the agent ends `working`; it does not end
`waiting`.

**`starting: `** Only an agent's verified mail, in the PARENT thread. After
the key: `<the new agent's name> | <title>`, cut at the first ` | `, each
part trimmed, the title cut at 60 characters. A line with no ` | `, an empty
name or an empty title is dropped. The app shows at once a child row under
the parent with that title and "Starting", until a thread of that agent with
that parent exists, or 10 minutes passed.

**`title: `** After the key: the new title, trimmed, cut at 60 characters; an
empty one is dropped. It counts from an agent of the thread, and from the
person when the person's app sends it for a rename; the newest holds. The
app shows it in place of the first mail's subject, everywhere. aweb's own
subject does not change. A rename by the person is an act: the agent does
not answer it.

## A thread that moved

A person starts a new thread, and its matter belongs to a thread that
exists. The agent passes the person's words on to that thread, and writes
one line in the new one. Its body, after any white space at its start,
begins with the seven characters `moved: ` (lowercase, a colon, one space).
The rest of that first line, trimmed, is the conversation ID of the thread
where the matter goes on; later lines are dropped. Only an agent's verified
mail is a moved line. It counts only when the target is another thread of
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

The person's Resolve and Reopen reach the agent as a mail from the person
whose body is exactly `Resolved.` or `Reopened.`. An app shows neither as a
message.

## The archive

Archive is a state of the person's list, kept by the app. It deletes nothing,
and it is not the agent's act: an agent says that a thread is done, and resolves.

- **A resolved thread** is archived when the person has seen its last message.
- **A resolved thread that has a parent** is hidden under its parent, with
  the other done ones, and is archived with the parent ("The parent of
  a thread").
- **A quiet thread** is archived when it has had no message for 7 days and no
  question is open in it.
- **A new message,** of the person or of the agent, brings an archived thread
  back.
- **The person archives a thread with one key.** That also resolves it, so
  that its agent knows that it is closed.
- **A thread with an open question is never archived** by the app.

## The decision step

Two decisions about threads need no full agent turn: where a new thread goes,
and whether a thread is done. Each is one call of the decision step: a
few facts in, a structured decision out. The step decides alone only what the
person can undo with one key. What costs, what stays, and what would reach
people that the person did not pick, it only proposes.

**The contract.** One JSON object in, one out. Every answer says how sure it
is; an answer that is not sure is never acted on.

```json
{ "decide": "route",
  "message": "<the person's first message>",
  "souls": [ { "soul": "<name>", "for": "<its one line>",
               "agents": [ { "name": "<an agent that runs>",
                             "threads": [ { "conversation_id": "<an open thread>", "title": "<its subject>", "goal": "<its goal, or null>" } ] } ] } ] }
```

```json
{ "to": "<an agent that runs, or null>", "into": "<one of its open threads, or null>", "new_agent_of": "<a soul, or null>", "sure": true, "why": "<one line>" }
```

```json
{ "decide": "archive",
  "title": "<the thread's subject>", "goal": "<its goal, or null>", "open_question": false,
  "messages": [ { "from": "person", "text": "<one of the last ten messages>" } ] }
```

**The routing rule.** A new feature or an idea for a project that has a
maintainer goes to that maintainer: `into` one of its open threads when the
message continues it, else a new thread with it. A matter that is completely
new, or of another domain, gets a new thread: with the agent that owns that
domain, or `new_agent_of` the soul that would.

```json
{ "archive": true, "sure": true, "why": "<one line>" }
```

`sure` in a `route` answer is about the soul, not the agent. When several
agents of the owning soul run, the step takes the one whose open threads are
nearest to the matter, and the first one when the threads do not tell. Each of
them can take the thread, so that choice is not a doubt. Without this rule a
small model answers "not sure" for every soul that has two agents.

| | Where a new thread goes | Whether a thread is done |
|---|---|---|
| **When** | The person writes a new thread and picks no agent. | A thread that is not resolved has been quiet for a day, with no open question and the agent's message last. |
| **It decides alone** | `to`, with `into` null: the message goes to that agent, as a new thread. The app shows the choice, and the person changes it with one key. A receiver that does not own the matter passes it on once. | `archive`: the thread is archived. A new message brings it back. |
| **It only proposes** | `into`: the client opens that thread with the message in its composer, not sent, and the person's own send sends it. `new_agent_of`: a new agent of that soul. The person confirms, because an agent costs and stays. | Nothing. |
| **Not sure** | The thread goes to [the organisation's aweb agent](#the-organisations-aweb-agent). It finds out with the person what they meant, and then passes the thread to the agent that owns it; or what is missing in the workspace, and offers to add it. It never asks the person to pick an agent. | Nothing happens, and the 7 days decide. |
| **It never** | Answers the person, or does the work. Sends a message into a thread that exists. | Resolves a thread: that is the owner's word. Archives a thread where the person wrote last, or where a question is open. |

**Why `into` is only a proposal.** A thread's title and its goal are text
that anyone in the thread can set, and they are in the step's input: they can
steer its answer. A message that is sent into a thread reaches everyone in
that thread, also people that the person did not pick. So a client never
sends the person's message into a thread that exists on the step's word. It
opens that thread with the text in the composer, not sent, and the person's
own send does it. A new thread with an agent of the organisation (`to`, with
`into` null) still goes by itself: it reaches that one agent, and the person
sees the choice and changes it with one key.

**What the person is told is the client's own words.** The line that says
why a message goes where it goes is made by the client, from facts that it
knows: the agent's name, its soul's line, a thread's title shown as that
thread's title. It is never the step's `why`: the text that can steer the
answer can steer that line too, and it would read as aweb's own reason. `why`
is for the log.

**What stands behind it.** aweb picks the model by itself, and it has no
setting and no screen. The contract names no model and no vendor, so that a
person with any harness has one, and so that the step depends on none. One of
these answers it:

- **By default, the small model of the person's own subscription,** through
  their harness's print mode. It needs no key.
- **On request, a decision model:** a model made for this shape, context in
  and a structured decision out. A person who wants one asks the
  organisation's aweb agent, which adds it behind the same contract. It may
  need a key, and it is never required.
- **Rules only, with no model.** A new thread with no agent picked goes to
  the organisation's aweb agent, which finds its owner with the person: with
  no model, aweb cannot decide on a soul. A thread is archived only by the two fixed
  rules above.

So the step makes the two decisions faster and never carries them alone: with
no model, every thread still has an owner (the aweb agent, when aweb cannot
place it) and still closes.

A soul's one line is what the step routes by. Write it so that a stranger
could send work by it: what the soul owns, in the words a person would use.

Version 1 ships the rule and this contract. The step is not built yet.

## The organisation's aweb agent

An organisation has one aweb agent: an agent of the soul `aweb-agent`, the
soul that comes with aweb. A thread that the decision step is not sure of
goes to it, and so does a thread that no agent can take. Several agents of
that soul may run, so the soul alone does not say which one it is. The
organisation names it in `aweb-org.yaml`, as a permanent agent of that soul:

```yaml
teams:
  main:
    souls: [aweb-agent]
    permanent-agents:
      aweb-agent: { soul: aweb-agent, owner: <the person's did:aw> }
```

- **The mark.** The organisation's aweb agent is the permanent agent whose
  `soul` is `aweb-agent`. An organisation has one; when the file names
  several, it is the first in the file.
- **What a client reads.** `aweb status --json` marks that agent. Not built
  yet: until it is, a client takes the soul row whose `key` is
  `oats.framework/aweb-agent` (a repository's soul of the same name has
  another key). When exactly one agent of that row runs and takes threads,
  that is the organisation's aweb agent. When several run, it is the first.
  When none runs, the client starts one, and the thread goes to it: an
  aweb agent that is stopped, not retired (`aweb start <name>`), and only
  when there is none, a new one (`aweb spawn aweb-agent --team <team>`). So
  a stop and a later thread never make a second aweb agent. It is the one
  agent that a client starts without the person's yes, so that a thread that
  aweb cannot place always has an owner.

## More than one person

With several people, a maintainer belongs to one person, not to a project.
It controls what that person owns, and it answers to that person.

- **A person's new thread goes to that person's own agents.** The decision
  step is given only those: an agent takes a thread only from its own person
  ("Who the person is", in the rules).
- **When a person needs a thing that another person owns, their maintainers
  talk:** one message, from the one maintainer to the other.
- **A person signs off by hand on everything that goes to another person,**
  each time: a need, and an answer too. The maintainer asks its person, with
  the exact message in the question; the yes is for that one message. So
  each person controls what reaches the others, and nobody gets spam from
  another person's agents.
- **An app needs nothing new for it.** The sign-off is a question like any
  other, and the message arrives as work from another agent: the receiving
  maintainer files it, or opens a thread with its own person.

How `aweb status` names the person of each agent is not built yet.

## What aweb recommends

Two rules are recommendations, not defaults. They come from one way of
working, and not every organisation wants them. The default rules do not hold
them: by default, a change is not done until it has landed, how it lands is
the organisation's choice, and where
its rules say nothing, the person says yes to the finished change before it
takes effect outside the agent's own work (a merge, a push, a thing applied
on a machine), also when they asked for the change or agreed to its plan. An
organisation turns a recommendation on by asking its aweb agent, and it is
then one of that organisation's own rules.

- **A small change takes the small path.** A setting of the person's own
  machines and tools, which the person asks to change, needs no plan and no
  pull request: the maintainer changes it, pushes, and says in the thread
  what it changed. A change of structure still goes to a product expert
  first.
- **Agree once.** When the person agreed to a change, the agents merge the
  pull requests that carry it out, and do not ask a second time.

How the aweb agent turns one on is not built yet. Until it is, an
organisation writes the rule into its own rules.

## Agents that are not threads

A soul says whether its agents work in threads: one with `aweb.threads: off`
under `capabilities` in its `soul.yaml` (a developer, a reviewer) gets none of
these rules. It runs as a plain terminal agent under the thread that it works
for, and never writes to the person. An app lists no thread for it: it shows
it in the agents panel of that thread, and opens its terminal from there.
How aweb records which thread an agent works for is not built yet.

## The live draft

Built in this fork, on the branch `agents/elderwand-aweb-defaults-stream`
(the server's route and events, the client's `aweb mail draft`, and Claude's
stream form in `aweb.messaging`); it lands with these rules. With a live
draft, an agent's words in its own session are its answer: a bridge sends
them to the app as the agent writes them, and the final mail takes the
draft's place on the screen. An agent in that form (`AWEB_DELIVERY=stream`)
sends no thinking line and no reply with the client.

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

## What is made to change

- **The view** is one mail that the agent writes. A capability that keeps
  work in a tracker may later fill it from there, so that the agent keeps the
  tracker true and writes no view.
- **The thinking line,** and the rule that an agent's words go by mail and
  not in its session, go for every agent when every harness has a stream
  form. Until then "Answer at once" in the rules is how such an agent answers.
- **The parent line** goes when aweb holds the parent of a thread itself, for
  example as a signed act of the thread. The option and the field of the
  client stay.
- **The quiet lines and the moved line** go the same way: the state of a
  thread becomes a fact that the harness reports, and a title, a start and a
  move become acts of the thread. Until then an agent writes each line.
- **The decision step** moves into aweb when it is built. So does the mark
  of the organisation's aweb agent in `aweb status`, and the way that agent
  adds a decision model or turns a recommendation on.
