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
the line came. When the agent's next mail in the thread that is not a
thinking line comes, the app folds the lines since the person's message into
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
person can undo with one key. What costs or stays, it only proposes.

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
| **It decides alone** | `to`, and `into`: the message goes to that agent, as a new thread or into that open thread. The app shows the choice, and the person changes it with one key. A receiver that does not own the matter passes it on once. | `archive`: the thread is archived. A new message brings it back. |
| **It only proposes** | `new_agent_of`: a new agent of that soul. The person confirms, because an agent costs and stays. | Nothing. |
| **Not sure** | The thread goes to `aweb-agent`, which asks the person one question. | Nothing happens, and the 7 days decide. |
| **It never** | Answers the person, or does the work. | Resolves a thread: that is the owner's word. Archives a thread where the person wrote last, or where a question is open. |

**What stands behind it.** aweb picks the model by itself, and it has no
setting and no screen: a person who wants another asks the organisation's own
agent (`aweb-agent`). The contract names no model, so that a person with any
harness has one. One of these answers it:

- **The small model of the person's own subscription,** through their
  harness's print mode: a small Claude, Gemini or OpenAI model. It needs no
  key. `look-check` calls its judge this way.
- **A decision model by API key:** a model made for this shape, context in
  and a structured decision out. It needs a key, and it is never required.
- **Rules only, with no model.** A new thread with no agent picked goes to
  `aweb-agent`, which applies the same routing rule in a full turn. A thread
  is archived only by the two fixed rules above.

So the step makes the two decisions faster and never carries them alone: with
no model, every thread still finds its owner and still closes.

A soul's one line is what the step routes by. Write it so that a stranger
could send work by it: what the soul owns, in the words a person would use.

Version 1 ships the rule and this contract. The step is not built yet.

## The look check

`look-check.mjs`, in the capability's `bin/`, checks one UI change against
the person's words before the person is called to look (the skill
`/aweb-look-loop`). It takes a picture of each `--url` at each width (390,
768 and 1280 px by default) with the machine's headless browser, adds the
pictures of `--shots` when a project's own check wrote some, and gives the
words and the pictures to one fresh call of a small model. That call has the
Read tool only, and none of the calling agent's identity in its environment.
It prints `PASS` or `FAIL` with one line for each point, and exits 0, 1, or 2
when it could not check.

- **The browser:** `AWEB_LOOK_BROWSER`, else `chromium` or `chrome` on `PATH`.
- **The judge:** `AWEB_LOOK_JUDGE`, a command that reads the prompt on stdin
  and prints the answer; else `claude` on `PATH`, in print mode on its small
  model.

It is a command that the builder runs, and not an agent that somebody starts:
a check of about 10 s can run before every look, and an agent that must be
started cannot. The judge is still a second pair of eyes, because it sees
only the words and the pictures.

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
- **The decision step** moves into aweb when it is built.
- **Open: an organisation of several people.** Is the maintainer one agent
  for each project, or each person's own agent, which the others' agents ask
  for an approval? The rules say one maintainer for each project, and nothing
  more, until this is decided.
