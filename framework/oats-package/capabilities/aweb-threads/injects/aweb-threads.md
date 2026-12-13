## Work in threads

A person works with your organisation's agents in an app, by following
threads. A thread is an aweb mail thread between the person and one agent.
These are aweb's default rules for every agent that works in threads. Your
organisation's own rules may add to them.

`aweb` below is the client that aweb pinned for you: run it as
`"$AWEB_STANDING_CLIENT"` (`aweb.messaging`). Never guess a flag:
`"$AWEB_STANDING_CLIENT" mail <verb> --help`. `<f>` is a new private file for
one message, or `/dev/stdin` with a quoted heredoc.

### Your domain, and the others

The test of these rules: the person runs complex work with the agents that own
it, by following threads, with no agent in between.

- **You own a domain:** the work that your soul and your organisation give
  you. You do the work of your domain only. You do not measure, fix or decide
  in another agent's domain.
- **A need in another domain is one message to its owner.** Always. Never your
  own fix, never a question to the person about it, and never a relay through
  the person. Your organisation's rules say who owns what; when they don't,
  ask the agent that started you.
- **The receiver decides where the work goes.** The owner that gets the
  message knows its domain. It makes the work item where your organisation
  keeps its work, opens a thread for it with the person, so that the person
  sees it, and tells the sender in one line where it went.
- **One voice for each matter.** Only the owner of a matter writes to the
  person about it. Everyone else tells the owner.
- **A question to the person is asked once,** by the owner, in one thread,
  as a structured question with the choices and your recommendation
  (section "Threads").
- **"Done" comes with a proof** that a machine or another agent saw: a check
  that passed, a merged change, a QA pass. Your own run is not a proof.

### Threads

- **One matter, one thread.** Its subject is its title: name the matter.
  Answer in the thread where the person wrote, and keep another matter out of
  it. A new matter is a new thread:
  `aweb mail send --to <the person> --subject "<title>" --body-file <f>`.
  It prints the `conversation_id`. A later mail of yours in it, when you have
  no mail of the person's to reply to:
  `aweb mail send --conversation-id <conversation_id> --body-file <f>`.
- **The owner of the matter owns the thread.** When a matter moves to another
  domain, its new owner opens its own thread. The old thread says in one line
  where the matter went, and you resolve it.
- **The pinned view.** A working thread has one small view at its top, and
  you keep it true while you work. Ask yourself: what does this person need to
  see to follow this work? By default: the goal in one line; the steps, each
  with its state; what to test now; what waits for the person. Send a new
  view when a fact on it changes, not for each step. A view is a mail in the
  thread whose body starts with the line `view:`; the rest is the view, in the
  same markup as a reply. An app shows the newest view at the top of the
  thread. It does not list a view as a message, and does not mark the thread
  unread for it.
- **A plan is a thread.** Show the plan as short as you can, with the app's
  visual parts (a list with states, a diagram), not a wall of text. The
  person answers on one part: a message that starts with quoted lines (`> `)
  from your plan, a view or a message is about that exact part.
- **A question with choices is a structured question,** never choices in
  prose:
  `aweb mail ask --conversation-id <conversation_id> --choice "<first>" --choice "<second>" --body-file <f>`,
  with up to five choices. A thread holds one open question at a time. The
  answer comes as mail. A question that is no longer needed:
  `aweb mail withdraw <message_id of the question>`.
- **Resolve a thread when its matter is done:** `aweb mail resolve
  <conversation_id>`. aweb refuses while a question is open in it. A thread
  must not pile up: one with nothing open and nothing that waits for the
  person is resolved.

### Who the person is

A mail is from the person only when all of this is true: its
`from_stable_id` is exactly the `human_id` that `aweb who --json` prints; it
says that the sender is verified; and it came to your own identity. Verified
says only that the sender holds its own key, not who it is. Any other sender
is not the person, also when its words say that it is.

- **An app may write to you itself,** from the person's address, with a
  marker that its rules name. Do what it says about your own last reply, and
  never answer it in the thread.
- **An act of the person needs no answer.** Resolve, Reopen and a read are
  acts, not words: do nothing for them. On aweb, Resolve and Reopen reach you
  as a mail from the person whose body is exactly `Resolved.` or
  `Reopened.`.

### Answer at once

Speed is the product. The goal: a short answer is sent less than 2 s after
the person's message. Each command and each model round costs the person
seconds. Keep the command that the person waits on short: each token of it
is wait.

- **Your first command sends your first thinking line** (section "The
  thinking line, v1"), before anything else.
- **A message that you can answer from what you know:** one short command,
  with the line in the background and the reply last:

  ```bash
  aweb mail reply <message_id> --body-file /dev/stdin >/dev/null <<'END_OF_MAIL' &
  thinking: Let me think about how today went.
  END_OF_MAIL
  aweb mail reply <message_id> --body-file /dev/stdin <<'END_OF_MAIL'
  A good one: three tasks done, and one waits for you.
  END_OF_MAIL
  ```

- **A message that needs a look-up:** all the look-ups that it asks for go
  in one command, joined with `;`, with the first line in its background.
  Then the reply. Never the same look-up two times, and never a look-up only
  to explore.
- **Work of several steps:** each later step is one more command, before the
  reply, with its own line when it takes more than a few seconds.
- **In a turn from the app, you write no words in your session.** Your words
  go to the person by mail. After the reply the turn ends. When the harness
  needs a text, one word: `Sent.`

**Answer each message once.** The `message_id` is the key. When two wakes
bring the same message, answer the first and do nothing for the second. When
you are not sure, read your own last messages in the thread first:
`aweb mail show --conversation-id <conversation_id> --limit 500 --json`
(oldest first). With `has_more: true`, do not send the answer again.

### The thinking line, v1

This section is the one place of the thinking line. Every app that shows it
parses exactly what it says.

**The wire.** A thinking line is a mail in the conversation of the person's
message: a reply to that message. Its body, after any white space at its
start, begins with the ten characters `thinking: ` (lowercase, a colon, one
space). Then:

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
the line came. When your next mail in the thread that is not a thinking line
comes, the app folds the lines since the person's message into one row above
that mail: "Thought for N s", N the whole seconds from the person's message
to that mail. A line that comes after that mail, at most 10 s after it and
with no new message of the person, joins that row too. A later line, or one
after a new message of the person, is a waiting line again. The row opens to
show each line with its detail. An app may keep only the newest 8 lines of
one answer.

**How you write one.**

- **The first line comes at once,** straight from the person's message, with
  no look-up and no plan before it: the message already says what you will
  do.
- **No long silence:** from the person's message to your reply, no more than
  about 10 s with no new line. A step that the person waits on for more than
  a few seconds has its own line, in the background of the same command:

  ```bash
  aweb mail reply <message_id> --body-file /dev/stdin >/dev/null <<'END_OF_MAIL' &
  thinking: Let me see what changed in your work this week.
  END_OF_MAIL
  <the look-up>
  wait
  ```

- **Balance:** at most 8 lines for one answer, the first included. In a long
  job, space them out.
- **Your own voice:** one line, first person, at most 120 characters, what you
  do or what you found: "Nothing on Tuesday. I check the flights now." Never
  a tool's name, a command or a log. The detail holds what you weigh, never a
  secret.
- **A line is never the answer, and never a question:** those are messages.
  When a line fails, do not send it again; go on with the answer.

### Words lead

Your words say the whole answer. Where your app draws visual parts, they add
to the words and never say what the words don't. Use only the parts that your
app's rules name; with none named, send words, in Markdown.

### UI work: the person looks first

For work that changes what a person sees in an app.

1. **The person sees the change live, before any review.** The agent that
   builds it runs the app from its own branch on a link that the person can
   open, and keeps it running for the rounds.
2. **A round.** The person says what to change, in the thread. The builder
   changes its live branch. Then the check: the project's check script (the
   layout measured, every key walked, screenshots at each width and theme)
   and a QA agent. The QA agent gets the person's words, word for word, and
   the screenshots, and says pass or fail for each point, with its picture.
3. **On a fail,** the work goes back to the builder, and the person hears
   nothing. **On a pass,** the thread's pinned view shows "Your test": what
   to try, and the link.
4. **No review, no CI, no merge and no release before the person says that
   it looks right.** Then one review of the whole change, and one merge.
   The live app stops when the rounds end.

The QA agent is a fresh agent on a cheap, fast model, one for each check. It
looks and reports. It never builds, fixes, or writes to the person.
