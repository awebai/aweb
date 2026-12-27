## Fixed

- **The stream form loses no mail that waits behind a turn.** A mail or a chat
  message that comes while Claude is in a turn waits until the turns before it
  ended. It waited only in the bridge's memory, so a stop, a refresh or a crash
  lost it: the seat's channel presents a message again only after 24 h. Now
  each one is also a record in the home (`.aweb-stream/waiting/`) that names
  the message and holds none of its text. The next start reads the message
  again with the seat's client, which checks its sender again, and gives it to
  Claude after its own prompt. A read mark that fails is tried again.
- **A stop, a crash or a kill during a turn no longer loses the answer.** A
  mail is marked read when Claude takes it, so no start gave it again. Now a
  record of the turn (`.aweb-stream/cut/`) stays until the reply is sent, and
  the reply's text so far is kept in `.aweb-stream/unsent/`. The next start
  tells the agent to finish the reply and send it under the same message ID,
  and asks again until the agent sends it or says that none is owed. A turn
  that ends in an error of Claude's service sends no half answer: the agent is
  asked in the same way ([what ends a notice](../aweb-messaging.md#what-ends-a-notice)).
- **The stream form no longer loses an answer that Claude wrote before its last
  command.** Claude's service gives a longer text between two tool calls back
  only as a short summary, and the model believes that the reader has it. The
  bridge's rules now ask for the whole reply after the last tool call. When
  the stream shows such a summary, the agent is told so after that tool call,
  and a reply that is shorter than the summary is held while the agent is
  asked one time for the whole answer
  ([a text before a tool call](../aweb-messaging.md#a-text-before-a-tool-call)).
- **The stream form knows Claude's own turns.** When a background task ends,
  Claude starts a turn by itself. The bridge gave it a waiting mail in the
  middle of that turn, and sent that turn's text as the mail's reply. Now a
  mail's turn starts where Claude echoes the mail (`--replay-user-messages`).
- **A mail's text cannot forge a notice of the stream bridge.** Only
  `</channel` in lower case was escaped in the text that Claude is given. Now
  every tag of the bridge's in an outside text is escaped, in any case and with
  white space or unseen characters anywhere in it, and an app's event cannot
  take a type of the bridge's own.

## Changed

- **The stream form's reply never comes twice.** A try whose outcome the client
  cannot tell (exit 75, or no answer in 60 s) is made again under the same
  message ID after 5 s, 15 s, 60 s and 5 minutes, and a later reply in the same
  conversation waits for it.
- **Messages that wait go in the order they were sent, the person's first:** by
  `sent_at`, which the seat's channel now adds. The person is the seat's own,
  verified (`human_id` of `aweb who`). A message with no `sent_at`, from an
  older pinned client, has the time that it came.
- **A thinking line is mailed only in a turn on the person's mail.** Between two
  agents a quiet line is a full mail, which woke the receiver for a turn. There
  it stays a live draft.
- **The stream form keeps the state of a thread with the person.** A turn on
  the person's mail sends `state: working` while it runs. At its end the thread
  must be resolved, have an open question, or wait for a named thing; else the
  agent is asked one time, and then the bridge sends `state: idle`. A mail of
  the person that the turn does not answer gets the receipt `state: read`.

## Added

- **The stream form tells the agent, in its turn, that a message waits.** A
  `PostToolUse` hook, which the bridge gives Claude in its `--settings`, adds
  one line for each message that waits behind the turn: the sender's address,
  the message ID and the send time, never the subject or the text. It starts
  one `node` process for each tool call. A launch with a `--settings` of its
  own gets no hook, and the terminal says so.

An agent that runs gets all of it with a refresh. Refresh it when no mail waits
in its bridge: the old bridge still loses the mails that wait when it stops. See
[aweb.messaging](../aweb-messaging.md#the-stream-form).
