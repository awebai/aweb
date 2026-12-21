## Changed

- **A stop during a turn no longer loses the stream form's reply.** A stop, a
  refresh or a crash can end Claude after it took a mail and before the turn
  ended. Then the reply's text so far was lost, and since the mail was
  already marked read, no start gave it again. Now the bridge keeps the text
  in `.aweb-stream/unsent/<mail id>.<message id>.md`, under the drafts'
  message ID, with a record in `.aweb-stream/cut/`. The next start gives the
  agent one notice for it (`reply_cut`), right after the start's own prompt.
  The notice tells the agent to read the mail again, finish the reply, and
  send it under that ID. A stop during the notice's own turn leaves the
  record, so the next start gives the notice again. A turn cut before any
  text gets the same notice, which says that nothing was sent
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that
  runs gets it with a refresh.
