## Changed

- **The stream form mails a thinking line only in a turn on the person's
  mail.** In a turn on another agent's mail, the bridge used to send each
  `thinking: ` line as a mail to that agent. Between two agents a quiet line
  is a full mail, so each line woke the receiver for a turn: an expert with
  three developers got about 15 wakes in 15 minutes. Now the line is a mail
  only in a turn that keeps a thread's state (the seat's own person's mail,
  the same test as for `state: working`). In every other turn it stays a
  live draft, and the terminal says that it was not mailed. The reply is the
  turn's other text, as before. The bridge's rules tell the agent that only
  its person sees its thinking lines
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that
  runs gets it with a refresh.
