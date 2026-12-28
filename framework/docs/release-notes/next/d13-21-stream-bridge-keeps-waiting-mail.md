## Fixed

- **The stream form loses no mail that waits behind a turn.** A mail or a
  chat message that comes while Claude is in a turn waits in the bridge until
  the turns before it ended, and the seat's channel does not present it again
  for 24 h. Before, it waited only in the bridge's memory, so a stop, a
  refresh or a crash of the bridge in that time lost it with no trace, unread
  on the service: the channel presented it again only a day later, and only
  while it was among the newest 50 unread mails. Now the bridge keeps each such message as a file in the home
  (`.aweb-stream/waiting/`) until it is marked read, and the next start gives
  Claude the messages that waited, in their order, after its own prompt. A
  message that Claude took is not given again, a message that Claude read and
  did not take is, and a message that the channel hands over again is not a
  second turn. A bridge that is told to stop gives Claude nothing more. When
  marking a message read fails (the service answers 503), the bridge tries
  again on a timer and at the next start; before, the message stayed unread
  for good ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent
  that runs gets the fix with a refresh. Refresh it when no mail waits in its
  bridge: the old bridge still loses the mails that wait when it stops.
- **The stream form knows Claude's own turns.** When a background task ends,
  Claude starts a turn by itself. Before, the bridge did not see it: it gave
  Claude a waiting mail in the middle of that turn, and sent the text of
  Claude's own turn as the mail's reply. Now the bridge gives Claude nothing
  while any turn of Claude's runs (`system/init` to `result`), and the mail's
  turn starts where Claude echoes the mail (`--replay-user-messages`): only
  what Claude writes after it is the answer. A Claude that never echoes does
  not make the agent deaf: the bridge then takes each turn after a message as
  that message's turn, as before, and says so on the terminal.

## Changed

- **The stream form gives the person's mail first.** Of the messages that
  wait behind a turn, a message of the seat's own person (verified, and the
  `human_id` of `aweb who`) is given before the others; the person's messages
  keep their order, and so do the others
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)).

## Added

- **The stream form says "read, nothing follows" for the person's mail that
  it does not answer.** When a turn on a mail of the seat's own person ends
  with `[no reply]` or with no text, the bridge sends one quiet line as the
  reply, `state: read`, which changes no state of the thread. Only the bridge
  sends it, never the agent. Before, the app showed "No word for 3 minutes." under
  the person's message, as if the agent were stuck. Nothing for an agent's
  mail, a turn that replied, or a turn that ended in an error
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)).
