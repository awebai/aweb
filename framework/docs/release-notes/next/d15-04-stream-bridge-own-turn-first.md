## Fixed

- **The stream bridge never guesses whose turn a turn of Claude's is.** A turn
  that Claude started by itself, right after a start, was taken as the turn of
  the mail that the bridge had just given: its text went out as the reply, each
  later mail got the answer to the mail before it, and the last answer reached
  nobody. Now only a turn that Claude opened with the mail's echo answers that
  mail, also when the echo comes late.
- **A mail that Claude did not say it took is not lost in silence.** When
  Claude runs no turn for 2 minutes and did not echo the mail, the bridge sends
  nothing to its reader. The agent gets a notice that names the mail and asks
  for the reply by command. Until it is answered, the mail stays unread, its
  thread gets no `state: idle`, and the next start gives it again
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). Before, one lost
  echo stopped the bridge for good, and nothing said so. An agent that runs
  gets it with a refresh.
- **A mail's turn that took another message sends its text to no reader.** When
  Claude took a second message in the middle of a turn on a mail, the text of
  that turn could hold words for another reader, and it went to the first one.
  Now no more of such a turn is shown or sent: the agent gets a notice for each
  mail, and is asked for its reply.
