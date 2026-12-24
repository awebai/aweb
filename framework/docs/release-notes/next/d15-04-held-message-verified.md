## Changed

- **A held message is always verified before it is given as the person's.** A
  mail that waited in the stream bridge across a stop is read again at the next
  start, and the seat's client checks the ID chain of its sender
  (`aweb verify`), whoever the sender is. While that check cannot be done, the
  mail waits for about 11 minutes, and then comes as not verified. The client
  has no such check for a chat message, so a chat message of a registered
  sender, the person too, comes as not verified after a stop
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that runs
  gets it with a refresh.
