## Changed

- **A live mail whose sender cannot be checked waits for the check.** While the
  registry or the evidence of a sender's ID chain cannot be read, the stream
  bridge holds the mail, and the seat's client reads it and checks its sender
  again, as it does for a mail that waited across a stop. The agent gets it as
  verified when the check says so, and after about 11 minutes as not verified.
  Until then the mail is not marked read and its thread does not show
  `working`. The mails of other threads do not wait. A later verified mail of the
  same thread ends the wait after one more read, and goes after the held mail. A
  chat message is given at once, as before ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that
  runs gets it with a refresh.
