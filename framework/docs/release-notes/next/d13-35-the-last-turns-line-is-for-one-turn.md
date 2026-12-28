## Fixed

- **Where threads close by themselves, "When your last turn here ended: …" is
  never of an older turn.** A card that could not be read whole at a turn's start
  has that line from the end of the last turn in the thread. When that turn's
  thread was to close, and the agent then kept it open with a question or a Task,
  the line still said that nothing was owed. The bridge now gives the line only
  to the turn that comes next. See
  [aweb.messaging, "The stream form"](../aweb-messaging.md#the-stream-form).
