## Fixed

- **The stream form does not ask for ever for a turn that cannot end well.** A
  mail's turn that ended in an error was asked again every 15 min for as long as
  the agent ran, also when the same turn meets the same error each time, such as
  a full context. Each try cost a request. After an error that is no fault of
  Claude's service or of its account, the agent is now asked after 5 s, 15 s,
  1 min, 5 min and 15 min, one time each, and then not again before the next
  start. The terminal says so. After a fault of the service or of the account
  the last wait still repeats, and such a try does not count.
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that runs
  gets it with a refresh.
