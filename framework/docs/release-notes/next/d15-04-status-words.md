## Changed

- **The stream bridge gives a message's text only with a status that it knows.**
  A message that the seat's client reads again, and whose sender it names with
  another status, comes to the agent as a notice with `unrecognized_status`,
  with no text and no subject, as for `failed`. The statuses that the bridge
  knows are as before
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that runs
  gets it with a refresh.
