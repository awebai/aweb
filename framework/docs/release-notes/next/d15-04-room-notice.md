## Changed

- **The notice of a room's post comes as not verified.** The stream bridge gives
  Claude the notice of a post in a team's room with its words, `verified="false"`
  and `trust_status="unverified"`, and with no `responsibility`: the notice names
  no team of its sender, so it does not count as from inside the team. A chat
  message that waited across a stop is read one time, and comes at once, also
  when the client could not compare its sender's key
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that runs
  gets it with a refresh.
