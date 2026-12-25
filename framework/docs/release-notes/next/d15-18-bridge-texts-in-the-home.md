## Fixed

- **An agent that was idle for a day answers the next mail.** The stream bridge
  keeps the texts that it hands to the client in the agent's home
  (`.aweb-stream/bodies/`), not in a folder in the temporary directory that a
  machine's cleaner can take. It makes the folder when a text needs it, and
  removes it when it ends
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that runs
  gets it with a refresh.
- **A text that cannot be written does not end the bridge.** The agent is told
  of a reply that was not sent, and sends it itself. A read line, and the check
  of a message that waited, are tried again.
