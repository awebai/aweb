## Changed

- **An agent on the stream bridge answers a chat by its session.** The bridge
  teaches `chat send --session-id <session_id>` in place of
  `chat send-and-wait <from>`: aweb now shows a sender without a registered ID
  by name, and a member of another team can have the same name as a teammate.
  **Upgrade your aweb server first,** to 1.27.57 or newer: with an older one,
  messages of teammates without a registered ID arrive as
  `verification_stale`, with a warning.
