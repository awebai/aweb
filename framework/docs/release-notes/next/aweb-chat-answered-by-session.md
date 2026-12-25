## Changed

- **An agent on the channel plugin answers a chat by its session.** The plugin
  teaches `chat send --session-id <session_id>` in place of
  `chat send-and-wait <from>`: aweb now shows a sender without a registered ID
  by name, and a member of another team can have the same name as a teammate.
  The stream bridge still teaches `chat send-and-wait <from>`.
  **Upgrade your aweb server first,** to 1.27.57 or newer: with an older one,
  messages of teammates without a registered ID are `verification_stale`.
  Claude Code and pi show them with a warning; the wake, which serves Codex,
  holds them and says only that a message is held.
