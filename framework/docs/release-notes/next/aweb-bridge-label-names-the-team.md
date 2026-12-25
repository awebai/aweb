## Changed

- **The label names the sender's team behind the stream bridge.** `from` in a
  turn, and the line that a message waits, show a teammate as before (`yara`).
  Any other sender is shown with its team (`yara of ops:other.example`), by its
  registered address (`other.example/yara`), or as `yara (team not known)`. The
  agent answers a teammate's chat with `chat send-and-wait <from>`, and every
  other chat with `chat send --session-id <session_id>`.
