## Changed

- **The label names the sender's team behind the stream bridge.** `from` in a
  turn, and the line that a message waits, have the label of aweb's channel: a
  registered address (`other.example/yara`), the name alone for a teammate
  (`yara`), `ops:other.example/yara` for a member of another team, or
  `yara (team not known)`. The agent answers a teammate's chat with
  `chat send-and-wait <from>`, and every other chat with
  `chat send --session-id <session_id>`.
