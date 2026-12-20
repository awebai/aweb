## Added

- **`aweb mail show --conversation-id ID --newest N` shows the newest N
  mails of a conversation.** `mail show` gave only the oldest `--limit`
  mails (200 by default, at most 500), as `aw` does, so the end of a
  longer thread could not be read. `--newest N` gives the newest N of the
  whole conversation, still printed oldest first, with `has_more: true`
  when older mails exist; in text, a note says how many are left out. It
  reads the conversation whole, in pages of 500, the read that the
  thread's state needs anyway, so the window costs no request of its own.
  It cannot be used with `--limit` or `--message-id`. Without it, `mail
  show` is as before, and its note at a full window now names `--newest`.
