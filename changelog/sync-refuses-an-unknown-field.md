- `aweb mail sync` answers `bad_line` to an input line with a field that it does
  not know, a field given two times, a `sync` op with another field, or a
  `conversation_id` that is no lowercase UUID, and names the line's `id` where
  the line gave one. It took such a line and dropped what it did not know: a
  send with `message_id` misspelled went out without its ID, so a second try
  made a second mail.
