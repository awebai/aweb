- `aweb mail send`, `mail reply`, `mail ask` and `mail answer` take
  `--message-id ID`, and a send of `aweb mail sync` takes `message_id`: the
  caller chooses the mail's message ID, and the same send again under it never
  makes a second message. The answer's `result` says which is true: `sent`,
  `sent_before`, `sent_before_body_not_compared` (the stored mail is
  encrypted), `conflict` (another message has the ID; exit 2,
  `message_id_conflict`) or `unknown` (exit 75, `unknown_outcome`: send it
  again under the same ID). A 409 for the ID is settled by the read of the
  message by its ID; the client keeps nothing between commands. Encrypted mail
  under a chosen ID is no longer refused: a retry after the first envelope's
  `expires_at` is a fresh envelope under the same ID. With `--parent`, the
  parent line's ID is derived from the mail's ID (UUID version 5 of `parent`).
  A person (`--human`) sends the same way. Without `--message-id` nothing
  changes. See "A send that never makes a second message" in
  `docs/mail-and-chat.md`.
