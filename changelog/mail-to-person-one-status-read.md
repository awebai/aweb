- **`aweb mail send` to one's own person asks the registry for status once, not
  twice.** The agent's own chain names the person, so its status answers for
  both. A send that the registry limits at its last check, of the person's
  current key, now says that too (`http_error`, status 429), and no longer
  `recipient_identity_unverified`. The same send made later goes through.
