- The channel gives each mail and chat message its send time: `sent_at`, the
  time that the server stamped on it, in UTC, absent when the server gave none.
  `aweb channel stdio` and the wake runner carry it. A host that holds several
  messages can give them in the order they were sent (`docs/channel.md`).
