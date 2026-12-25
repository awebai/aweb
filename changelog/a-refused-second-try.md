- When the client tries a mail again by itself because no answer came, and the
  server refuses that later try, `aweb` reads the mail by its ID: it says that the
  mail was sent before, or that the outcome is not known (`unknown_outcome`,
  exit 75) and which message to look for. A chat message is `unknown_outcome`.
