## Fixed

- **A launched agent can use its mail.** `aweb.messaging`'s start now gives
  every launch of the agent `AWEB_STANDING_CLIENT` and
  `AWEB_STANDING_IDENTITY_HOME`, which its instructions name. Before, neither
  was set, and an agent woken by mail could not read or answer it.
