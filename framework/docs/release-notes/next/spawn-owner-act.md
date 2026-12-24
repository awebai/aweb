## Added

- **`oats spawn --owner-act <file>`** (`aweb.messaging` seats). For a start
  a machine runs on its owner's signed act, with nobody signed in on it:
  the absolute path of the act's file, which the start passes to the
  client's read of the person and their membership (`id team fetch-cert
  --export --owner-act`). The framework reads nothing from the file; the
  client proves the act, that its machine is running it now, and the
  owner's membership, and names the owner as the person. With the flag the
  team's server record is read from the machine's home (`team_reader_home`).
  A spawn without it is unchanged. See
  [the start's steps](../aweb-messaging.md).
- **`owner_act_file`** (`aweb.messaging`, host-only). Set by such a start,
  never by a soul or a repository. For a hosted team, whose key stays with
  the service, the start gives the act's file to `team invite-agent` and to
  the seat's `id team accept-invitation`: the seat accepts the invitation
  the service gave with the act, with the machine's signed statement, and
  nobody signed in mints one. A start without it runs the same calls as
  before.
