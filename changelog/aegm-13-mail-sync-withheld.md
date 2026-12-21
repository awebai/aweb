- `aweb mail sync` no longer stops on a mail it cannot verify or read. It
  reports the mail as a `withheld` line, without its content, and goes on to
  the next mail. A retry that makes no progress waits longer each time, up to
  a minute, and a quiet sync still renews every few minutes without waiting.
