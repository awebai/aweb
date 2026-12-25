- `aweb mail sync` prints a `withheld` line with `verification_stale` for a mail
  whose sender has a permanent ID and no address and is a member of another team
  than the reader's, and its cursor passes the mail. A mail whose evidence could
  not be read is still held and read again.
- An encrypted reply to a message signed by a key that its sender has replaced
  says so.
