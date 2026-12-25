- `aweb mail sync` prints a `withheld` line with `verification_stale` for a mail
  when every question about its sender was answered and nothing confirms them: an
  address that no longer exists, a sender of whom the service holds no member
  row, or a member of another team with a permanent ID and no address. Its
  cursor passes the mail. A mail whose evidence could not be read is still held
  and read again.
- An encrypted reply to a message signed by a key that its sender has replaced
  says so.
