- `aweb mail send --conversation-id`, `aweb mail reply` and `aweb mail state` take
  less time: when the mail goes in plaintext whatever the conversation's encryption
  is, the client asks for that encryption and for the conversation's recipient at the
  same time, and it asks the service whether it takes gzip beside its first reads.
  The checks, the notices and the mail that is sent stay the same.
