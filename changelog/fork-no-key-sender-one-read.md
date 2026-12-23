- In this fork, a sender that cannot encrypt asks whether its conversation is
  encrypted with one read of one row, beside the send's own first read, in
  `aweb mail reply`, `mail send --conversation-id` and `mail state`. On a
  service that predates the conversation's `encrypted` field, where that row
  does not tell, its mail goes in plaintext, as before.
