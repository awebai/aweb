- Mail: a person who has an address can continue a thread with a person who
  has none. `aweb mail send --conversation-id` and `aweb mail reply` by that
  person were refused, 409 "conversation_id recipient does not match the
  requested recipient": the client read the thread's address list beside its
  ID list by position, though the service leaves empty addresses out, took
  the other person for itself and addressed the reply to itself.
