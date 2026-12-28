## Changed

- **The stream form gives the mails that wait in the order they were sent.**
  Of the messages that wait behind a turn, the bridge gives the seat's own
  person's first, then the others, each in the order they were sent: by
  `sent_at`, the time that the service stamped on the message, which the
  seat's channel now adds. Before, they went in the order the channel handed
  them over, so a mail whose fetch failed and was tried again went after a
  mail sent later. A message with no `sent_at` (from a client that does not
  add it yet) has the time that it came, as before. The client that adds it
  is the one built from this change: until an agent's pinned client has it,
  the order is the order the channel hands them over
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)).
