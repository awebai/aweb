## Changed

- **A mail counts as from inside the team only when the team, the state and the
  person are the seat's own.** The stream bridge gives Claude a mail or a chat
  message as verified only when the service names the seat's own team and an
  active member of it, and the sender's ID chain, which the seat's client checks
  itself, ends at the seat's own person. Every other message comes with its text
  and can be answered, but says `verified="false"` and
  `trust_status="unverified"`, and has no `responsibility`: a mail of another
  service or another team, and one of a member who left. While a part of this
  cannot be read, a mail is held and read again, and comes as verified as soon as
  the check says so. After about 11 minutes it comes with its text, as not
  verified. A chat message does not wait, and one that waited across a stop comes
  as not verified, whoever sent it. Where the ID chains of a deployment name no
  person, no message counts as from inside the team
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that runs
  gets it with a refresh.
