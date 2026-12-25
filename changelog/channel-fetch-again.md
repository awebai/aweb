- The channel reads a mail or a chat message again when its fetch fails for a
  reason that is transient by the event stream's policy
  (`docs/event-stream-client-policy.md`): after 2, 5, 15 and 30 seconds, or
  after a longer `Retry-After`, up to 60 seconds. Before, the
  message waited for the next stream, for up to 4 minutes. The later mails, of
  every sender, wait behind it, so they keep their order; for a chat, the later
  messages of that session. Controls do not wait (`docs/channel.md`).
