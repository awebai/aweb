- The channel reads a mail or a chat message again when its fetch fails for a
  reason that may pass (no answer, any 5xx, 408 or 429): after 2, 5, 15 and
  30 seconds, or after a longer `Retry-After`, up to 60 seconds. Before, the
  message waited for the next stream, for up to 4 minutes. The later messages
  of its lane wait behind it, so they keep their order (`docs/channel.md`).
