## Changed

- **A pi agent is woken by aweb's own pi extension, as a Claude Code agent
  is by aweb's plugin.** A seat started for pi (`aweb.messaging`) is bound
  `native-pi`. Its launch passes `--extension` with the capability's copy
  of `@awebai/pi-standing`, which holds the seat's stream. The seat
  registers nothing with the wake broker, so a pi agent needs no wake
  service on its machine. Codex, and any harness without an extension of
  aweb's, is woken by the broker as before.
