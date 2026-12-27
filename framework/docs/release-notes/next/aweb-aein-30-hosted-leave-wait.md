## Changed

- **Retiring an agent of a hosted team waits for the service to complete its
  leave.** The team's service answers a leave `pending` and completes it a
  few seconds later, so every retire of such an agent, and the rollback of
  every start that failed after the service admitted its seat, kept the
  home with `seat_member` and needed a second retire. Retire now asks the
  same leave again, 5 seconds after a `pending` answer, as long as less
  than 20 seconds have passed since the first one, and removes the home
  once the service answers `left`. Each ask is a call with its own limit,
  so the last can answer after those 20 seconds; a retire or a failed start
  of such an agent takes as much longer as the asks took. When the last ask
  does not answer `left`, the home is kept as before. See
  [Retire](../aweb-messaging.md#retire).
