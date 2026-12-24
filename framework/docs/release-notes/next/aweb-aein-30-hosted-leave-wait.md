## Changed

- **Retiring an agent of a hosted team waits for the service to complete its
  leave.** The team's service answers a leave `pending` and completes it a
  few seconds later, so every retire of such an agent, and the rollback of
  every start that failed after the service admitted its seat, kept the
  home with `seat_member` and needed a second retire. Retire now asks the
  same leave again every 5 seconds, for up to 20 seconds after the first
  `pending` answer, and removes the home once the service answers `left`. A
  retire or a failed start of such an agent can take that much longer. A
  leave still pending after the wait keeps the home as before. See
  [Retire](../aweb-messaging.md#retire).
