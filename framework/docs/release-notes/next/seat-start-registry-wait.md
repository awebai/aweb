## Changed

- **A seat's start waits out the registry's rate limit**
  (`aweb.messaging`). When the registry answers a read with 429, the step
  waits the time the registry gave and reads again, at most three times in
  all, if the wait is at most a minute and leaves 20 seconds of the step's
  limit. Otherwise the step refuses at once, and no write is repeated for a
  429. See [aweb.messaging](../aweb-messaging.md).
