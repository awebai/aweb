## Changed

- **A stop of an agent that is down is recorded, however it went down.**
  `oats stop` recorded it only for a lost session. One whose program had ended
  by itself reads `stopped` after it now, no longer `exited`, and an automation
  that keeps the agent on leaves it stopped. The text answer says so.
