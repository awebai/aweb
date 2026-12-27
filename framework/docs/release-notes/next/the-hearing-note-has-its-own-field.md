## Changed

- **That an agent cannot hear its mail hides no question of the agent.** It is a
  field of its own on a row of `status --json`, `cannotHearMail` (`{since,
  message}`, absent while the agent hears), and `status` prints it on a line of
  its own. `waitingOnYou` leaves out the claims of `aweb.messaging`.
