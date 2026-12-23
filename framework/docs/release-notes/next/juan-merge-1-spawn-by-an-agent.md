## Changed

- **`aweb spawn` does not tell an agent to mail the agent that it starts.**
  The command to mail it is printed for a person only. In an agent's shell,
  where `AWEB_STANDING_CLIENT` is set, the line is left out: an agent mails
  with that client alone, and the agent that it starts has a task already.
