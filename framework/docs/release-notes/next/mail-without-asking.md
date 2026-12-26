## Changed

- **An agent on Claude Code or Codex answers its mail unwatched.** `aweb.messaging`'s
  start adds to Claude's command line the commands of the agent's messages, by
  the client's full path (`--allowedTools`), one folder of the home for their
  texts (`.aweb-messages`, which goes with the home when the agent is retired),
  and a plugin that tells Claude the path at each start. For Codex it writes
  the commands into the home's `.codex/rules/aweb.rules`. The person's own
  refusals stand before both.
