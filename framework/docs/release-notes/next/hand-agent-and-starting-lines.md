## Changed

- **An agent line and a starting line written by hand are refused too**
  (exit 2, nothing sent), in `aweb mail send`, `reply` and `ask`, when an
  agent's body starts with `agent: ` (`agent_line_by_hand`) or `starting: `
  (`starting_line_by_hand`), after any white space at its start. Only
  `aweb spawn --for-thread <conversation_id> --doing "<what it does>"` sends
  an agent line, and only `--thread-title "<title>"` a starting line, when
  the spawn starts the agent; a thread's own agent is never an agent line of
  it. An agent line is refused also with its `task: ` line, and also with
  the stream bridge's mark. Spawn's own send of its line still goes: it runs
  `mail send` in the same process with that exact line in the command's
  context, which no flag and no environment can give. The person's mail is
  never refused. See [The stream form](../aweb-messaging.md#the-stream-form).
