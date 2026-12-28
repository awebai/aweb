- `aweb restart <agent>` starts an agent's program again with its conversation.
  It waits for the end of the agent's turn, two minutes at most, and stops only
  that agent. When the conversation cannot go on, or the turn does not end, it
  stops nothing and says why; `--now` cuts the turn, and `--empty` is the choice
  of an empty conversation. Before, a restart was a stop
  and a start, which began an empty conversation unless `--continue` was given.
