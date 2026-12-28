- `aweb refresh AGENT --live` gives a running agent its new rules, skills and
  module files with no stop: it is told what changed at the top of its next
  turn. `aweb refresh AGENT --when-quiet` restarts an agent, with its
  conversation, when it needs a restart (a newer aweb, a hook) and did nothing
  for an hour, or needed it for a day and is between two turns; it never starts
  an empty conversation. `--all` in place of the agent takes every running agent
  of the deployment, one after the other. Both exit 0 when done, 1 when it failed
  for one agent or more, 2 for a wrong use, 3 with nothing to do (also where no
  deployment is) and 4 when `AWEB_LIVE_RULES=off` stops them, and `--json` names
  each agent. `aweb status` says for each running agent whether its rules are
  current. An ordinary `aweb refresh AGENT` whose plan changed before the stop
  plans once more, where it ended with `E_PLAN_STALE`.
