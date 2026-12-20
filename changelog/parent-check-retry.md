- `aweb mail send --parent` and `aweb mail ask --parent` tell a check of the
  agent that cannot be made now (DNS, the registry's route, its refusal or
  its rate limit) from a definite refusal: nothing is sent, and the command
  exits 75 with `parent_check_unavailable`, so that it can be run again. A
  person, or an agent that the check finds is not one, is still
  `parent_requires_agent`, exit 2. The agent's check of itself is made once
  for each command, and its status read goes through the command's reader.
