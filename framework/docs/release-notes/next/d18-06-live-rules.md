## Added

- **An agent that runs gets its new rules with no stop** (feature
  `live-rules`). `oats instance renew (<instance> | --running)` makes the rule
  text, the skills and the modules' files of a running home again, in place.
  The agent is told what changed at the top of its next turn: what no longer
  holds, what it was and what it is now, what is new, and each new skill. No
  turn is cut and no agent is woken. What the running program holds (the
  client, the hook lines, the bridge) does not move, and the answer names it
  ([New rules while an agent runs](../upgrading.md#new-rules-while-an-agent-runs)).
- **`oats instance rest (<instance> | --running)`** says which running agents
  need a restart, and which are quiet enough for one: no turn for an hour, and
  no timer or background command of their own; or 24 hours of need, between two
  turns. An agent that started before its organisation switched
  `threads-close-by-themselves` on or off needs one too (`old bridge rules`).
  `--hold` and `--release` keep the next turn back for a restart
  ([The quiet restart](../upgrading.md#the-quiet-restart)).
- **`oats start --continue --no-turn`** loads the conversation and starts no
  turn, for an agent behind the stream bridge.
- `rules` on the `oats status --json` rows of running agents, and a `rules:`
  line in its text: current, told at its next turn, needs a restart, not
  renewed, or not checked yet.

## Changed

- **An agent that starts again with its conversation is told so** at its next
  turn, with the time, that its timers and background commands ended, and what
  changed in its rules since it was last told.
- A `plan` answer of an upgrade hook may add `live: true`: the module's files
  may move while the program runs. `aweb.memory` answers it
  ([The upgrade event](../capabilities.md#the-upgrade-event)).
- `aweb.messaging`'s stream bridge gives the notice, holds the next turn while
  a restart is near, and says in `.oats/live/runner.json` whether a turn runs
  and what the agent waits for ([The stream form](../aweb-messaging.md#the-stream-form)).
- A typed line and a start's prompt reach the agent with `<channel` and
  `</channel` escaped, and a mail's body with `</channel` escaped in any case of
  its letters: nothing but the bridge writes such a tag.
- A start with the conversation, behind that bridge, no longer watches 20
  seconds for a dialog of Claude's screen: there is no screen.
