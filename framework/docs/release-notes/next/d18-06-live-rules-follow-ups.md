## Changed

- **`oats instance renew` no longer reads the agent's own files,** and no longer
  moves the spawn baseline. A renewed home counts as changed since its spawn, so
  its retire keeps a recovery copy
  ([New rules while an agent runs](../upgrading.md#new-rules-while-an-agent-runs)).
- **Each agent has 60 seconds in `oats instance renew --running`.** One that takes
  longer is `failed` with its reason and no `code`, and the ones after it get
  their rules.
- **`oats instance upgrade` does not read a home of more than 5,000 files and
  folders, or 256 MB,** to learn whether it changed since its spawn: it counts as
  changed (`homeChangedSinceSpawn: true`), and its retire keeps a recovery copy.
  `work` and what a retire does not copy do not count. So a quiet restart no
  longer keeps an agent stopped while its build cache is read.

## Fixed

- **`oats status` no longer says that rules are `current` when nobody looked.** A
  running agent whose program gives no notices, and which no renewal read yet, is
  `not checked yet` (`rules.state`: `unchecked`)
  ([New rules while an agent runs](../upgrading.md#new-rules-while-an-agent-runs)).
- **A start by somebody else no longer takes a conversation away in the middle of
  a quiet restart.** The restart stops the agent and starts it with its
  conversation. A plain start between the two began an empty one in its place. It
  now waits for the restart's end, two minutes at most, its own start included
  ([Commands that meet on one home](../desktop-cli-api.md#lifecycle-pairs)).
- **An upgrade that was killed leaves its temporary folder for an hour, not for
  ever.** The folder's name now holds the process
  (`oats-upgrade-plan-<process>-…`), and the next upgrade or renewal removes it
  when that process is gone. So a quiet restart that a time limit ends leaves
  nothing for long. Folders with the old name stay.
- **A turn that Claude takes late marks only its own notice of changed rules.** A
  newer notice, which the turn after it has, was marked as told too: when the
  program was ended before that turn, the agent never got the newer change
  ([The stream form](../aweb-messaging.md#the-stream-form)). An agent that runs
  gets this with a restart.
