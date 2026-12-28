## Added

- **`aweb.memory`: a new agent reads what the agents of its own soul did
  before it, word for word.** A capability of `oats.framework` that fills no
  layer and keeps no session, copy or summary. An organisation names its
  session reader, one command, in `aweb-org.yaml`:
  `memory: { reader: [<command>, <argument>, …] }`, 1 to 8 plain words. A soul
  that takes `aweb.memory` then gets a start card in its `TASK.md` (the
  sessions to start from, with the agent's Task and thread when its spawn is
  tied to one) and a command in its home,
  `.oats/modules/aweb.memory/bin/memory`:
  `sql [--any-soul] "<SELECT …>" [--match "<words>"] [--json]`, `card` and
  `help`. The reader runs with no shell and a time limit, and one that fails,
  is missing or hangs never stops a start: the briefing says so in one line.
  With no reader named there is no card, and the command says so and exits 0.
  The contract, so that any organisation can write a reader:
  [The session reader](../session-reader.md).
- **`aweb-org.yaml` takes `memory:`.** `aweb org check` refuses a wrong shape,
  `aweb org plan` names the session reader among what is not compared, and
  `aweb org apply` sends it nowhere. A build of aweb before this one refuses
  the whole file while the key is in it: add it once every machine that reads
  the file runs this one.
- **A spawn hook gets the spawn's tie to a thread, `OATS_FOR_THREAD`.** For a
  spawn with `--for-thread`, the `forThread` that `instance.json` will hold, as
  one line of JSON; the record is written after the spawn hooks. It is set for
  no other spawn and no other hook, reserved, and never inherited
  ([Commands and hooks](../capabilities.md#commands-and-hooks)).
