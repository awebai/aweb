## Added

- **`aweb-org.yaml` takes `rules: { threads-close-by-themselves: true }`,** off
  with no key. A thread between a person and an agent of the organisation is
  then open exactly while something is owed in it, and no agent closes one or
  keeps one open by an act of its own. The organisation's definition gives it as
  `threadsCloseByThemselves`; the kernel does nothing by it. A build of aweb
  before this one refuses the whole file while the key is in it: add it once
  every machine that reads the file runs this one
  ([`aweb-org.yaml`](../workspaces.md#aweb-orgyaml-an-organisations-directory)).
- **There, the stream form gives an agent its thread's card.** With a mail of
  the person, the agent gets the thread's title, its Task and what is owed in it
  now, and waits at most 2 seconds for it. When nothing is owed at the turn's
  end, it is told one time that the thread closes. This takes the place of the
  gate: the bridge sends no `state: idle` and no `state: waiting` again
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). With the switch off
  the stream form is as before. An agent that runs gets it with a refresh.
