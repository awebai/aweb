## Added

- **opencode is a launch harness:** `aweb spawn <soul> --harness opencode`
  (`oats spawn`, `start`, `session start|restart`, launch configurations,
  soul launch preferences, schedules and triggers take it too), and
  `harnesses` in `oats version --json` lists it. It runs opencode 2's
  terminal interface in the agent's home (checked against 2.6.7), and mail
  and chat reach it through the wake broker, as they reach Codex. An
  opencode start always names its model as
  `<provider>/<model>` and carries that provider's own API key as
  `OPENCODE_<PROVIDER>_API_KEY`; without either it is refused before anything
  is made or started (`E_OPENCODE_MODEL_REQUIRED`,
  `E_OPENCODE_CREDENTIAL_MISSING`), because opencode with no credential
  works on a free hosted model of its own. Its pane is confined to the
  model's provider, unless the person's own opencode configuration enables
  another. Its task, and every later message, is typed only while
  opencode's screen names the agent's model; a start that never shows it is
  stopped and fails, and `oats session inspect` answers `blocked` while a
  wake would be refused. opencode runs in tmux only. A provider id is
  lower-case letters, digits and single dashes, and a launch that passes
  opencode a prompt itself is refused. A lost opencode session starts
  fresh; its turns are not reported and its transcripts are not captured.
  See [opencode](../souls-and-instances.md#opencode).
