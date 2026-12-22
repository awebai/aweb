## Added

- **opencode is a launch harness:** `aweb spawn <soul> --harness opencode`
  (`oats spawn`, `start`, `session start|restart`, launch configurations,
  soul launch preferences, schedules and triggers take it too), and
  `harnesses` in `oats version --json` lists it. It runs opencode's terminal
  interface in the agent's home, and mail and chat reach it through the wake
  broker, as they reach Codex. An opencode start always names its model as
  `<provider>/<model>` and carries that provider's API key as
  `OPENCODE_PROVIDER_API_KEY`; without either it is refused before anything
  is made or started (`E_OPENCODE_MODEL_REQUIRED`,
  `E_OPENCODE_CREDENTIAL_MISSING`), because opencode with no credential
  works on a free hosted model of its own. Its pane is confined to the
  model's provider. A lost opencode session starts fresh; its turns are not
  reported and its transcripts are not captured.
  See [opencode](../souls-and-instances.md#opencode).
