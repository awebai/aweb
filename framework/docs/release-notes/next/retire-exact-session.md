## Fixed

- **Retire looks only in the agent's own tmux session.** When an agent's
  window was the last of its session, `oats retire` could read the windows of
  another session whose name starts the same, such as `aweb-agents` and
  another directory's `aweb-agents-1a2b3c4d`. An agent of the same name there
  made it refuse with `E_RUNTIME_QUIESCE_FAILED`: the window "is still
  running". See [Retire](../souls-and-instances.md#retire).
