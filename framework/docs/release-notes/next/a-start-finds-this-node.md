## Added

- **A session provider's `launch` is handed `pathAppend`,** the directory of the
  Node that runs the kernel, to put last on the agent's `PATH`. See
  [launch](../capabilities.md#launch).

## Fixed

- **An agent started after a change of Node finds a Node.** A tmux server keeps
  the `PATH` it was started with. Where that named only a Node that is gone, the
  agent's channel, its hooks and its own `oats` did not run, and nothing said
  so. Each start's `PATH` now ends with the directory of the Node that runs the
  kernel; one that is on the `PATH` already is still the one used.
