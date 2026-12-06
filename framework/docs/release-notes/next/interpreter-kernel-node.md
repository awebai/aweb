## Changed

- **The kernel starts its Node children with its own node, never the first
  `node` on `PATH`.** A hook, an operation and a dispatched package command
  run with the node that `OATS_NODE_BIN` names. A hook command stays stored as
  `node '<script>' …`; its leading `node` is taken to be that node when it
  runs, so homes spawned before this change follow it too, and what a home
  keeps names no node that could go stale. Started by the native pair's
  launcher, the kernel's node is the path the launcher ran it with, with no
  "node path is not stable" warning. A kernel whose environment holds an
  `OATS_NODE_BIN` that is the very path running it keeps that path. Otherwise
  `OATS_NODE_BIN` is computed as before. `OATS_CLI_BIN` keeps its meaning and
  its mode bit; run it with `OATS_NODE_BIN`. See
  [the node a hook writes down](../capabilities.md#the-node-a-hook-writes-down).
