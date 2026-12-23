## Fixed

- **aweb's commands act on the organisation's own agents.** `aweb status`,
  `stop`, `start` and `retire` took the nearest `agents/`, or the one
  `PI_AGENTS_ROOT` named, and so could stop or retire an agent OATS runs on the
  same machine. They and `aweb spawn` now need an `aweb-org.yaml`, refuse an
  agent that is not its organisation's, and run their agents in the tmux
  session of their own directory, apart from OATS's. See
  [`aweb-org.yaml`](../workspaces.md#aweb-orgyaml-an-organisations-directory).
