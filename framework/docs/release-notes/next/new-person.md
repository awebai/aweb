## Fixed

- **A harness in `/usr/local/bin` is found on Ubuntu.** Ubuntu puts that
  folder on a user's `PATH` at login, where no shell's start-up file repeats
  it, and the OATS tmux server started without it (`E_HARNESS_UNAVAILABLE`).
  See [the tmux server's environment](../execution-targets.md).

## Changed

- **An agent whose start or removal did not finish says so.** `aweb status`
  (and `oats status`) calls it `FAILED` and names the retire it needs, and
  starting it refuses with the same (`E_INSTANCE_RETIRING`).
- **aweb's agent commands name `aweb`, and their `--help` is short.** See
  [`aweb-org.yaml`](../workspaces.md#aweb-orgyaml-an-organisations-directory).
