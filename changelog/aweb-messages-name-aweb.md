- Every message the `aweb` binary prints names `aweb` commands, not the old `aw` binary. A command aweb does not have is replaced by the one that does the job:
  - `aw id team invite` becomes `aweb team invite`;
  - `aw id show` becomes `aweb who`;
  - `aw init --join-from` becomes `aweb team join`;
  - `aw workspace migrate-multi-team` becomes `aweb init`;
  - `aw id team switch` becomes `--team NAME:DOMAIN`.

  Where aweb has no command that reads the state (`aw doctor`, a namespace or address write whose answer was lost), the message drops the command. The "upgrade aw/Pi/channel" advice says to publish a key with `aweb id encryption-key setup` or the recipient's own client's equivalent. A test fails if a string in the client's source names `aw` as a command.
