## Fixed

- **`aweb retire` ends what a failed start left.** When nobody ever answered the
  start's request to join the team, the team's registry now says what came of
  it, 10 minutes after the last ask: with no certificate of the agent there, or
  only a revoked one, the retire is done; an active one is released. Until then,
  and when the registry gives no answer, the home is kept, and the answer says
  what may still exist and the command that settles it. An agent is known in the
  registry by its key, so another member of the same name is never ended
  ([Retire](../aweb-messaging.md#retire)).
- **A connection that was not confirmed no longer keeps an agent's home for
  ever.** The retire runs the start's own connect again, whose answer names the
  workspace to release. When the service refuses that connect, the answer says
  why, and names the command that ends the member.
- **A home that lost a part of itself can be retired.** When the evidence of the
  seat is gone from the home, the registry says whether the agent is still a
  member.
- **A second retire is made by the installed aweb.** The home's own copy of the
  messaging hook has the first try. When its cleanup did not finish, the next
  retire runs the hook of the aweb that is installed, so a mend of the retire
  reaches homes that an earlier version made.
- **A read-only folder in a home no longer breaks its retire half-way.** A folder
  without its owner's write permission, as a Go module cache has, made the
  removal fail after the agent's seat was given back, and no retire ended what
  was left. The retire now opens such a folder itself. One that it cannot open
  refuses the retire before anything is stopped, run or removed. When a removal
  fails all the same, the next retire goes on from there
  ([The removal of the home](../souls-and-instances.md#the-removal-of-the-home)).
- **An agent whose worktree and branch are both gone can be retired.** With
  something in its home to keep, the retire failed with `Remote branch … not
  found in upstream origin`.
