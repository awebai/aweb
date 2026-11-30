# coord-workflows resource pack

Successor to the bootstrap-era `aweb-team-coord-worktrees` template.

This pack provides harness-neutral resources for a coordinator/developer/reviewer
team. It does **not** create identities, teams, `.aw` state, git worktrees, or
runtime-specific canonical files.

## Apply

1. Create or join the team explicitly:

   ```bash
   aw init
   aw team invite
   aw team join <invite-token>
   aw check
   ```

   Run `aw init` in the first workspace. The printed `aw team join` command
   connects each fresh invited workspace using the service URL in its token;
   no separate connect command is needed. Use `aw workspace connect` only for
   an already-certified identity or an intentional `aw team join --no-connect`.

2. Copy/adapt the resources under `resources/` into your repo for review.
3. Place `resources/instructions.md` where every agent of the team reads it:
   through the adapters into each agent's docs, or through your orchestrator's
   composition.

4. Use normal `git worktree` commands when you want separate working copies;
   then connect each workspace with `aw team join`, or use `aw workspace
   connect` for an already-installed certificate.

See `docs/resource-pack-template-contract.md` in the aweb repo for the contract.
