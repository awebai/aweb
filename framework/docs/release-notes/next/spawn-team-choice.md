## Added

- **`oats spawn <soul> --team <label> "<task>"`: one team chosen per start,
  and the task after the soul.** A person in several teams chooses which of
  the soul's teams an instance joins: `--team <label>` makes it the
  instance's default (`OATS_DEFAULT_TEAM_FROM=spawn`) and its only team
  (`OATS_TEAMS` holds that row only), in the preview, the spawn hooks, the
  record (`instance.json` `teamChoice`) and the home's live team reads. A
  team the soul is not offered is refused with the new kernel code
  `E_TEAM_NOT_ELIGIBLE`, an undeclared one with `E_TEAM_UNKNOWN`, before
  anything is written. A confirmed spawn binds the choice (the decision's
  `effective.team`, only when one was given): an apply without the previewed
  choice, or with another, is `E_DECISION_STALE`, and an idempotency key
  replayed with another is `E_IDEMPOTENCY_CONFLICT`. A home whose chosen team
  is no longer offered has no team and is not given another: `oats inspect
  --home` names it (`teamChoiceLost`) and readiness fails with
  `team-choice-lost`, whose remedy is a new instance in an offered team. The
  task may be given after the soul instead of with `--task`; given both ways
  it is refused (`E_BAD_ARGS`), and a bare `key=value` there is still refused
  as a misplaced `--provider` setting, whose message names `--task` for a
  one-word task of that shape. The kernel lists the feature `spawn-team`;
  a spawn routed with `--server` and `--team` to a host that does not list it
  is refused `E_REMOTE_INCOMPATIBLE` before anything is sent
  ([workspaces.md](../workspaces.md#a-souls-default-team-and-its-teams)).
