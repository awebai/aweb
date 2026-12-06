## Added

- **`oats spawn <soul> --team <label> "<task>"`: one team chosen per start,
  and the task after the soul.** A person in several teams chooses which of
  the soul's teams an instance joins: `--team <label>` makes it the
  instance's default (`OATS_DEFAULT_TEAM_FROM=spawn`) and its only team
  (`OATS_TEAMS` holds that row only), in the preview, the spawn hooks, the
  record (`instance.json` `teamChoice`) and the home's live team reads. A
  team the soul is not offered is refused with the new kernel code
  `E_TEAM_NOT_ELIGIBLE`, an undeclared one with `E_TEAM_UNKNOWN`, before
  anything is written. The task may be given after the soul instead of with
  `--task`; given both ways it is refused (`E_BAD_ARGS`), and a bare
  `key=value` there is still refused as a misplaced `--provider` setting
  ([workspaces.md](../workspaces.md#a-souls-default-team-and-its-teams)).
