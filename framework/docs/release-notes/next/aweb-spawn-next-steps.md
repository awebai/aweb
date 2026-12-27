## Changed

- **`aweb spawn` says what to do next** (first-run analysis, T4f). Under
  aweb, a spawn that started its agent prints the command that attaches to
  it, and the command that mails it. The mail command names the team the
  agent was started in (`aweb mail send --team TEAM --to NAME ...`), which
  its home records, because a bare name is looked up in the person's active
  team. A spawn with `--no-launch` prints the command that starts it.
  `--json` is unchanged.
