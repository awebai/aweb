## Added

- **`aweb spawn aweb-agent`: an agent that comes with aweb.** It adds a soul or
  a team to `aweb-org.yaml` when asked, and checks the file. A team that lists
  `aweb-agent` offers it.
- **Claude does not ask whether to trust an agent's folder under aweb.** Each
  start records it for that agent's own home, as `aweb machine add` now says; a
  machine added before this does it too
  ([harness-trust.md](../harness-trust.md)).

## Changed

- **Under aweb an agent runs on Claude Code when nothing names a harness**, not
  pi ([Launch preferences](../configuration.md#launch-preferences)).

- **`aweb spawn <soul>` picks the person's team.** Where several teams offer the
  soul, a start with no `--team` joins the one the person is a member of. No
  agent starts in the `admin` team (`E_TEAM_ADMIN`)
  ([`aweb-org.yaml`](../workspaces.md#aweb-orgyaml-an-organisations-directory)).
