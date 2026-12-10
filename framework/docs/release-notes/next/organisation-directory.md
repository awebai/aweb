## Added

- **An organisation's `aweb-org.yaml` is all a spawn needs.** In the directory
  that holds the file `aweb org create` writes, a spawn reads the
  organisation's repositories, packages, default capabilities and teams from
  it, with no `oats-workspace.yaml` and no `oats-local.yaml`. The repositories
  it lists need no `oats-membership.yaml`. A malformed file is refused with the
  line of each problem (`E_ORG_INVALID`). Every soul takes the messaging that
  comes with aweb, and `aweb spawn` joins the agent to its team with no settings
  from the person (`E_TEAM_MEMBERSHIP`, `E_MACHINE_NOT_ADDED`,
  `E_TEAM_ADMISSION`). See
  [`aweb-org.yaml`](../workspaces.md#aweb-orgyaml-an-organisations-directory).

## Changed

- `E_LOCAL_MISSING` and `E_HOME_MISMATCH` name `aweb-org.yaml` beside
  `oats-local.yaml`.
