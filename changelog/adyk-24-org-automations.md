- Automations: an automation that `aweb-org.yaml` declares under a team now
  runs. A soul's automation runs on a schedule, in the machine's own time zone,
  or on a pull request event of the team's repositories (or, with none, the
  organisation's own). It runs exactly as the organisation applied it: from
  the commit that the signed organisation record names, never from the working
  file. It runs only on the machine that `aweb-local.yaml` names
  (`machine: <team>/<machine>`). `aweb schedule list|show|test`,
  `aweb trigger list|show|status|test` and `aweb automations refresh` show
  them and their past runs. `aweb org check` refuses an automation of a
  permanent agent, and one with neither a schedule nor a trigger: those do not
  run yet.
