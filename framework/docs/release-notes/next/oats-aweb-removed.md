## Removed

- **The `oats.aweb` messaging package is no longer in the official catalog.**
  `package-catalog.json` no longer lists the `oats.aweb` package or its
  `oats.aweb` and `oats.aweb-tasks` capabilities, and the repository carries
  no mirror of them. Messaging comes from aweb itself.
- **Add a machine has no messaging step.** The Desktop's Add a machine dialog
  runs `oats server connect` only, and `/api/servers` no longer answers an
  `aweb` field. The dialog no longer runs `oats aweb connect`, and
  `/api/server-connect` refuses the `aweb` phase as an unknown phase
  (`E_BAD_ARGS`).
