## Added

- **The capability `aweb.tasks`,** in `oats.framework`: it teaches an agent to
  use its team's tasks, in the app Tasks. An organization makes it a default
  in `aweb-org.yaml`; `tasks: none` in a soul leaves it out.
- **A default capability can need an app.** With the manifest field
  `requiresApp`, a default is left out of an agent whose team does not have
  the app installed, with the warning `default-without-app`. When a start
  cannot read the team's apps, the default stays, with the warning
  `default-app-unread`. See
  [the manifest](../capabilities.md).
