## Added

- **An organisation's automations run.** In an organisation's directory,
  `oats automations refresh` (and the tick that runs it) adds the automations
  `aweb-org.yaml` declares to the workspace's triggers and schedules. They are
  read from the Git blob at the commit the signed organisation record names,
  never from the working file. A machine runs one only when its
  `aweb-local.yaml` says `machine: <team>/<machine>` and that is where the
  automation runs. No owner or trust check is added on the host: the
  organisation checked it at review and apply. See
  [Schedules](../schedules.md#an-organisations-automations).
