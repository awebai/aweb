## Fixed

- **The host timer of the native pair follows an update of aweb.** The unit
  names the launcher of the version that wrote it, and only `aweb machine add`
  wrote it. After an update the old version went on ticking: it refused an
  organisation's file with anything newer in it, and an agent that is always on
  did not come back. The launcher's private `tick-renew`, which `aweb wake
  service install` runs, writes the unit for the new release. It keeps the
  unit's `PATH`, and its node while that can run the new release, and leaves a
  unit alone that `oats schedule host install` wrote
  ([an organisation's machine](../schedules.md)).
- **On macOS a timer that is replaced while its tick runs is loaded again.**
  launchd refuses the load until that tick has ended, and the timer stayed off.
  The load is now tried again for ten seconds.
