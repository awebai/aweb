## Changed

- **An agent needs pi 0.85.1 or newer.** With an older one, `oats spawn`, its
  `--preview` and `oats start` are refused with `E_LAUNCH_EXECUTABLE`, which
  names the version found and how to update it, before a home or a session is
  made; a soul's `Launch` report carries the same `problem`. pi is not run for
  it, and an executable that is not part of pi's npm package is taken as it is
  ([A harness's executable](../execution-targets.md)).
- The refusal of an executable that cannot be run begins with `launch
  configuration <name>:` only where a launch configuration chose it.
