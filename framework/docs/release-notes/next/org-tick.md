## Added

- **aweb machine add runs the organisation's automations on that machine.**
  Run in an organisation's directory whose `aweb-local.yaml` names a machine,
  it registers the directory with the host timer and installs the timer, which
  under the native pair runs the pair's launcher. Run anywhere else, it
  installs nothing. The tick drops a directory whose `aweb-local.yaml` is gone
  or has no `machine:`, once none of its jobs holds a slot. `aweb wake service
  remove` also removes the timer when no directory is registered. See
  [Schedules](../schedules.md#an-organisations-automations).

## Fixed

- **An organisation's schedule or trigger starts its agent under the native
  pair.** The scheduler and the triggers started their commands with
  `bin/oats.mjs`, outside the pair, so an organisation's start was refused
  with "an agent joins its team through aweb". They now run the pair's
  launcher when the pair started them.
