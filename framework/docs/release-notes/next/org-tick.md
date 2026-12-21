## Added

- **aweb machine add runs the organisation's automations on that machine.**
  Run in an organisation's directory whose `aweb-local.yaml` names a machine,
  it registers the directory with the host timer and installs the timer, which
  under the native pair runs the pair's launcher. Run anywhere else, it
  installs nothing. The tick drops a directory whose `aweb-local.yaml` is gone
  or has no `machine:`, once none of its jobs holds a slot. `aweb wake service
  remove` also removes the timer when no directory is registered. See
  [Schedules](../schedules.md#an-organisations-automations).
