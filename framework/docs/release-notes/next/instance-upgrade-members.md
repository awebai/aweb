## Added

- **`oats instance upgrade <instance> --members`** moves member modules to the
  member's current commit, recomposes the soul body from its current member
  commit, and adds or removes member capabilities to match the soul's present
  list when they declare no lifecycle hooks and fill no provider slot (any
  added or removed capability with a hook or provider slot refuses the plan
  with `E_UPGRADE_REFUSED`). `--members --plan` is read-only and also works on
  a running home; apply still requires a stopped home, and `--undo` restores
  moved/added/removed member modules and the soul body. Default `oats instance
  upgrade` without `--members` is unchanged.
