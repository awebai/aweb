## Added

- **`oats stop <instance> --plan`** shows what a stop would stop, and stops
  nothing. `--plan-revision <rev>` with `--idempotency-key <key>` then stops only
  what that plan showed. The plan, the receipt and the refusals are those of `oats
  instance stop` ([Stop](../desktop-cli-api.md#stop)). Without these flags `oats
  stop` does what it did.

## Changed

- The line `apply with:` of a stop's plan names `--no-recursive` when the plan was
  made with it. Without that flag the command it gave was refused `E_PLAN_STALE`
  for an agent that started others.
