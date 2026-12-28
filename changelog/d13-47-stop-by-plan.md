- `aweb stop <agent> --plan` shows which agents a stop would stop, and stops
  nothing. The same command with that plan's `--plan-revision` and an
  `--idempotency-key` stops only what the plan showed.
