## Changed

- **The CLI checks the whole supported Node range before it loads the
  framework** (aweb-adyk.2.1). `oats` refuses a Node outside
  `^22.13.0 || >=23.4.0`, package.json's `engines.node`, with
  `E_NODE_UNSUPPORTED` before every command. Before, it refused only below
  Node 22, so 22.0 to 22.12 and 23.0 to 23.3 started and could fail later.
  The refusal's details are `{found, range}` (they were `{found, minimum}`),
  and its message names the range. Only the check is loaded before it: the
  install stamp, the compile cache and every other framework module load
  after it passes. See
  [`E_NODE_UNSUPPORTED`](../desktop-cli-api.md#the-envelope-and-dispatch-errors).
