## Added

- **`harnessExecutables` in `oats version --json`.** For each harness the
  kernel starts, the command a launch looks up on PATH when no launch
  configuration declares another. A client can tell from it whether a
  harness is on the machine without starting anything. See
  [the Desktop CLI contract](../desktop-cli-api.md).
