## Added

- **`status --json --watch`** prints status's JSON on one line, and again
  whenever an agent starts, stops, starts waiting for its person or changes
  in any other way that status shows, so that a program need not keep asking.
  It looks every two seconds, on this machine alone, and ends with the
  process that started it
