## Added

- **`aweb mail threads --rows-only`** lists the service's rows of a page as
  they are and reads no thread, so it costs one request whatever the page
  holds. Plain `mail threads` reads each thread with unread mail whole, to
  leave an agent's lines out of its unread counts and last lines. The JSON of
  `--rows-only` says `"rows_only": true`, and its counts and last lines include
  those lines. It cannot be used with `--state`.
