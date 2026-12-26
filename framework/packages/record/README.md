# Native session records

What the kernel knows of the sessions its harnesses keep: a dependency-free
package inside `@awebai/oats`, never published by itself.

- `lib/native-history.mjs` and `bin/record-native-start.mjs`: a receipt of each
  start, beside the home, that says where the harness keeps its transcripts.
  `lib/session-roots.mjs` reads those places from the start's own environment.
- `lib/last-conversation.mjs`: the conversation a start goes on with, found
  through those receipts. `lib/formats.mjs` lists each harness's transcripts,
  `lib/file-lines.mjs` reads them in bounded memory, and
  `lib/sessions-for-home.mjs` with `lib/session-snapshot.mjs` tells which of
  them are a home's.
- `lib/process-identity.mjs`: what a lock names its holder by, and whether that
  holder can still act. `lib/directory-identity.mjs`: whether a folder is the
  same one.

No transcript is copied anywhere.
