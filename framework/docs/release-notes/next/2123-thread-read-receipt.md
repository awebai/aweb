## Changed

- **`state: read` is the stream bridge's receipt for one message** in the
  thread rules ([Threads, "The quiet lines"](../aweb-threads.md#the-quiet-lines-a-threads-state-a-thread-that-starts-a-threads-title)).
  It ends the wait for the message it answers and folds the turn's thinking
  lines into one row. It is never the thread's newest state, so a `waiting`
  before it still holds. Its typed field names the message it answers.
