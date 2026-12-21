- In this fork, a send of `aweb mail sync` takes `message_id`, as
  `aweb mail send --message-id` does: the same send again under that ID never
  makes a second message, and its `sent` or `error` line carries the same
  `result` (`sent`, `sent_before`, `sent_before_body_not_compared`,
  `conflict` or `unknown`). A `message_id` in another form is a bad line.
