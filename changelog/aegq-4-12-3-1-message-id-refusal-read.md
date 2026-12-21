- Under `--message-id`, a refused send (a 4xx answer other than 408 or 429,
  such as a 403 when the recipient no longer admits the sender; the service
  checks admission before the ID) is followed by one read of the message by
  its ID: a verified row of this mail gives `sent_before` (or
  `sent_before_body_not_compared`), and any other outcome keeps the refusal as
  it is. The answer of a send leaves out `status` and `delivered_at` when they
  are empty, so the `--json` answer of a `sent_before` has no `status` (its
  `delivered_at` is the stored mail's time).
