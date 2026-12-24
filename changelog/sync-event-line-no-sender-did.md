- An `actionable_mail` line of `aweb mail sync` has no `from_did` and no
  `from_stable_id` any more, in the line and in its `raw`: the service says
  them, and the client did not check them. The mail's own line, which the client
  checked, has the sender.
