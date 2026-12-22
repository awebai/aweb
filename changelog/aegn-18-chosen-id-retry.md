- Mail: a retry under the same `--message-id` is now compared with the stored
  mail when it is encrypted, through the sender's own copy: the same mail is
  `sent_before`, another body is a `conflict` (exit 2). Before, another body
  ended `sent_before_body_not_compared`, exit 0, and was never sent. That
  result remains only for a stored mail this home cannot open, and one line
  on stderr says why. A federated send whose ID another mail holds is now a
  `conflict` too, where it was a bare 409.
