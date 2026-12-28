- A send of `aweb mail sync` that the service answers with a failure (5xx) is
  `unknown_outcome` and not `refused`: the service, or a proxy before it, can
  fail after the mail is stored. The next catch-up shows whether it is there. A
  send to an address that nobody has is `not_sent`: the mail never went out.
