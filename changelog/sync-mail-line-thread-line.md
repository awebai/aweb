- The `mail` line of `aweb mail sync` has the signed field `thread_line` beside
  `mail`, with the keys and values that the sender signed, when the mail has
  one that its body agrees with. A program reads an agent's state, points or
  parent there and does not split the body. It is `null` when the mail has the
  field but the field is no known line or the body says something else: that is
  ordinary mail, whatever its body says. All else in the line stays as it was,
  and a mail with no such field has the line that it had.
