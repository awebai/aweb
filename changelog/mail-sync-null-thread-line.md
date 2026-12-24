- A `mail` line of `aweb mail sync` has `"thread_line": null` when the mail
  has the signed field but the field is no line that the client knows, or the
  body says something else. That is ordinary mail, whatever its body says.
  Before, the line had no `thread_line` then, as for a mail without the field,
  so a program could read the line from the body.
