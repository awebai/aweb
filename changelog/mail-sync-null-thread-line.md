- A `mail` line of `aweb mail sync` has `"thread_line": null` when the mail
  has the signed field but the field is no line that the client knows, or the
  body says something else. That is ordinary mail, whatever its body says.
  A program reads the line from `thread_line` alone, never from the body.
