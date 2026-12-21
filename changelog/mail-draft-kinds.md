- `aweb mail draft` sends every draft kind that the server takes: besides
  `text` and `thinking`, also `model_thinking`, `step`, `received` and
  `thinking_started`. Before, the client refused these four before any
  request. It checks the server's rules first: a mark (`received`,
  `thinking_started`) has no text and is never final, and a `step` is never
  final, with one line of at most 120 characters or no text. A mark and a
  `step` need no body. With `--stdin`, a mail's newest `text` draft and its
  newest status wait apart, so a status no longer replaces the text that
  waits, and a line that is not a valid draft is reported before it waits,
  so it no longer replaces a draft that waits.
