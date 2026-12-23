## Added

- **An aweb agent on Claude can show its reply while it writes it (the stream
  form).** A launch configuration with harness `claude` and the machine's copy
  of aweb.messaging's launcher, `bin/claude-stream`, as its `executable` runs
  Claude behind the bridge that the agent's own home holds: a
  mail is one turn, the turn's text reaches the mail's reader as live drafts
  while it is written, and it is sent as one signed mail when the turn ends. A
  line that starts with `thinking: ` is a thinking line, sent at once. Such a
  launch loads no channel plugin, so its start waits for no prompt about
  development channels. Claude runs headless there: give the configuration
  `yolo: true` or the permissions the agent needs. The reader sees early only
  what Claude's API streams: the text after a tool call arrives in one piece.
  Every other launch is unchanged
<<<<<<< HEAD
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). Where the service
  has no live drafts, `AWEB_STREAM_DRAFTS: local` in the launch
  configuration's `env` hands the drafts to the event streams of the same user
  on the same machine: a stopgap, with no server check. Before the first word
  the reader gets two marks, drafts with no text: `received` when the seat's
  client has the mail's event, and `thinking_started` when the model starts
  to think. While the agent works with a tool, each call is a `step` draft:
  for a command and for a subagent's task its text is the description that
  Claude gives the call, one line of at most 120 characters, and never the
  command, its input or its result; for a `Read` of a picture it is the
  fixed text `Looking at a picture`, and never the file's path; when the calls
  have their results, `thinking_started` follows. `AWEB_STREAM_MODEL_THINKING: on` in the same
  `env` also shows the model's thinking text, as `model_thinking` drafts; it
  is off by default, because the model's service then holds the answer's
  first words for about one second.
=======
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)).
>>>>>>> origin/one-organisation
