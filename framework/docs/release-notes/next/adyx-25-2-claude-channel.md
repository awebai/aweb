## Changed

- **An aweb agent on Claude gets its mail through Claude's channel.** A new
  agent started on Claude Code loads aweb's channel plugin, which comes with
  aweb, and nothing is typed into its terminal: mail can no longer answer a
  question the agent shows. Its start confirms Claude's prompt about
  development channels. Agents spawned before keep the wake, as do agents on
  other harnesses ([aweb.messaging](../aweb-messaging.md#how-mail-reaches-the-agent)).
