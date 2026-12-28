## Added

- **The stream form tells the agent, in its turn, that a message waits.** A
  mail does not interrupt a turn, and a turn can last hours. Before, an agent
  that asked a question and worked on in the same turn did not know that the
  answer was in: on 20 December 2026 a developer's answer waited 54 minutes
  behind a turn that never ended. Now, after each tool call, a `PostToolUse`
  hook of `aweb.messaging` adds one line to Claude's context for each message
  that waits behind the turn and was not told yet: the sender's address, the
  message ID and the send time, never the subject or the text, then "It comes
  when this turn ends. End the turn when you wait for it." Each message is
  told one time (`.aweb-stream/told`), at most 5 lines and then how many more,
  and only in the agent's own tool calls, never a subagent's.
  The hook never fails a tool call, and a run reads for at most 1 s; what it
  did not read is told at the next call. It starts one `node` process for each
  tool call. The bridge gives Claude the hook in its
  `--settings`; a launch with a `--settings` of its own gets no hook, and the
  terminal says so. The bridge's rules gain one line: "Mail comes only
  between turns: when you wait for an answer, end your turn"
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that runs
  gets it with a refresh.
