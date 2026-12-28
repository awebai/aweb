## Fixed

- **The stream form no longer loses an answer that Claude wrote before its
  last command.** Claude's service does not give back, as text, a longer text
  that the model writes between two tool calls: it comes as a `thinking` block
  with a short summary, and the model still believes that the reader has it.
  On 21 and 22 December 2026 a person got only the last short sentence of an
  answer. The bridge does three things now:
  - Its rules for Claude say: write the whole reply after your last tool call,
    one time, and before a call nothing but one short thinking line. They no
    longer say that a text before a tool call is part of the reply.
  - When the stream shows such a summary in a turn on a mail, the hook after a
    tool call tells the agent that its words did not reach the reader. The
    same hook, which also tells of waiting mail, now runs after a call that
    fails too (`PostToolUseFailure`).
  - When the turn ends with less text than that summary has, the bridge holds
    the reply and asks the agent one time for the whole answer
    (`notice="reply_short"`). It is still one mail. When the agent has nothing
    to add, the short reply is sent as it is. When the bridge cannot tell
    whether the new text is the whole answer, both go in the one mail. A stop
    meanwhile loses nothing, and asks for nothing when the agent already sent
    the reply by command.

  With `AWEB_STREAM_MODEL_THINKING: on` only the rules hold, and a launch with
  a `--settings` of its own gets no note from the hook
  ([aweb.messaging](../aweb-messaging.md#a-text-before-a-tool-call)). An agent
  that runs gets it with a refresh.
