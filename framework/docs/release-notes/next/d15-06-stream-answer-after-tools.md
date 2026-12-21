## Changed

- **The stream form tells the agent to write the whole answer after its last
  tool call.** The bridge's rules for Claude have one more line, beside the
  rule that its thinking reaches nobody: "Write the whole answer as text
  after your last tool call: the reader gets only your text, and an answer
  that is only in your thinking is lost." On 21 December 2026 a lead wrote
  its whole answer to the person only in its thinking, then made a tool call,
  then wrote one last sentence, and the reader got only that sentence. The
  bridge kept every text of the turn: the answer was never text. A prompt
  rule has no test that fails without it, and nothing checks that the model
  keeps it ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent
  that runs gets it with a refresh.
