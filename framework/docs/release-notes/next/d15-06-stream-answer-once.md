## Changed

- **The stream form's agent writes no part of its answer two times.** The
  reply holds every text of the turn. The line that asks the agent to end
  with the answer after its last tool call also says that what it wrote
  before that call is already in the reply, and is not written again. So a
  part of the answer that came before a tool call does not reach the reader
  a second time ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An
  agent that runs gets it with a refresh.
