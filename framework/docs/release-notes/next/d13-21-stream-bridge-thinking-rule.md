## Changed

- **The stream form tells the agent that its thinking reaches nobody.**
  The bridge's rules for Claude have one more line: "Your thinking reaches
  nobody. What the reader must read, write as text, also before a tool
  call." On 19 December 2026 a coordinator and an expert wrote lines meant
  for the reader only in their model's thinking, and the reader never got
  them. A prompt rule has no test that fails without it, and nothing checks
  that the model keeps it
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that
  runs gets it with a refresh.
