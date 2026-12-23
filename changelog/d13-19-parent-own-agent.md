- A thread's parent counts only from the thread's own agent, in a verified
  mail of a thread with its person (this fork takes upstream's rule). Read
  as that agent, only its own `parent: ` lines count; read as the person,
  only the other participant's, when its signed mail and its ID verify as an
  agent. Another agent's line sets nothing, and between two agents a parent
  line is a message that gives no parent. `--parent` is refused with
  `parent_requires_agent` for a person or an agent that the client cannot
  verify. In a thread that the person is in, the client still leaves the
  thread's agent's verified parent line out of its text and unread counts.
  See "The parent of a thread" in `framework/docs/aweb-threads.md`.
