## Changed

- **An agent closes its question with the person's words itself.** The aweb
  client now asks version 2 questions: the person's choice closes one, and the
  person's words never do. When their words answer it, the agent says so with
  `aweb mail answered <question> --by <their message>`. The skills
  `aweb-standing-mail` (aweb.messaging), `work-in-threads` and
  `thread-messages` and the inject of aweb.threads now say this. A question
  asked before version 2 keeps its rule: the person's next mail closes it. The
  rule is the client's (`docs/mail-and-chat.md`, "Questions in a thread").
  An agent that runs gets the new text at its next spawn.
