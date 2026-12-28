## Fixed

- **`aweb mail send --parent <id>` / `aweb mail ask --parent <id>`**: the
  client now refuses, before any mail goes out, a parent that is the thread
  itself (`parent_is_thread`), or a thread whose own chain of parents leads
  back to this thread (`parent_loop`). A parent that this identity cannot read
  (another agent's thread with the person) is sent, with no loop check.
  `--parent none` stays allowed. A person, and an agent that the client
  cannot verify, gets `parent_requires_agent`. A parent counts only from
  the thread's own agent, in a thread with its person: between two agents a
  parent line is a message and gives no parent, so the client reads no
  chain there and sends the line. On read, `mail show` and
  `mail threads --state` give no `parent_conversation_id` for a stored parent
  line that names the thread itself or makes a loop: such a thread reads as a
  top thread.
- **Lines are not messages**: the thread's agent's verified `thinking: `,
  `points: `, `state: `, `starting: `, `title: `, `moved: `, `agent: ` and
  `task: ` mail to the person, and the person's verified one-line `title: `
  rename, are now left out of the text of
  `mail show`, `mail inbox` and `mail threads`, out of every unread count, and
  are never a thread's last line, as the `parent: ` line already was. Plain
  `mail threads` reads no more threads than before, so a thread with no unread
  mail whose last mail is such a line keeps it as its preview there. `--json`
  keeps them in `messages`. Any other mail of the person stays a message.
  This holds only in a thread that the person is in: between two agents every
  mail is a message, also the `parent: ` line, so `mail inbox` never marks an
  agent's mail read unseen.
- **The person's rename does not close an open question.** A mail of the
  person whose whole body is one `title: ` line is an act: the question stays
  open on both sides until the person's next real mail. The mail skill of
  aweb.messaging (`aweb-standing-mail`) says so.
