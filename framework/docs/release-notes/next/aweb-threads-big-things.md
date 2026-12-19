## Changed

- **`aweb.threads` 0.6.0: the maintainer routes by big thing, and four more
  marked lines.** The top threads are the maintainer's, one for each big
  thing (a feature, a move, a test round of one app: not a whole product,
  and not one point). The maintainer sorts each new message of the person,
  and each comment of a test round, with one decision: a thing of a big
  thing that runs is passed to its thread, a new big thing gets one top
  thread, a small thing is done where it was written. It shows the person
  where each thing went. Every other agent's thread with the person is a
  child, and an agent with no parent in its task asks the maintainer.
  `docs/aweb-threads.md` says what an app parses for the new lines: a
  thread's state (`state: `), a thread that starts (`starting: `), a thread's
  title (`title: `), and a thread that moved (`moved: `). A title says what
  the thread is, as the person would say it, with no length rule and no
  label after a colon. The first showing of a plan has one short question
  for feedback, which is not the sign-off. In a resolved thread, the box
  where the person writes says that a message makes it active again.
