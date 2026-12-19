## Changed

- **`aweb.threads` 0.5.2: a thread's parent, a plan's sign-off, and three
  rules for a tidy list.** A thread says which thread it works for, with
  `--parent` on `aweb mail send` and `aweb mail ask`, where the app nests
  threads by it, and such an app nests the threads by that fact and not by
  which agent started which; a done child is hidden under its open parent,
  and the app shows the done ones when the person asks, and all leave the list when the parent is resolved. `docs/aweb-threads.md`, "The parent of a thread", says what an
  app parses. A plan needs the person's specific sign-off: the first showing
  asks only for feedback, each revision shows the whole plan, the sign-off is
  one short question that is asked only when nothing of the person is open,
  and no work of the plan starts before it. A thread's subject is a short
  title (2 to 4 words, at most 28 characters, never a question). A question
  is for a short decision, and a plan is a message. An agent resolves a
  thread in the same turn as its last answer.
