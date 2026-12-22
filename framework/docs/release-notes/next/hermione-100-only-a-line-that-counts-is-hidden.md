## Fixed

- **The client hides only a line that counts.** A mail that starts with a
  key (`thinking: `, `state: `, `parent: ` and the other keys of the thread
  rules) is left out of the text of `aweb mail inbox`, `mail show` and
  `mail threads`, and out of their unread counts, only when it is verified
  and it is the thread's agent's mail to the person, or the person's
  verified one-line rename. A mail whose signature does not cover its body,
  and a third sender's mail in a thread that the person is in, were hidden
  and marked read by `mail inbox` unseen; they are now shown and counted,
  and `mail inbox` marks read only what it showed and the lines that count.
  `mail inbox --count-only` and plain `mail threads` take a row out of a
  count only after the reader's checked copy of that mail counts as a line:
  one more read of the thread's newest 100 mails for each thread that has
  such a row, and for the person's count one read of the thread's pair. For
  a question, such a mail is no line either: `aweb mail answered --by`
  refuses a mail as a line only when it is the person's verified rename.
  Between two agents every mail is still a message, and `--json` keeps
  every mail in `messages`. See [Threads](../aweb-threads.md).
