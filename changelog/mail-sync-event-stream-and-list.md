- `aweb mail sync` takes mail from the person's event stream (`aweb events
  stream`) and their list of threads, and follows the passive watch of mail
  changes beside them for what makes no event: an agent's quiet lines, resolve
  and reopen, and what the person sent with another program. Before, it
  followed the passive watch alone. Its stdout has the event stream's lines
  too (`connected`, `actionable_mail`, `message_draft`); an `actionable_mail`
  line there has no subject and no sender but `from_alias`, since the client
  did not check them. A catch-up prints thread by thread, a `thread` line and
  then its mails. A `mail` line can come two times, so a program keys on
  `message_id`. **The first start with a cursor of the earlier sync (`s2.`)
  reads every thread again, whole,** after a `replay` line; its next `synced`
  cursor resumes as before.
