## Added

- **`aweb.threads`: a thread line can travel as a typed signed field,**
  `thread_line`, beside its body line ([Threads, "Verified lines"](../aweb-threads.md#verified-lines)).
  When a mail carries the field it is authoritative and must match the body
  line; a mail whose field and body disagree is an ordinary message. A mail
  without the field is read from its body as before.
