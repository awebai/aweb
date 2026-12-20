- The check of a thread's parent line reads the registry's status of a
  sender once for each command, not once for each thread, so a person's list
  of many child threads stays under the registry's rate limit. A line whose
  sender cannot be checked now (DNS, a route, the registry's refusal or its
  rate limit) no longer reads as "no parent": `thread.unknown` says so, the
  questions are still told and the thread's acts go on, and the next read
  checks again. The text of a thread names its parent once (the merge had
  printed it twice). See "Parent threads" in `docs/mail-and-chat.md`.
