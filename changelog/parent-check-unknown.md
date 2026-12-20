- `aweb mail show` and `aweb mail threads --state` check the sender of a
  thread's parent line once for each command, not once for each thread, so a
  person's list of many child threads no longer runs into the registry's rate
  limit. A line whose sender cannot be checked now (DNS, a route, the
  registry's refusal or its rate limit) no longer reads as "no parent":
  `thread.unknown` names it, the parent of the proven lines before it stays,
  the thread's questions are still told and its acts go on. A sender that is
  not the thread's agent still gives no parent.
