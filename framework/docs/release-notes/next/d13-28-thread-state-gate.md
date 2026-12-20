## Added

- **The stream form keeps the state of a thread with the person.** In a turn
  on a mail of the seat's own person (not an act: `Resolved.`, `Reopened.` or
  a one-line `title: `), the bridge sends `state: working` into the mail's
  thread when Claude takes the mail, and again every 2 minutes while the turn
  runs. At the turn's end, after the reply, it reads the thread's state one
  time: the thread must be resolved, have an open question, or wait
  (`state: waiting`, which the bridge sends again). When none holds, the
  agent gets one more turn, one time, that asks it to do one of the three;
  after that turn, when none holds still, the bridge sends `state: idle`.
  When the thread's newest state line could not be verified now
  (`state_check`), the gate passes and sends nothing. A turn that ended in an
  error has no gate, and a gate gives way to a later turn on the same thread.
  A system message of an app (a first line of one bracketed lowercase word,
  as `[check]` or `[desk] …`) gets no working line and no gate.
  Before, an agent sent these lines by hand and forgot them. An encrypted
  thread, a chat and an agent's mail get none
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). The client
  needs `aweb mail state` and the thread state's `state` field
  (`docs/mail-and-chat.md`, "The state of a thread"). An agent that runs gets
  it with a refresh.
