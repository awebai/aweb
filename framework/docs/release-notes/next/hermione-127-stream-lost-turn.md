## Fixed

- **The stream form loses no turn to an error of Claude's service or of its
  account.** On 24 December 2026 a Claude account refused every request for an
  hour, and at least 16 agents stood still until somebody wrote to them. A mail's
  turn was asked again already. Now:
  - Every other turn is asked again too: one that Claude started itself, the
    first task, a typed line, a chat, a notice, and one that went on after its
    reply was sent. The agent gets one notice for all
    of them (`notice="turn_stopped"`), after 5 s, 15 s, 1 min, 5 min and then
    every 15 min, and at the next start.
  - While the account refuses (an expired sign-in, a refused subscription, a
    used-up limit), the bridge gives nothing new. One turn at a time is a try, at
    the same waits, and the first that ends well frees what waited, in its order.
    A message that waits is not marked read. A message of the agent's own person
    makes the try at once.
  - The notice of a turn that an error ended says that no command that ran is to
    be run again.

  ([aweb.messaging](../aweb-messaging.md#the-stream-form)). An agent that runs
  gets it with a refresh.
