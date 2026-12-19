## Changed

- **An aweb agent is told that its person's words answer its question.** The
  mail skill of aweb.messaging (`aweb-standing-mail`) now says: the person's
  next mail in the thread closes the agent's open question, whatever it says;
  when the words did not answer it, the agent answers what they wrote and asks
  again. Before, the skill told the agent to withdraw a question that a reply
  had settled, and until it did, the person could not resolve the thread. The
  rule itself is the client's (`docs/mail-and-chat.md`, "Questions in a
  thread"). An agent that runs gets the new text at its next spawn.
- **An aweb agent is told what a dropped question is.** The same skill now
  says: the person may resolve the thread while the agent's question is open;
  the question is then `dropped`, not answered; the agent sends no reply,
  takes no choice for them, and does not ask it again unless they write again.
