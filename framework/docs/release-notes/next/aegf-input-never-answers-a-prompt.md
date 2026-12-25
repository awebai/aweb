## Fixed

- **What is typed into an agent's terminal can no longer answer a prompt the
  agent is showing its person.** A mail wake, a scheduled wake or an
  `oats session input` ends with an Enter. Over Claude's permission prompt that
  Enter took "Yes", and the command ran; a question took the text as its
  answer. Now nothing is typed unless the agent waits for a message. The mail
  stays waiting and is tried again.
- **An input is reported delivered only when the agent took it as a message.**
  Before, one that answered a prompt was reported submitted and verified.

## Upgrade

- **Mail to a working agent waits until its turn ends.** It was typed during
  the turn before.
- **An agent on pi or Codex gets no wake and no `oats session input` on tmux:**
  only Claude Code says when it waits for a message, and agy's screen is read.
  The input is refused at once, saying why, and an aweb seat spawned on such a
  harness warns that its mail waits unread until it is asked to read it.
