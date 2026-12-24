- The stream bridge never guesses whose turn a turn of Claude's is: only a turn
  that Claude opened with the mail's echo answers that mail. Before, when no echo
  came for 30 s, the text of a turn that Claude started by itself could go out as
  the reply. Now, after 2 minutes with no echo and no turn, nothing is sent: the
  agent gets a notice that names the mail and asks for the reply, and the mail
  stays unread until it is answered. An echo that comes late still gets the mail
  its real answer. When Claude takes a second message in the middle of a mail's
  turn, the text of that turn goes to no reader, and the agent is asked for the
  reply.
