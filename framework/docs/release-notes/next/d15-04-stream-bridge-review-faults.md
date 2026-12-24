## Fixed

- **A mail's text cannot forge a notice of the stream bridge.** The bridge
  gives Claude each mail inside a `<channel …>` tag, and its own notices in the
  same tag. Only `</channel` in lower case was escaped, so a mail with
  `</CHANNEL>` could end its tag and begin a notice. Now every such tag in an
  outside text is escaped, in any case and with white space or characters that
  a reader does not see anywhere in it: in a mail's or chat's text, in the
  client's words on a reply that was not sent, and in a held reply. An app's
  event whose type is named `mail`, `chat`, `control` or `channel`, in any
  case, or is not plain (letters `a` to `z`, digits and `_ . : / -`), is given
  as `app` ([aweb.messaging](../aweb-messaging.md#the-stream-form)).
- **A mail that waits in the stream bridge no longer leaves its text on
  disk.** The bridge's record of a waiting message
  (`.aweb-stream/waiting/`) held the text, decrypted, and whether the sender
  was verified, and the next start gave both to Claude as they stood in the
  file. Now a record only says which message it is. The next start reads the
  message again with the seat's client, which checks its sender again. While
  the registry is away, the message waits for that check for about 11 minutes,
  and then comes as not verified. A record of an older bridge loses its text at the first start. An older
  bridge does not read the new records: after a step back, it names them on
  its terminal and leaves them, and the messages stay unread on the service.
- **A kill of the stream bridge no longer loses the answer to a mail.** A
  mail is marked read when Claude takes it. A bridge that was killed in that
  turn, or while it sent the reply, left no trace of it: no start gave the
  mail again, and nobody was told. Now the bridge writes a record when Claude
  takes the mail (`.aweb-stream/cut/`), and removes it when the reply is sent.
  The next start tells the agent to answer the mail, or to send the whole
  reply again under the same message ID.
- **An agent is told of a reply that was not sent, also after a stop of the
  stream bridge.** A bridge that stopped while a reply waited for its next try
  kept the reply in `.aweb-stream/unsent/`, and said so only on its terminal.
  The notice to the agent was only in memory, so a stop before the agent read
  it lost it too. Now the next start gives the notice, until the agent sends
  the reply or says that none is owed. A file that an older bridge left there has no
  record, and gives no notice; send it by hand, or let it go (the next point).
- **An answer that an agent writes in the turn of such a notice is not lost
  without a word.** That turn's text reaches nobody: the agent sends the reply
  by command. An agent that wrote it as text, as in a mail's own turn, ended
  the matter, and the reader never got the reply. Now each notice says how it
  ends (the command, or `[no reply]`), and the bridge asks again when it saw
  neither: three times in all, and at the next start
  ([what ends a notice](../aweb-messaging.md#what-ends-a-notice)).
- **The stream bridge removes the texts that nobody needs any more.** The file
  of a thinking line goes when the line is sent; it stayed in the temporary
  folder until the bridge ended. The text of an unsent reply goes when the
  agent sends it by command in the notice's turn, or, with no record, at the
  first start after 30 days.
- **The stream bridge asks for no second reply after one by command.** An
  agent can send its reply with the client in the middle of a turn. When a stop
  then cut the turn, the next start said that nothing was sent and asked for
  the reply again, under another message ID: the reader got two. Now the notice
  says that the mail has its reply. When the command was cut or failed, the
  agent is told to look first whether the reply arrived.
- **The stream bridge does not send half an answer.** When Claude's service
  failed in the middle of a turn, what the turn wrote so far went out as the
  final reply, and a turn that wrote nothing left the mail with no answer and
  told nobody. Now the text is kept in `.aweb-stream/unsent/`, and the bridge
  asks the agent to finish the reply and send it: after 5 s, and again, at
  most every 15 min, while Claude's turns end in an error.
- **The rule on verified lines names the second lines too.** An app checks
  the signature and the sender of a mail before it reads `on:` below a waiting
  line or `task:` below an agent line, as for every first line
  ([threads](../aweb-threads.md#verified-lines)).
