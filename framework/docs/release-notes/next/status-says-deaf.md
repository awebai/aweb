## Added

- **`status` shows an aweb agent that cannot hear its mail,** as a `needs input`
  line with the reason. aweb.messaging makes the claim (producer
  `aweb.messaging`, reason `attention`) while the agent's event stream is away
  for 20 seconds or refused, and takes it back when the stream is open.
