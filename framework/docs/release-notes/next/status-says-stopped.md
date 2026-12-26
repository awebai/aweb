## Changed

- **`status` says `stopped`, and `not started yet`.** An agent that was stopped
  and one that never ran both read `idle`, the word for one that runs and rests.
  A row of an earlier kernel that does not say how its session ended reads
  `not running`. `start` says when the conversation is a new one, and `stop`
  names `--continue`. The JSON is as before.
