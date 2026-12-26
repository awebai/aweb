- When `aweb` reads mail or chat, it asks who answers for a sender with a permanent
  ID, as the channel does, and gives it as `responsibility` in `--json`. A message
  from an identity that had ended when it came is `failed`. What came before the end
  keeps its status, and is shown with "this identity has ended since" (`ended_at`).
  The registry of the sender's ID has to run awid-service 0.5.34 or newer: an older
  one does not say whether an ID is enrolled, and every sender with a permanent ID
  there reads `verification_stale`. Update a registry of your own first.
