- When `aweb` reads mail or chat, it asks who answers for a sender with a permanent
  ID, as the channel does, and gives it as `responsibility` in `--json`. A message
  from an identity that had ended when it came is `failed`. What came before the end
  keeps its status, and is shown with "this identity has ended since" (`ended_at`).
