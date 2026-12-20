## Fixed

- **A start on Claude Code 2.1.345 confirms the prompt about the marketplace
  channel again.** Claude 2.1.345 writes the prompt's last line in lower case
  ("enter to confirm · esc to cancel") for
  `plugin:aweb-channel@awebai-marketplace` too, so a Claude start that loads
  that channel, a knowledge harvester's for one, stopped with "blocked:
  unexpected prompt" until a person pressed Enter. The new wording is an entry
  of its own, from two captures of Claude 2.1.345 on macOS; the match is still
  exact, with no case folding.
