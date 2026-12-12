## Fixed

- **A start on Claude Code 2.1.346 confirms the prompt about aweb's own
  channel again.** Claude 2.1.346 writes the prompt's last line in lower case
  ("enter to confirm · esc to cancel"), so the screen no longer equalled the
  one wording the start knew for `plugin:aweb-channel-standing@inline`, and
  every `aweb spawn` and `aweb start` of an agent on Claude stopped with
  "blocked: unexpected prompt" until a person pressed Enter. The new wording
  is an entry of its own, from two captures of Claude 2.1.346 on Linux; the
  match is still exact, with no case folding.
