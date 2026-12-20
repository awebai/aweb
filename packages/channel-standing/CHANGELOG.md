# Changelog

## Unreleased

- The aweb channel for a standing seat, as its own plugin
  (`aweb-channel-standing`): it relays the seat's pinned client's
  `channel stdio` to Claude and marks each message read, with that client and
  home, once Claude has taken it. When a session opens it says that it is loaded,
  since Claude lists it as not installed.
