# @awebai/claude-channel-standing

The aweb channel for a standing seat: a Claude Code plugin,
`aweb-channel-standing`, that wakes a session through the seat's pinned aweb
client. It is a plugin of its own beside the aw channel (`aweb-channel`,
`@awebai/claude-channel`), which keeps serving homes that use `aw`. Installing
or updating either one leaves the other as it is.

## What it needs

The framework that starts the seat sets two variables, both absolute paths:

- `AWEB_STANDING_IDENTITY_HOME`: the seat's standing home;
- `AWEB_STANDING_CLIENT`: the pinned `aweb` executable.

Without both the plugin refuses to start. It reads no `aw` configuration and
no `./.aw`, and never runs `aw`.

## What it does

It runs `"$AWEB_STANDING_CLIENT" --identity-home <home> channel stdio`, which
holds the event stream, the seat's verified binding, its stores and its
presence, and relays what that channel writes
(`packages/channel-core/src/stdio_wire.ts`):

- each awakening is presented to Claude as a channel notification;
- once Claude has taken a mail or chat message, the plugin's prompt hook
  (`hooks/mark-read.mjs`) marks it read with the same client and home. Claude
  runs the hook for the messages it takes and not for one it ignores, so one
  it never showed stays unread. The plugin runs the channel with
  `AWEB_CHANNEL_CHAT_READ=manual`, so it does not mark chat read itself. Where
  Claude's settings turn hooks off, every message stays unread. A notice that a
  message could not be decrypted leaves it unread;
- each change of the stream's state is logged on stderr, never presented;
- any other line is ignored.

When a session opens, the plugin says on Claude's screen that it is running:
Claude's banner lists installed plugins only, and says of one loaded from a
directory that it is not installed.

The plugin's stdout carries MCP only.

With `AWEB_DELIVERY=session`, something else on the host delivers: the plugin
starts no channel and presents nothing.

If the channel ends while the session runs, a clean exit included, the plugin
reports the exit code or signal and the channel's last stderr line, cut and
stripped of control characters, and exits with a failure. The channel already
reconnects its stream, so the plugin does not restart it. When the host stops
the plugin, the channel is stopped and reaped with it, and the plugin ends
without waiting for a notification Claude has not taken: that mail stays
unread.
