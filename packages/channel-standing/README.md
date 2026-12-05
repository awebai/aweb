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
- once a mail's notification is sent, that mail is acknowledged with the same
  client and home; a notice that a mail could not be decrypted is presented
  and left unread, and a mail whose presentation fails stays unread in the
  inbox;
- each change of the stream's state is logged on stderr, never presented;
- any other line is ignored.

The plugin's stdout carries MCP only.

With `AWEB_DELIVERY=session`, something else on the host delivers: the plugin
starts no channel and presents nothing.

If the channel ends while the session runs, a clean exit included, the plugin
reports the exit code or signal and the channel's last stderr line, cut and
stripped of control characters, and exits with a failure. The channel already
reconnects its stream, so the plugin does not restart it. When the host stops
the plugin, the channel is stopped and reaped with it, and the plugin ends
without waiting for a notification Claude has not taken: that mail is not
acknowledged and stays unread, and an acknowledgement already running is
stopped.
