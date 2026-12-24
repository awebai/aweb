- `aweb channel stdio` with `AWEB_CHANNEL_MAIL_EVENTS=1` also writes a line at
  a mail's event, before it fetches the mail:
  `{"type":"mail_event","message_id":…,"conversation_id":…,"encrypted":…}`. It
  says that the seat has the mail, not that the mail is presented. Without the
  variable nothing changes.
