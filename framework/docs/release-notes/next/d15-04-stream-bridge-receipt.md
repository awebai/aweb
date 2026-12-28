## Changed

- **The stream bridge knows a late draft by the code of the refusal.** The
  service refuses a draft whose mail is sent already, and the bridge does not
  report it. It knew that refusal only by its sentence. Now it reads the code
  in the service's answer (`mail_already_sent`), and the sentence where a
  service gives no code
  ([aweb.messaging](../aweb-messaging.md#the-stream-form)).
