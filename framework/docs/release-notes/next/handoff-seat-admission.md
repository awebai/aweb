## Added

- **A seat in a team whose key is held on another computer is admitted by
  hand-off** (`aweb.messaging`). The deployment sets the host setting
  `team_admission_handoff`, a private directory, in place of
  `team_admission_home`. A set with more than one admission route, or none,
  is refused. The binding's team then names `admission: "handoff"` and
  `admission_home: null`. After the check before admission, the start
  writes the admit intent to `<binding_id>.admit.json` there, carrying the
  seat's installed chain and the membership hand-back as public evidence,
  so the key holder reads nothing on the seat's computer, and waits
  within the spawn hook for the key holder's guarded admission at
  `<binding_id>.admit-answer.json`, a regular 0600 file. That answer is the
  owner's receipt, and the check before activation proves it by the seat's
  own fetch of its certificate. No answer in time stops the start with
  `seat_admission_unanswered`, admit intended. See
  [A team whose key is held elsewhere](../aweb-messaging.md#a-team-whose-key-is-held-elsewhere).
