## Added

- **A seat in a hosted team is admitted by its own accept of the service's
  invitation** (`aweb.messaging`). A deployment whose team's key stays with
  its service sets the host setting `hosted_invitation_file` in place of
  `team_admission_home`. A set with both, or neither, is refused. The
  binding's team then names `admission: "hosted"` and `admission_home:
  null`. After import, the start mints the invitation for the seat's key as
  the bound person (`team invite-agent`), into that file, which it never
  reads. Admit is then the seat's `id team
  accept-invitation` (operation `accept`, step `admit`), at most 30 s a run.
  A pending answer runs the same intent again after the service's wait,
  while a run still fits in the hook. Only an admitted, current answer with
  its Admission is done. A refused mint stops the start, admit
  unstarted. An accept still
  pending when no run fits stops it with `seat_admission_pending`, admit
  intended. A controller's binding and route are unchanged. See
  [A hosted team](../aweb-messaging.md#a-hosted-team).
  In an organisation's directory, `aweb spawn` sets it for a team of the
  hosted service the person signed in at.
