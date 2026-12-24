- `aweb mail sync` compares the person that is selected on the machine, and
  their membership (the team, its service, the registries and the certificate),
  with those of its start at each act. When one is another, it prints an error
  line with `"reason":"selected_person_mismatch"` and ends with exit status 2.
  It sent the act to a service that the membership named since, and with another
  person selected it tried again without an end. Error lines of the sync may
  have a `reason` now.
