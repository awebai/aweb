- `aweb wake service status` no longer says a definition that is a link is
  one the machine made itself. The machine never wrote through such a link
  when its owner started an agent; the status applied the same rule without
  that check (aweb-aein.4).
- `aweb machine add --enrolment-stdin` says one sentence for every answer of
  the service that is not the agreed one (`enrolment_answer_invalid`), where
  it had three. The code is unchanged (aweb-aein.4).
