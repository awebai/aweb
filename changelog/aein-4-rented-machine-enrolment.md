- `aweb machine add --enrolment-stdin` adds a machine the service rents to a
  person at its first boot, with nobody at its terminal: the machine presents
  its own key once with the one-time secret the service placed on it, fed by
  root on standard input, and keeps the secret nowhere (aweb-aein.4).
  It records that service as the one it takes its owner's requests from,
  with no organisation's directory yet, and waits for the signature no
  longer than an enrolment lives.
