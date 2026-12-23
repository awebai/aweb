## Changed

- **A spawn whose seat waits for its machine's ID statement names the wake
  service** (aweb-aejk). With no wake service running, the seat's connect
  waits for the statement the machine's wake service keeps, and the start's
  time limit can end it first. The spawn's refusal then says so, and to run
  `aweb wake service status`, and `aweb wake service install` if the service
  is not installed, in place of "seat connect exited -1 without an answer".
  The code is `seat_machine_statement_missing`; connect stays intended, as
  before.
