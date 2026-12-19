## Added

- **`aweb session input` and `aweb session inspect`.** `aweb` now hands the
  framework's `session input --home <home> --text-file <file>` and
  `session inspect --home <home>` over, as it does `spawn`, `status`, `stop`,
  `start` and `retire`. A service on the machine can so type one line into the
  session of a long-lived agent, to wake it in its one home, and see whether
  that session is there and runs. Every other `session` subcommand is refused
  as usage: a session is started and stopped with `aweb start` and
  `aweb stop`.
  Under `aweb`, the two act only on an agent of an organisation, named by its
  home: a home that is no organisation's agent is refused (`E_HOME_MISMATCH`),
  and so is `--server`. This also holds for the wake service's own calls.
