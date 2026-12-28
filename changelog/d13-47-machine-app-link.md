- `aweb machine app-link --app URL`, a service that runs in the organisation's
  directory, tells your app's server which agents this machine has and what each
  one does: at each change, and as a sign of life when nothing changes. It sends
  names and states signed with the machine's key, only to the servers that you
  name, and takes no order from them. `aweb machine check` says who a machine
  answers to, by its registry now. The contract is `docs/machine-link.md`.
