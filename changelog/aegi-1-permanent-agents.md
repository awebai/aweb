- Permanent agents: `aweb spawn --permanent` runs a declared permanent agent
  under a per-run grant from its resident. The worker reads, sends, replies to
  and acknowledges the resident's mail, and streams its events. When a machine
  custody unit holds the resident's keys, the worker signs as the resident; a
  seat without custody sends unverified. `aweb machine add` installs the
  machine's wake service as a custody unit, which serves custody only after the
  service manager confirms it is the installed unit. `aweb who --session`
  reports a grant seat's session.
