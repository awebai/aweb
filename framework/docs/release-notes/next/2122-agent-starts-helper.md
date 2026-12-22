## Added

- **An agent can start a helper from its session** (`aweb.messaging`).
  `aweb spawn` run inside an agent's session starts the helper with
  nothing of the person's and nobody at a terminal. The machine signs its
  seat, and it joins the starting agent's team. Its binding records the
  agent that asked as `requested_by`, the new optional host setting. Only a
  current seat of this machine's person may ask. See
  [A helper an agent starts](../aweb-messaging.md#a-helper-an-agent-starts).

## Changed

- **The approval decides the person's membership live.** The machine's
  guarded approval now reads the membership certificate's status at the
  same time as the identity status. A membership revoked since the seat was
  created refuses, and nothing is signed.
