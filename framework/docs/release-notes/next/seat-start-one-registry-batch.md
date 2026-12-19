## Changed

- **A seat's start asks the registry once, before it creates anything**
  (`aweb.messaging`). The checks between its steps, `before_issue`,
  `before_admission` and `before_activation`, are gone: the command after each
  makes the same local checks itself. After the preflight's `before_create`
  batch, only approve, admit and connect read identity status again, live and
  once each, and approve and admit act on it only under 30 seconds old.
  `before_create` no longer reads the team's server record again, and its
  answer has no `team`. See
  [Spawn](../aweb-messaging.md#spawn).
