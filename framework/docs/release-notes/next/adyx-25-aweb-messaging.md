## Added

- **`aweb.messaging`, messaging through aweb's standing client** (in
  `oats.framework`, aweb-adyx.25). It binds a seat to this deployment's
  enrolled machine, its person and the exact team, through host settings
  only. Every call runs the pinned client after checking its digest. The
  spawn runs:
  - the binding's reads;
  - `id team show-server` from the bound reader home;
  - `id seat-binding preflight`, in `resolve` and then `before_create`.

  It publishes the binding as receipt frame 1, then stops before create with
  `seat_effect_guard_unavailable`, because the client's create does not yet
  bind the expected home, intent and attempt. Nothing is dispatched, and the
  spawn rolls back. Readiness reports the same stop before a spawn. Retire
  reconciles only within the receipt and revokes nothing. See
  [aweb-messaging.md](../aweb-messaging.md).
