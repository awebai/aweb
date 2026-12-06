## Added

- **`aweb.messaging`, messaging through aweb's standing client** (in
  `oats.framework`, aweb-adyx.25). It binds a seat to this deployment's
  enrolled machine, its person and the exact team, through host settings
  only. Every call runs the pinned client after checking its digest. The
  spawn runs:
  - the binding's reads;
  - `id team show-server` from the bound reader home;
  - `id seat-binding preflight`, in `resolve` and then `before_create`;
  - each guarded effect in order, from the home its operation belongs to:
    create, then the `before_issue` check, then invite, request, receive,
    approve and import, then the `before_admission` check, then admit, from
    the team key owner's home, under the instance's name, then the
    `before_activation` check and the seat's guarded fetch of its admitted
    certificate. Each effect's step
    is published `intended` with its attempt and intent before it runs, and
    `done` after its own answer.

  Then it stops before connect with `seat_effect_guard_unavailable`: this
  version of the aweb client has no guarded connect, one that binds the
  expected seat home, intent and attempt. The seat's certificate is issued
  and installed, and the seat is admitted and holds its team certificate,
  but it is not connected, so the seat is partial. A
  pending admission stops with `seat_admission_pending`, and one that is not
  current with `seat_admission_not_current`, both leaving admit intended. The spawn
  fails, and the kernel keeps its home, quarantined, for `oats retire`.
  **It finishes no seat yet**, and nothing selects it by default. A native
  run starts only when its limit (each effect 75 s, others 30 s) is left of
  the hook's 120 s; otherwise the start stops with `seat_start_out_of_time`.
  Readiness reports the stop before a spawn, as `unavailable`, since no
  setting fixes it. Retire reconciles only within the receipt and revokes
  nothing. See [aweb-messaging.md](../aweb-messaging.md).
