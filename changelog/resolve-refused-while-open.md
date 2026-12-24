- `aweb mail resolve --dropped "<why>"` refuses a reason that is empty, has more than one line or
  is longer than 120 characters (`dropped_reason_invalid`). For `open_points` the client reads the
  list as the app does; the shared cases are `docs/vectors/points-v1.json`.
