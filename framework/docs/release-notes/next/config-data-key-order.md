## Added

- **The portable decoder can report declaration order.** `parseConfigData`
  takes an opt-in `keyOrder: true`, for YAML documents only. Its result then
  also carries `keyOrder`: for each mapping's JSON pointer (`""` for the
  root, `~0`/`~1` escaping as in `origins`), that mapping's keys in document
  order. Plain object enumeration moves integer-like keys first, so a reader
  whose data has a declared order, such as the `aweb-org.yaml` teams,
  iterates through `keyOrder`. A JSON document with the option is refused.
  Without the option every caller gets exactly `{value, origins, integrity}`,
  as before.
