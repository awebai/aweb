## Changed

- **Under aweb, `retire` checks whose run it ends.** Where the client gives the
  agent (`AWEB_RETIRE_AGENT`, its did:aw, from `aweb --identity-home HOME retire
  RUN`), a home whose record names another agent, or none, is refused with
  `E_ANOTHER_AGENT` before anything is done. `status` names the permanent agent
  under a home that carries another name. The JSON of `status` is as before.
