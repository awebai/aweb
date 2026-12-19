## Changed

- **`instance upgrade --members` keeps a package module that cannot move in
  place.** A `--members` upgrade (what `aweb refresh` runs) is for the rule
  text: the soul body and the member capabilities. When a package module has
  a newer locked version and its provider refuses to adopt it in place (for
  example it declares no upgrade hook), the module is now left as it is, and
  the plan names it in `kept` with `needsRespawn: true` and a reason that
  starts with `kept at <version> @ <commit>`. The rest of the plan applies.
  Before, that one module refused the whole upgrade. Without `--members`
  nothing changes: a package upgrade still refuses such a module.
- **`aweb refresh` reads the plan's refusals before it stops the agent.** A
  plan that the apply would refuse is refused at once, with
  `E_UPGRADE_REFUSED`, and the agent is not stopped. The plan and the result
  name each kept module (`= <capability>: kept at ...`).
