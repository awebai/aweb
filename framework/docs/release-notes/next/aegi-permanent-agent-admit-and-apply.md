## Changed

- **Declaring a permanent agent takes ordinary commands only.** `aweb org plan`
  names the command that comes next while a declared agent does not exist or
  its owner has not signed for it. `aweb id create --founder-home`, run by a
  person at their terminal, asks once and signs for the agent it creates. `aweb id team add-member` asks who signed for
  an addressed agent and refuses one nobody signed for, with the owner's
  command. `aweb org apply` signs the definition only: it reads no team
  membership and takes no handback. Membership is checked when the agent
  starts. `--membership-evidence` is still accepted and says it is no longer
  needed; the repository's `scripts/apply-own-domain-permanent-agent.py` is gone.
