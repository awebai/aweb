- When a person is removed from a team, the team's service now refuses their
  local agents as well, within the revocation list's window (60 seconds, 120
  at worst), and refuses those agents' new connections. Before, a local
  agent kept working after its person was removed, because its own team
  certificate names no person. The refusal is `standing_denied`: "The person
  this agent answers to is no longer a member of this team". An agent whose
  person never held a certificate in the team is unaffected (aweb-aegm.24).
