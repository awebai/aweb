- A removed agent's name can be used again. When a team removes an agent and
  admits a new one under the same name, the new agent now connects; before,
  the team's service refused it with `alias_active` for good. The new agent
  is a new member with a new agent ID and reads none of the removed agent's
  mail or chats. Continuing an old mail thread with the removed agent is
  refused with "The participant you wrote to has left this team; <name> now
  names a different member". A name whose holder still has a current
  certificate stays refused (aweb-aein.38).
