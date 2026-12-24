## Changed

- **A hosted team's invitation of a new agent names the agent**
  (`aweb.messaging`). The start mints it with the instance's name (`team
  invite-agent --name`), which the invitation fixes; the agent's accept gives
  the same name. A service that signs for a person whose key it holds signs
  only an invitation that names the agent
  ([aweb-messaging.md](../aweb-messaging.md#a-hosted-team)).
