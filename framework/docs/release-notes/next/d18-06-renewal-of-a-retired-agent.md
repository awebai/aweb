## Fixed

- **An agent that is retired while `oats instance renew --running` runs no longer
  comes back as an empty home.** The run wrote why it did not reach the agent into
  the home that was gone, so `oats status` listed a stopped agent, and a spawn with
  its name was refused. The run now leaves that agent out
  ([New rules while an agent runs](../upgrading.md#new-rules-while-an-agent-runs)).
