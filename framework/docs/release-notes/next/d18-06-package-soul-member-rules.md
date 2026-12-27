## Fixed

- **An agent whose soul is from a package gets its new member rules too.** `oats
  instance renew` and `oats instance upgrade --members` moved no member capability
  of such a home, and said nothing. They now move them as for every other agent.
  The soul itself stays at its recorded commit
  ([New rules while an agent runs](../upgrading.md#new-rules-while-an-agent-runs)).
- **`oats instance renew` no longer says `renewed` or `current` over a member rule
  that stayed old.** That agent is `behind`: its row and `oats status` name the
  capabilities, and the answer counts such agents (`behind`). For that one agent
  the exit status is 1; a run over every agent goes on and does not fail for it.
