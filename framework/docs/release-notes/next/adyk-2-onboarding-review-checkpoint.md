## Changed

- **No retired aweb tasks provider in onboarding.** The framework ships no
  tasks provider of its own, and `oats.aweb-tasks` is not in the catalog.
  The getting-started skill writes no tasks default and asks no tasks
  question. The setup expert offers a tasks capability of the workspace's
  own only beside a tracker the team already uses (`oats.onboarding` 1.3.2,
  `oats.setup` 2.17.1; [integrations](../integrations.md)).
- **The getting-started skill states what this review checkpoint can't do.**
  Installing or upgrading OATS from this release, messaging setup, and a
  machine found-list's steward are marked unavailable where the skill
  reaches them. It never substitutes the frozen OATS line's npm package,
  Desktop releases or `oats.aweb` provider. Step 4 reads only the
  catalog's `oats.framework` entry. The skeleton is a limited workspace
  without messaging that resolves against the shipped catalog: no
  `oats.aweb` pin, `messaging` default, `teams` or `defaultTeam`. The setup
  expert's hand-over list matches (`oats.setup` 2.17.1).
- **The setup expert's skills follow the same limit.** `/oats-upgrade` and
  `/oats-host-delivery` say they are not available at this review
  checkpoint and teach no command. `/oats-onboarding` marks cards 4 and 5
  (host delivery and the messaging act) unavailable, and card 8's
  completion is a limited setup, not messaging acceptance.
  `/oats-teams` configures team declarations only: minting-root adoption and
  the provider handoff are unavailable. `/oats-setup-expert` step 6,
  `/oats-tailor-workspace` steps 3 to 5 (the messaging account, human
  attribution, the channel route), the setup briefing, `/oats-setup-model`,
  `/oats-workspace-config` and `/oats-agent-permissions` match. None of
  them substitutes the frozen line's `oats.aweb` provider, `oats aweb`
  commands or `aw` setup (`oats.setup` 2.17.1, `oats.onboarding` 1.3.2).
- **The README's Start here** describes this limited review setup and links
  to the in-tree getting-started skill. It no longer leads to the frozen
  line's install, download or invites.
