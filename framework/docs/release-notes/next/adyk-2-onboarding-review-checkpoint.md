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
