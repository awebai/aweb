## Fixed

- **`oats instance upgrade --members` / `aweb refresh` package downgrade guard**:
  in an organisation directory (`aweb-org.yaml`), `--members` now resolves
  `oats.framework` in memory from the running build's bound `pair` instead of
  trusting a potentially stale `oats-lock.json` written by an older agent's
  spawn (`--plan` writes nothing). Additionally, `--members` refuses any
  package downgrade with `E_UPGRADE_DOWNGRADE` naming the module when the
  target semver is lower or when the target commit (for the same semver) is not
  a verified Git descendant of the recorded commit.
