## Changed

- An organisation's directory pins each package to a full commit: `git:<repository>@<40-hex commit>`. A tag or a catalog version in `aweb-org.yaml` is refused (`E_ORG_INVALID`), because the lock that records the commit is each machine's own, and a machine that syncs after a tag moves would run other content under the same signed definition. `oats-workspace.yaml` keeps its grammar (aweb-adyx.56).
