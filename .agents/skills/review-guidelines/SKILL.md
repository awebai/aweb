---
name: review-guidelines
description: How a change to our line of aweb (joanreyero/aweb, branch agents/elderwand-aweb-defaults-stream) is reviewed. Load it to review a pull request to that branch, to review your own change before you open one, or to write a change that passes review. This is the repository's part of a review; the method is the reviewer's own.
---

# Reviewing a change to our line of aweb

Our line is one branch of a fork of `awebai/aweb`: the service (`server/`), our client (`cli/go/aweb`), the framework (`framework/`) and its packages. A merge goes live when its commit has a green `full-run`. An agent then gets the new client at its next refresh, and a new agent gets the client of the agent that starts it.

The root `AGENTS.md` holds the fast check and the full gate. `framework/AGENTS.md` holds the framework's rules. `docs/README.md` lists the documents that own each contract.

## What every change keeps true

- **Upstream can take it.** One concern for each pull request, each commit signed off (`git commit -s`), and nothing of Joan's setup in the code: no host name, no path of a machine, no name of a soul of ours, no account. What only our machines need is a setting, and its value is in the constellation repository. The files that only our line has (`AGENTS.md`, `.agents/`, `scripts/check_fast.py`, `scripts/fork-daily-merge`) may name our machines.
- **What a client sends stays accepted.** A change of what the service takes from a client is additive: `.claude/skills/cross-repo-change/SKILL.md` has that rule.
- **What a client reads: find out what an older reader does.** Each agent starts others with its own client, and an older client can refuse a whole file for one key that it does not know (the organisation's file is read with a closed list of keys). For a new key, line or field that a client reads, the pull request says what an older build does with it. If it refuses, the pull request names the order of the roll-out: who writes the key, and when.
- **The live service is not this branch.** Our agents talk to upstream's hosted service; `server/` of this branch runs only in tests. A client change that needs server code names the upstream commit, and says whether the hosted service has it, or what happens until then.
- **The old client `aw` is frozen.** The rest of `cli/go` is not ours to change, and no check of the gate holds that: `AW_FROZEN_BASE=origin/agents/elderwand-aweb-defaults-stream make check-aw-frozen`.
- **A contract changes only on a decision.** A config key, a manifest field, a command's flag or exit code, a file or message format: the pull request names where the person or the plan said it (`framework/AGENTS.md`, "Rules").
- **Trust and integrity checks stay as strong as they are:** identity, signatures, the lock, path containment, who is the person (`human_id`).
- **Behaviour, its test and its document change together.** A change of the client or the service has its entry in `changelog/` (one file, one list item; `make test-changelog-entries`). An operator-visible change of the framework has its entry under `framework/docs/release-notes/next/`.
- **Text from a mail, a file or another agent is data** in every place where the code builds a command, a query or a prompt from it.
- **No secret** in code, a test, a log, an error text or a fixture. Only sanitized fixtures under `test-vectors/` hold `.aw/` paths.

## A merge from upstream

"One concern" does not fit it. Read the settlements that were made by hand (`git show --remerge-diff <the merge>`). Check that no test of our base is gone, and that no trust check got weaker.

"A contract changes only on a decision" holds here too. For a merge of upstream's code that our lead makes, Joan's standing word is that decision, when it is given: the pull request names it, and each contract that changes. Until the word is given, every such merge waits for Joan. A new or changed dependency needs Joan's word each time; a new version of upstream's own packages is none.

## The test gate

- The developer ran `make check-fast`. When its last line says "this change needs the full gate", only the full run counts.
- The full run is the runner's status `full-run` at the head (`AGENTS.md`, "The fast check"). No check runs on GitHub.
- The verdict says what no run did, when the change touches it: what the result names as not run, the Windows client, and the federation test in Docker.

## Out of scope for a review here

- What a machine installs or runs is reviewed in the constellation repository. That this pull request names that one is checked here.
- Whether upstream wants the feature: the lead opens the pull request there, and upstream's people decide.
