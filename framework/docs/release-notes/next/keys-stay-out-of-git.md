## Added

- **Under `aweb`, an agent's home keeps its keys out of Git.** `aweb spawn`
  and `aweb start` write a `.gitignore` in the agent's home that names where
  its keys are, and add the homes to the repository's `info/exclude`, which
  stays on that computer. Notes and work are not touched. A start whose
  answer has a warning that begins `Git has` names a key that the repository
  tracks already. A home's own `.gitignore` is never counted as work at a
  retire.
