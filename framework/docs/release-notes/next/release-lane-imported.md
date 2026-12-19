## Changed

- **The runnerless release lane builds a project in a subdirectory.** Run from
  that directory, `scripts/release-lane.mjs build` reads the project in its
  detached export of the exact SHA. A lane imported into a larger repository
  refuses `tag`, `release-github` and a live `publish-npm` until that
  repository's release namespace is agreed, and so does a lane whose own
  repository cannot be identified
  ([The runnerless release lane](../release-lane.md)).
