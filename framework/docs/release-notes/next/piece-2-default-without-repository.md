## Added

- **A default capability can need a repository.** The manifest field
  `requiresRepository: true` says that a capability keeps its files in the
  repository of the soul that has it. In an organization, a default that
  declares it is left out of an agent whose soul has no repository, with the
  warning `default-without-repository`. See
  [the manifest](../capabilities.md).
