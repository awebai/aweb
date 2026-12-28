## Added

- **`aweb-org.yaml` takes `tasks:`, the organisation's Task reader.**
  `tasks: { reader: [<command>, <argument>, …] }`, 1 to 8 plain words, in the
  form of `memory:`, names the command that says how an item of the
  organisation's Task system is now. The organisation's definition gives it as
  `taskReader` (`null` when the file names none). The kernel runs it nowhere:
  `aweb thread card` and the aweb app do. A build of aweb before this one refuses
  the whole file while the key is in it: add it once every machine that reads
  the file runs this one
  ([`aweb-org.yaml`](../workspaces.md#aweb-orgyaml-an-organisations-directory)).
