## Added

- **A soul says whether one of its threads stays (feature `thread-stays`).**
  `soul.yaml` takes `threads: { stays: true }` beside `topLevel`: an app then
  keeps one thread of an agent of the soul with the person in its list, also
  when nothing is owed in it. Without the key it is off. The kernel records it
  in the home at spawn (`instance.json` `threadStays`), `oats instance upgrade
  --members` (`aweb refresh`) keeps the record the soul's, and an
  `oats status --json` and `aweb status --json` instance row says it as
  `threadStays`, with no field for a home without a record
  ([the row](../desktop-cli-api.md#row-thread-stays)). The kernel does nothing by
  it. Where threads close by themselves, the stream bridge does not tell such an
  agent that its thread closes. Add the key to a committed soul only once every
  deployment reading it runs this release: an earlier kernel refuses it.
