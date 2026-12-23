## Added

- **A soul says whether its agents may hold top-level threads (feature
  `top-level-threads`).** `soul.yaml` takes `threads: { topLevel: true }` (or
  `false`, for a soul that must never hold one): a boolean; a soul without
  the key says nothing, not known, never `false`. Any other value, and any
  other key under `threads:`, is refused as every bad soul key is
  ([souls-and-instances.md](../souls-and-instances.md)). The kernel records
  the value in the home at spawn, only when the soul has the key
<<<<<<< HEAD
  (`instance.json` `topLevelThreads`), and `oats instance upgrade --members`
  (`aweb refresh`) writes the value of the soul the home then records
  whenever the record is not it, also when the soul did not move, or takes
  the record away when that soul has no key: its plan's
  `topLevelThreads: {from, to}` ([upgrading.md](../upgrading.md)). An
=======
  (`instance.json` `topLevelThreads`). An
>>>>>>> origin/one-organisation
  `oats status --json` and `aweb status --json` instance row says the record
  as `topLevelThreads`; the row of a home without a record (a soul without
  the key, or a home spawned before this release) has no such key: not
  known, never `false`
  ([the row](../desktop-cli-api.md#row-top-level-threads)). The text of
  status does not change. An `oats souls --json` soul row carries the value
  of a soul that has the key. `aweb org check` reads the souls from this
  host's cache only, and warns, and does not fail, for a team of
  `aweb-org.yaml` that lists souls and none with `true`; a team whose souls
  this host has not read is "Not checked"
  ([aweb-threads.md](../aweb-threads.md#who-may-hold-a-top-level-thread)).
  The kernel enforces nothing by it; the aweb client refuses a new thread
  with the person that names no parent (`thread_needs_parent`) for an agent
  whose soul says `false` while its team has a soul that says `true`
  ([aweb-threads.md](../aweb-threads.md#who-may-hold-a-top-level-thread)).
  `aweb-agent`, the soul that
  comes with aweb, says `true`. Add the key to a committed soul only once
  every deployment reading it runs this release: an earlier kernel refuses
  it. `aweb-agent` may have it now, with no higher minimum kernel for
  `oats.framework`: that package comes with aweb, and an aweb pair's catalog
  pins it at the pair's own commit, so the kernel that reads this
  `aweb-agent` is this release's. An older kernel that locks this version of
  `oats.framework` (an OATS workspace that lists the package) lists every
  other soul of it, and reports `aweb-agent`'s `soul.yaml` as not valid at
  `threads`; `aweb-agent` is for an aweb organisation only.

## Changed

<<<<<<< HEAD
- **`aweb refresh` writes the record of top-level threads.** A home whose
  record is not what its soul says is not current: the first `aweb refresh`
  of an agent spawned before this release, whose soul has the key, stops it,
  writes the record and starts it again, also when nothing else moved. Its
  plan says `top-level threads: not recorded → true`. An agent whose soul
  has no key is not touched for it.
=======
>>>>>>> origin/one-organisation
- **`aweb org check` no longer says "This reads only the file."** after what
  it did not check: it now also reads the souls, from this host's cache.

- **A spawn of a soul whose `soul.yaml` is not valid says why.** The refusal
  `E_SOUL_UNKNOWN` ("no soul … among the confirmed members …") now names the
  file and the key of each problem when a soul of that name is not listed
  because its file is not valid (`souls/<name>/soul.yaml#/<key>: <problem>`),
  and its `details` carry them as `invalid`. It said only that no such soul
  exists.
