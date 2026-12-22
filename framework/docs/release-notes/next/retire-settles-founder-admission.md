## Fixed

- **`aweb retire` settles a founder home's admission that did not end**
  (`aweb.messaging`). A hand-off start that stopped with its admission
  `intended` left a home that every retire kept
  (`seat_admission_unsettled`). Retire now runs the start's own admission
  request again, which answers from the founder home's record of that
  attempt, and releases the member it names. It runs only a request that is
  the bytes the receipt pins. An answer that does not settle it keeps the
  home, and the next retire asks again. One case is not settled: a founder
  home that signed the seat's certificate but whose request to the registry
  never arrived answers `pending` on every retire, and that home is kept.
  See
  [Retire](../aweb-messaging.md#retire).
