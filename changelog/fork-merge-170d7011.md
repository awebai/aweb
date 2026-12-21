- This fork after the merge of upstream 170d7011 (release 0.4.0): the native
  `aweb wake` broker's worker no longer reads a failed mail or chat fetch
  again in its lane (`fetchRetry: false`): its failed receipt makes the broker
  replay it from its cursor at once. The direct channels still read it again
  after 2, 5, 15 and 30 s. A live draft's 429 is read by upstream's one
  Retry-After parser (`run.RetryAfterWait`, which also reads an HTTP-date); a
  value it reads as its 5-minute cap is no hint, and the draft waits only its
  interval.
