- `aweb mail sync` withholds a mail that the service gives in another thread
  than the one it is signed for (`failed`), or that is signed for no thread
  (`verified_legacy`). It printed such a mail as a verified one of that thread,
  and could take the thread's title from it.
