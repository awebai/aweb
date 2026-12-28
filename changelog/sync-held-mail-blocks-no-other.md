- A mail that `aweb mail sync` holds until its evidence can be read keeps no
  other held mail back any more, when its own read keeps failing or its
  evidence never comes. Each retry started with the oldest held mail and ended
  at the first failure, so the others waited as long as that one failed.
