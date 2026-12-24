- A mail whose evidence `aweb mail sync` cannot read for now
  (`verification_stale`) has no line yet: the process reads it again by
  itself, after 1 second and then longer, up to a minute, and prints it then.
  It keeps no other mail back, and no `synced` cursor passes it. A mail that
  the service gives in another thread than the one it is signed for is
  `withheld` (`failed`), as is one signed for no thread (`verified_legacy`).
