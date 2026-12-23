- Mail: a person's change stream no longer delivers one notice a second in a
  busy thread. The service made one fresh membership read for every notice,
  paced at one a second for a team, so the sixth mail of a burst reached
  `aweb mail sync` 4.7 s after it was stored. One reading now serves every
  notice of the stream while it is fresh (2 s, as before), and that mail
  arrives in 0.5 s. A removed member's stream still ends within 2 s.
