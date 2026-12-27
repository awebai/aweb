- An agent whose soul comes from a package, as the organisation's aweb agent does,
  gets the new rules of its other capabilities too, by `aweb refresh AGENT` and
  by `--live`. Both left them old and said nothing. When a rule stays old all the
  same, `aweb refresh --live` says `behind` for that agent, where it said
  `current`, and names the capabilities; so does `aweb status`. It counts such
  agents in its last line and in `behind` of `--json`. For that one agent the
  command exits 1; with `--all` it goes on, and does not fail for them.
