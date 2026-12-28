- `aweb refresh AGENT`, with and without `--plan`, no longer says
  `already current` for an agent whose rules stay old: it says `behind`, and
  names the capabilities and the reason. The refresh applies what moves and then
  exits 1, as `--live` does for that agent; `--plan` exits 0. An agent that is
  retired while `aweb refresh --live --all` runs is left out of the answer; its
  home came back empty, as a stopped agent whose name was taken.
