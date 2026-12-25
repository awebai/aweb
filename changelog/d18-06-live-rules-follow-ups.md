- `aweb start AGENT` in the middle of a quiet restart of that agent
  (`aweb refresh --when-quiet`) waits for the restart's end, 2 minutes at most.
  It began an empty conversation in the place of the agent's own. When the agent
  runs then, the start ends with `E_SESSION_RUNNING`. `aweb status` says
  `not checked yet` of a running agent whose rules nobody compared, where it said
  `current`. `aweb refresh --live` no longer reads the agent's own files, such as
  a build cache in `scratch`: it leaves out an agent that takes more than 60
  seconds, names it, and goes on with the next. `aweb refresh` and the quiet
  restart no longer read a home of more than 5,000 files or 256 MB to learn
  whether it changed since its start: it counts as changed.
