## Fixed

- **A second person's first agent starts.** `aweb spawn` numbered an agent from
  this computer's agents alone, and was refused when somebody in the team had
  that name already, or had retired an agent of it. It now takes a number
  nobody in the team has had
  ([souls-and-instances.md](../souls-and-instances.md)).
- An agent, or a program, starts an agent without `--name` again: reading the
  names taken in the team no longer needs somebody at a terminal.
- Run outside an organisation's directory, aweb no longer suggests making
  another organisation.
