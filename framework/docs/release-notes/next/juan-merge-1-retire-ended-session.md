## Fixed

- **A retire reads only the tmux session that its agent was started in.** When
  that session had ended, as after a reboot, tmux took its name as the start
  of another one's: `aweb-agents`, the one session of before, found an
  organisation directory's own `aweb-agents-<8 hex digits>`. Where an agent of
  the same name ran there, the retire was refused with `is still running`.
