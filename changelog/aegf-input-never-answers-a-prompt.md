- Wakes: mail no longer answers a prompt an agent shows its person. The wake
  broker types into an agent's terminal only when its harness says it waits
  for a message: Claude Code (in its sessions file) and agy (by its screen).
  Before, a wake's Enter over Claude's permission prompt took "Yes" and the
  command ran. Mail that arrives during a turn or a prompt waits, and is tried
  again. A wake is reported delivered only when the agent took it as a
  message. An agent on Codex or pi gets no typed wake: its mail waits unread,
  and its spawn says so.
