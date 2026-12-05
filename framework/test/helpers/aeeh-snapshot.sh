#!/usr/bin/env bash
# DIAGNOSTIC (aweb-aeeh, never to land): the tmux state when a read after killServer fails.
# $SOCK: the fixture's oats socket. $PIDS: the pids killServer killed.
echo "== $1 at $(date +%s.%N)"; echo "socket $SOCK"
echo "== ps"; ps -eo pid,ppid,pgid,sid,stat,etimes,args --forest 2>&1 | grep -E "tmux|systemd|sleep|bash|sh |env " | grep -v grep | head -80
echo "== tmux processes"
for p in $(pgrep -f tmux); do
  echo "pid $p: $(tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null) | $(grep -E '^(State|PPid)' /proc/$p/status 2>/dev/null | tr '\n' ' ') | cgroup $(cat /proc/$p/cgroup 2>/dev/null)"
done
echo "== killed pids: $PIDS"
for p in $PIDS; do echo "pid $p: $(grep -E '^(Name|State|PPid)' /proc/$p/status 2>&1 | tr '\n' ' ')"; done
echo "== listeners on the socket"; ss -xlpn 2>&1 | grep -F "$SOCK"
echo "== every unix socket on the path"; ss -xapn 2>&1 | grep -F "$SOCK"
echo "== socket dir"; ls -la --time-style=full-iso "$(dirname "$SOCK")" 2>&1
echo "== scopes"; systemctl --user list-units --all --no-pager 'oats-tmux-*' 2>&1 | head -20
echo "== own cgroup"; cat /proc/self/cgroup; echo "INVOCATION_ID=${INVOCATION_ID:-unset}"
echo "== list-sessions again"; for i in 1 2 3 4 5 6 7 8; do echo "$(date +%s.%N) $(tmux -S "$SOCK" list-sessions 2>&1 | head -2 | tr '\n' ' ')"; sleep 0.05; done
