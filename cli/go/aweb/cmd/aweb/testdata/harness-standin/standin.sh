#!/bin/sh
# A stand-in for a harness's own sign-in commands, for the tests of the
# harness acts. It signs in nowhere: "signed in" is a file in its HOME.
signed="$HOME/.standin-signed-in"
case "$1" in
signin)
	# Prints two lines, reads one, and exits 0 or 1 by what it read.
	echo "STANDIN-LINK https://vendor.example/authorize?standin"
	printf 'STANDIN-PROMPT Paste code here if prompted > '
	IFS= read -r line || exit 1
	if [ "$line" = "right#code" ]; then
		: > "$signed"
		echo "STANDIN-DONE signed in"
		exit 0
	fi
	echo "STANDIN-REFUSED that code wasn't accepted" >&2
	exit 1 ;;
waits)
	# Prints and waits, as a device-code sign-in does.
	echo "STANDIN-DEVICE open https://vendor.example/device and enter ABC9-99A99"
	exec /bin/sleep 3600 ;;
environment)
	echo "STANDIN-ENV home=$HOME user=$USER path=${PATH:+set} planted=${AWEB_STANDIN_PLANTED:-none} pwd=$(pwd -P)"
	exit 0 ;;
terminal)
	# Refuses to run without a terminal, as some sign-in commands do, and
	# prints an escape sequence.
	if [ ! -t 0 ] || [ ! -t 1 ]; then
		echo "STANDIN-NOTTY requires an interactive terminal" >&2
		exit 1
	fi
	set -- $(/bin/stty size)
	echo "STANDIN-TTY $2 columns"
	printf 'STANDIN-ESC \033[31mred\033[0m\n'
	exit 0 ;;
status)
	if [ -f "$signed" ]; then echo "STANDIN-STATUS logged in"; exit 0; fi
	echo "STANDIN-STATUS not logged in"
	exit 1 ;;
forks)
	# A wrapper that does not exec, as an installed command may be: what
	# signs in is its child, whose PID it writes to a named pipe in its HOME.
	/bin/sleep 3600 &
	echo "$!" > "$HOME/.standin-child"
	echo "STANDIN-DEVICE open https://vendor.example/device and enter ABC9-99A99"
	wait
	exit 0 ;;
forksterminal)
	# The same wrapper, as a command that needs a terminal.
	if [ ! -t 0 ] || [ ! -t 1 ]; then exit 1; fi
	/bin/sleep 3600 &
	echo "$!" > "$HOME/.standin-child"
	echo "STANDIN-DEVICE open https://vendor.example/device and enter ABC9-99A99"
	wait
	exit 0 ;;
leaves)
	# A command that starts a child and ends by itself while the child goes
	# on, holding its output: the child does not end when a terminal's
	# session does.
	trap '' HUP
	/bin/sleep 3600 &
	echo "$!" > "$HOME/.standin-child"
	echo "STANDIN-DONE signed in"
	exit 0 ;;
stubborn)
	# Does not end when asked to: it prints once more, and goes on.
	trap 'echo "STANDIN-LATE printed after it was asked to end"' TERM
	echo "STANDIN-DEVICE open https://vendor.example/device and enter ABC9-99A99"
	/bin/sleep 3600 &
	wait
	/bin/sleep 3600 &
	wait
	exit 0 ;;
held)
	# A status command that does not answer until a line is written to the
	# gate, a named pipe in its HOME.
	IFS= read -r line < "$HOME/.standin-gate"
	echo "STANDIN-STATUS not logged in, after $line"
	exit 1 ;;
logout)
	/bin/rm -f "$signed"
	echo "STANDIN-LOGOUT signed out"
	exit 0 ;;
*) exit 9 ;;
esac
