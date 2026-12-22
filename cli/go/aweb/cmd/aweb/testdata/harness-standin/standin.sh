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
status)
	if [ -f "$signed" ]; then echo "STANDIN-STATUS logged in"; exit 0; fi
	echo "STANDIN-STATUS not logged in"
	exit 1 ;;
logout)
	/bin/rm -f "$signed"
	echo "STANDIN-LOGOUT signed out"
	exit 0 ;;
*) exit 9 ;;
esac
