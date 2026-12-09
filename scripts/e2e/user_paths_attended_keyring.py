#!/usr/bin/env python3
"""The attended session's disposable Secret Service collection, started once
in the attendee's own `dbus-run-session` shell, before the person's steps.

The attendee types a throwaway collection password of their own (not the
person's passphrase) at the terminal, read without echo; the terminal is
restored on interrupt. gnome-keyring-daemon --unlock reads its password from
stdin until EOF and keeps a newline as a password byte (GNOME
daemon/gkd-main.c read_login_password), so it gets exactly the typed bytes
and then EOF. The password is never in argv, the environment, a file or any
output. The daemon's own public variable assignments are kept, and a login
shell carrying them replaces this process: every person step then runs on
this one bus and collection.
"""

import getpass
import os
from pathlib import Path
import subprocess
import sys
import warnings

DAEMON = "gnome-keyring-daemon"
RECORD = Path("/work/attended/keyring.txt")


def main():
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        print("No session bus: start this shell with `dbus-run-session -- bash -l`.")
        return 2
    version = subprocess.run([DAEMON, "--version"], capture_output=True, text=True)
    print(version.stdout.strip())
    # getpass reads the controlling terminal without echo; with none it falls
    # back to echoing stdin after a warning. Refuse that before reading.
    try:
        os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))
    except OSError:
        print(
            "There is no terminal to read the password without echo; nothing was read."
        )
        return 2
    warnings.simplefilter("error", getpass.GetPassWarning)
    try:
        password = getpass.getpass(
            "Choose a throwaway password for this run's keyring (not the passphrase): "
        )
        if password != getpass.getpass("Type it again: "):
            print("The two did not match; nothing was started.")
            return 1
    except getpass.GetPassWarning:
        print(
            "There is no terminal to read the password without echo; nothing was read."
        )
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\nStopped; nothing was started.")
        return 130
    daemon = subprocess.Popen(
        [DAEMON, "--daemonize", "--unlock", "--components=secrets"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    out, _ = daemon.communicate(password.encode())
    del password
    if daemon.returncode != 0:
        print(f"{DAEMON} exited {daemon.returncode}; nothing else was started.")
        return 1
    assignments = dict(
        line.split("=", 1) for line in out.decode().splitlines() if "=" in line
    )
    RECORD.parent.mkdir(exist_ok=True)
    RECORD.write_text(
        version.stdout + "".join(f"{name} set\n" for name in sorted(assignments))
    )
    print(
        "Keyring unlocked for this session. For each step run: python3 /work/user_paths_attended_steps.py next"
    )
    os.execvpe("bash", ["bash", "--login"], {**os.environ, **assignments})


if __name__ == "__main__":
    sys.exit(main())
