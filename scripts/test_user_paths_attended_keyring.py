"""Controls for the attended keyring launcher: with no terminal to read
without echo, it refuses before reading anything and starts no daemon."""

import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

# Stands in for gnome-keyring-daemon: answers --version, records any start.
DAEMON = """#!/bin/sh
if [ "$1" = "--version" ]; then echo "gnome-keyring-daemon: stand-in"; exit 0; fi
echo started >> "$DAEMON_STARTS"
cat > /dev/null
echo "GNOME_KEYRING_CONTROL=/stand-in"
"""


class KeyringLauncher(unittest.TestCase):
    def test_no_terminal_is_refused_before_any_password_is_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            daemon = root / "gnome-keyring-daemon"
            daemon.write_text(DAEMON)
            daemon.chmod(daemon.stat().st_mode | stat.S_IXUSR)
            starts = root / "starts"
            env = dict(
                PATH=f"{root}:{os.environ['PATH']}",
                HOME=directory,
                DBUS_SESSION_BUS_ADDRESS="unix:path=/stand-in",
                DAEMON_STARTS=str(starts),
            )
            # A new session has no controlling terminal; stdin is a pipe.
            done = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/e2e/user_paths_attended_keyring.py"),
                ],
                input="typed-password\ntyped-password\n",
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                start_new_session=True,
            )
            self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
            self.assertFalse(starts.exists())
            self.assertNotIn("GetPassWarning", done.stderr)
            self.assertIn("no terminal", done.stdout)


if __name__ == "__main__":
    unittest.main()
