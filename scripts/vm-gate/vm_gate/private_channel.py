"""The run's private channel in the guest: stop what could still write it, then prove it is gone.

    python3 private_channel.py close PATH OWNER

PATH is the run's private directory, under /run and outside every evidence collection root; the launcher
made it for OWNER, mode 0700. The stage that writes it empties it, on success and on abort (OWNER cannot
remove a directory from /run). Before any evidence is collected, close stops every process of OWNER and
removes every container that mounts PATH or anything beneath it, so nothing can write it again. Then, only if
PATH is still a real directory holding no entry, it removes PATH and proves it absent: only a definite "no
such file" from lstat is absence. A directory that still holds entries is kept as it is, and any error is no
proof. It prints one public JSON record and exits 0 only when PATH is proven absent with no producer left. It
never opens, reads or prints anything inside PATH: it counts entries only.
"""

import json
import os
import stat
import subprocess
import sys
import time

GRACE_SECONDS = 10


def remove_empty(path) -> dict:
    """Remove PATH if it is a real, empty directory; then prove it absent."""
    try:
        status = os.lstat(path)
    except FileNotFoundError:
        return {"absent": True, "entries": None, "removed": False, "error": None}
    except OSError as error:
        return {
            "absent": False,
            "entries": None,
            "removed": False,
            "error": type(error).__name__,
        }
    if not stat.S_ISDIR(status.st_mode):
        return {
            "absent": False,
            "entries": None,
            "removed": False,
            "error": "not a directory",
        }
    try:
        entries = len(os.listdir(path))
        if entries:
            return {
                "absent": False,
                "entries": entries,
                "removed": False,
                "error": None,
            }
        os.rmdir(path)
        os.lstat(path)
    except FileNotFoundError:
        return {"absent": True, "entries": 0, "removed": True, "error": None}
    except OSError as error:
        return {
            "absent": False,
            "entries": None,
            "removed": False,
            "error": type(error).__name__,
        }
    return {
        "absent": False,
        "entries": 0,
        "removed": True,
        "error": "still present after removal",
    }


def stop_owner(owner: str):
    """KILL every process of OWNER and wait for them to go: the number still running, or None when the process
    table could not be read. Only pgrep's own "no process matched" (exit 1) reads as none left."""
    subprocess.run(["pkill", "-KILL", "-u", owner], capture_output=True)
    deadline = time.monotonic() + GRACE_SECONDS
    while True:
        left = subprocess.run(["pgrep", "-u", owner], capture_output=True, text=True)
        if left.returncode == 1:
            return 0
        if left.returncode != 0:
            return None
        count = len(left.stdout.split())
        if time.monotonic() >= deadline:
            return count
        time.sleep(0.2)


def remove_mounting_containers(path: str):
    """Remove every container with a mount source at PATH or beneath it: (removed IDs, errors)."""
    listed = subprocess.run(
        ["docker", "ps", "-aq", "--no-trunc"], capture_output=True, text=True
    )
    if listed.returncode:
        return [], ["the containers could not be listed"]
    removed, errors = [], []
    for container in listed.stdout.split():
        inspected = subprocess.run(
            ["docker", "inspect", "--format", "{{json .Mounts}}", container],
            capture_output=True,
            text=True,
        )
        if inspected.returncode:
            errors.append(f"{container} could not be inspected")
            continue
        try:
            mounts = json.loads(inspected.stdout)
        except ValueError:
            errors.append(f"{container} has unreadable mounts")
            continue
        # The answer must be docker's list of mounts, each with its source path: anything else proves nothing.
        if not isinstance(mounts, list) or not all(
            isinstance(mount, dict) and isinstance(mount.get("Source"), str)
            for mount in mounts
        ):
            errors.append(f"{container} has mounts of an unexpected shape")
            continue
        sources = [mount["Source"] for mount in mounts]
        if any(
            source == path or source.startswith(path.rstrip("/") + "/")
            for source in sources
        ):
            gone = subprocess.run(
                ["docker", "rm", "-f", container], capture_output=True
            )
            if gone.returncode:
                errors.append(f"{container} could not be removed")
            else:
                removed.append(container)
    return removed, errors


def close(path: str, owner: str) -> dict:
    left = stop_owner(owner)
    removed, errors = remove_mounting_containers(path)
    record = {
        "path": path,
        "owner": owner,
        "owner_processes_left": left,
        "containers_removed": removed,
        "container_errors": errors,
    }
    if left is None:
        # The process table could not be read: a writer may remain, so nothing is removed and nothing is proven.
        record.update(
            absent=False,
            entries=None,
            removed=False,
            error="the process table could not be read",
        )
    elif left or errors:
        # A writer may remain: nothing is removed and nothing is proven.
        record.update(
            absent=False, entries=None, removed=False, error="a producer may remain"
        )
    else:
        record.update(remove_empty(path))
    record["proven_absent"] = record["absent"] is True and left == 0 and not errors
    return record


def main(argv) -> int:
    if len(argv) != 4 or argv[1] != "close" or not argv[2].startswith("/run/"):
        print("usage: private_channel.py close /run/PATH OWNER", file=sys.stderr)
        return 2
    record = close(argv[2], argv[3])
    print(json.dumps(record, sort_keys=True))
    return 0 if record["proven_absent"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
