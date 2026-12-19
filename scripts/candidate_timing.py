#!/usr/bin/env python3
"""Append a candidate gate timing event without changing the gate verdict."""

import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def mark(path: Path, kind: str, name: str, event: str, detail: str = "") -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    elapsed = str(time.monotonic_ns())
    detail = detail.replace("\t", " ").replace("\r", " ").replace("\n", " ")
    row = "\t".join((now, elapsed, kind, name, event, detail)) + "\n"
    try:
        # Concurrent suite events are short enough to append in a single write.
        with path.open("ab", buffering=0) as output:
            output.write(row.encode("utf-8"))
    except OSError as error:
        print(
            f"candidate timing unavailable for {kind}/{name}: {error}", file=sys.stderr
        )


if __name__ == "__main__":
    mark(Path(sys.argv[1]), *sys.argv[2:])
