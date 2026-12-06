#!/usr/bin/env python3
"""The attendee's sign-in code, read in their own attached terminal from the
run-local mail sink, which only the stack's network reaches. It prints the
newest code sent to the run's fixture address and nothing else: no other
message, no subject and no link. Nothing here writes or keeps anything;
the code appears only on the terminal that asked for it.

Usage: user_paths_link_code.py ADDRESS
"""

import json
import re
import sys
import urllib.request

SINK = "http://mail-sink:8025/"
CODE = re.compile(r"(?<!\d)(\d{8})(?!\d)")


def newest_code(listing, address):
    """The code in the newest message to address, when its body holds
    exactly one; otherwise None."""
    for message in reversed(listing):
        if isinstance(message, dict) and message.get("to") == address:
            codes = CODE.findall(message.get("body") or "")
            return codes[0] if len(codes) == 1 else None
    return None


def main(argv):
    if len(argv) != 1:
        raise SystemExit(__doc__.split("Usage: ")[1])
    with urllib.request.urlopen(SINK, timeout=10) as answered:
        code = newest_code(json.loads(answered.read()), argv[0])
    if code is None:
        print(
            f"No sign-in code for {argv[0]} has arrived yet; ask the dashboard to send one, then run this again."
        )
        return 1
    print(code)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
