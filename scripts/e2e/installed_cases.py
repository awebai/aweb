#!/usr/bin/env python3
"""The installed-journeys lane's required cases, and the one case a gate run may select instead of all of them.

AWEB_GATE_INSTALLED_CASE names one required case to run alone while its journey step is being worked on. Unset, the
lane runs every case. Run as a script, it exits 2 with the reason when the selection names no required case; the
gate's wrapper checks that before it builds anything.
"""

import os
import sys

SELECTOR = "AWEB_GATE_INSTALLED_CASE"
REQUIRED_CASES = [
    "w1",
    "w2",
    "w3",
    "w4",
    "l1",
    "l2",
    "l3",
    "l4",
    "l5",
    "l6",
    "l7",
    "j",
    "m",
    "k",
    "s",
    "a",
    "c",
    "o",
]


class SelectionRefused(ValueError):
    """AWEB_GATE_INSTALLED_CASE is set and names no required case."""


def selected_case(environ) -> str | None:
    case = environ.get(SELECTOR)
    if case is not None and case not in REQUIRED_CASES:
        raise SelectionRefused(
            f"{SELECTOR}={case!r} is not one of {' '.join(REQUIRED_CASES)}"
        )
    return case


if __name__ == "__main__":
    try:
        selected_case(os.environ)
    except SelectionRefused as refused:
        print(refused, file=sys.stderr)
        sys.exit(2)
