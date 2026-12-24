"""A guide's command blocks, read from the guide itself: a walk runs what the
page says, so a page that drifts from the product fails its walk."""

import re


def block(guide, containing):
    """The one ```sh block of a guide's text that contains a text, or is exactly it."""
    blocks = re.findall(r"```sh\n(.*?)```", guide, re.S)
    found = [b for b in blocks if b == containing + "\n"] or [
        b for b in blocks if containing in b
    ]
    assert len(found) == 1, (containing, found)
    return found[0]
