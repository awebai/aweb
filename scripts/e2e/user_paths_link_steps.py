#!/usr/bin/env python3
"""The link journey's person steps at the attendee's own terminal:
`link next` runs the next of registry-proof's LINK_PERSON_STEPS, then
LINK_STEP, through the attended driver (user_paths_attended_steps), which
inherits this terminal so every prompt is the person's own.

Around the link step it reads the link service's store, with no prompt:
"before" just before the step runs (the person linked nowhere, their
membership and the assignments, user_paths_link.unlinked_state), and
"arrival" only after the step succeeded, in the same saved state (the
newest challenge for the person, user_paths_link.READS["challenge"]). A
read that fails is recorded as its error and never stops the step.

State: /work/attended/state.json ("stages" holds the two reads).
"""

import sys

sys.path.insert(0, "/work")
import user_paths_attended_steps as attended  # noqa: E402
import user_paths_link as link  # noqa: E402

lane = attended.lane
STEPS = link.LINK_PERSON_STEPS + [link.LINK_STEP]


def read(sql, *args):
    """One row of the link service's own database."""
    return lane.server_row(sql, *args, database="link")


def staged(reading):
    try:
        return reading()
    except Exception as error:
        return dict(error=str(error))


def before_link(state):
    keeps = state["keeps"]
    state.setdefault("stages", {})["before"] = staged(
        lambda: link.unlinked_state(read, keeps["person"], keeps["person_key"])
    )


def after_link(state):
    state.setdefault("stages", {})["arrival"] = staged(
        lambda: read(link.READS["challenge"], state["keeps"]["person"])
    )


AROUND = {link.LINK_STEP["name"]: (before_link, after_link)}


def run_next():
    return attended.run_next(STEPS, AROUND)


if __name__ == "__main__":
    if sys.argv[1:] != ["next"]:
        print("usage: link next")
        sys.exit(2)
    try:
        sys.exit(run_next())
    except KeyboardInterrupt:
        print(
            f"\nStopped. {attended.STATE} records every step that ran; run next to go on."
        )
        sys.exit(130)
