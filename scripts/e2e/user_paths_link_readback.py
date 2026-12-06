#!/usr/bin/env python3
"""The link journey's readback, in the lane's `cli` container after the run
owner releases the hold: what the person steps kept, the link step's two
stage reads (user_paths_link_steps), and, read now, the registry's current
key for the person, the person's newest challenge, their people row and the
store's unlinked state. Each of registry-proof's rows is judged with their
functions (user_paths_link); a row with any fault is not credited.

Reads only named columns and public ids; nothing here acts as the person.

Usage: user_paths_link_readback.py ORIGIN OUTPUT
"""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import user_paths_aweb as lane  # noqa: E402
import user_paths_link as link  # noqa: E402

STATE = Path("/work/attended/state.json")
PROPOSAL = dict(
    status="link_status",
    service="link_service",
    account="link_account",
    address="link_address",
    did_aw="link_person",
)


def read(sql, *args):
    return lane.server_row(sql, *args, database="link")


def registered(keeps, staged, readback, origin):
    if not keeps.get("person_key"):
        return ["no person key was kept"]
    if readback.get("registry_key") != keeps["person_key"]:
        return [
            f"the registry's current key is {readback.get('registry_key')!r}, not the person's {keeps['person_key']!r}"
        ]
    return []


def proposed(keeps, staged, readback, origin):
    arrival = staged.get("arrival")
    if not isinstance(arrival, dict) or "error" in arrival:
        return [f"the arrival read is {arrival!r}"]
    answer = json.dumps({field: keeps.get(kept) for field, kept in PROPOSAL.items()})
    return link.pending_faults(
        answer, origin, keeps.get("person"), arrival.get("account_id")
    ) + link.arrival_faults(arrival, keeps.get("link_account"), keeps.get("person_key"))


def confirmed(keeps, staged, readback, origin):
    """The confirmation names the account the person proposed to: the kept
    answer's account, which the saved arrival must name too."""
    before = staged.get("before")
    if not isinstance(before, dict) or "error" in before:
        return [f"the before read is {before!r}"]
    arrival = staged.get("arrival")
    if not isinstance(arrival, dict) or "error" in arrival:
        return [f"the arrival read is {arrival!r}"]
    account = keeps.get("link_account")
    faults = []
    if arrival.get("account_id") != account:
        faults.append(
            f"the arrival is account {arrival.get('account_id')!r}, not the proposed {account!r}"
        )
    return faults + link.confirmed_faults(
        readback.get("challenge"),
        readback.get("linked"),
        before,
        readback.get("after"),
        keeps.get("person"),
        account,
    )


def unchanged(keeps, staged, readback, origin):
    before, after = staged.get("before"), readback.get("after")
    if not isinstance(before, dict) or "error" in before:
        return [f"the before read is {before!r}"]
    if not isinstance(after, dict):
        return [f"the after read is {after!r}"]
    return link.before_faults(before) + [
        f"{name} changed: {before.get(name)} -> {after.get(name)}"
        for name in ("membership", "assignments")
        if after.get(name) != before.get(name)
    ]


# registry-proof's rows (a22f8bd6), each with its judge.
ROWS = [
    (
        "the person's own key, unlocked from the run's keychain, registered the person",
        registered,
    ),
    ("the native client proposed this person to the issuing account", proposed),
    ("the service holds this person linked to that account, confirmed", confirmed),
    ("the link grants no membership", unchanged),
]
# What this readback cannot judge: kept by its owner and referenced.
EXTERNAL = [
    "the issuing browser observed the link: aweb-cloud main 6a7bdda's own tests"
]


def rows(keeps, staged, readback, origin):
    """-> [(row, faults)] in ROWS order; a judge that cannot run is a fault."""
    judged = []
    for name, judge in ROWS:
        try:
            faults = judge(keeps, staged, readback, origin)
        except Exception as error:
            faults = [f"could not be judged: {error!r}"]
        judged.append((name, faults))
    return judged


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__.split("Usage: ")[1])
    origin, output = argv[0], Path(argv[1])
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    keeps, staged = state.get("keeps", {}), state.get("stages", {})
    readback = {}
    person = keeps.get("person")
    if person:
        key = lane.registry_get(f"/v1/did/{person}/key")
        readback["registry_key"] = key.get("current_did_key") if key else None
        readback["challenge"] = read(link.READS["challenge"], person)
        readback["linked"] = read(link.READS["person"], person)
        readback["after"] = link.unlinked_state(read, person, keeps.get("person_key"))
    output.write_text(
        json.dumps(
            dict(
                keeps=keeps,
                stages=staged,
                readback=readback,
                rows=rows(keeps, staged, readback, origin),
                external=EXTERNAL,
            ),
            indent=2,
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
