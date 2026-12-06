#!/usr/bin/env python3
"""The ID-link journey on the link entry's stack (aweb-adyx.16.5.1/.18.1),
run in the lane's `cli` container through the built aweb.

A self-held person, made by the attended person steps through registration
(LINK_PERSON_STEPS), proposes their ID to the dashboard account they are
signed in to (LINK_STEP): they paste the link code the dashboard issued,
see the service, account and address, confirm, and their key signs one v2
identity request to the code's service. The service records a candidate,
which only the issuing browser confirms (Pilot's exchange r2/r2.1).

The stack's one service origin is the code's service, the native POST target
and the signed audience. Before anyone attends, origin_faults checks it from
this container: its TLS chain verifies against the container's own trust
store, and an unsigned link is refused exactly. The namespace's _awid record
needs no check of its own: the world's team create succeeds only once this
container's resolver serves it (user_paths_aweb.once_served).

Nothing here takes, prints or keeps a passphrase, a link code or a session
credential.

Usage: user_paths_link.py check-origin ORIGIN OUTPUT
"""

import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import user_paths_aweb as lane  # noqa: E402

# The person steps the link needs: the person prepared, certified by the
# namespace root and registered at the stack's registry. Membership and the
# machine are not part of this journey.
LINK_PERSON_STEPS = lane.PERSON_STEPS[
    : [step["name"] for step in lane.PERSON_STEPS].index(
        "person imports and registers their certificate"
    )
    + 1
]

# What the link step needs beyond the person steps: the service origin, and
# the account and address the dashboard's code names.
LINK_STEP_INPUTS = ("origin", "account", "address")

LINK_STEP = dict(
    name="person proposes their ID to the dashboard account",
    actor="person",
    attended=True,
    argv=["id", "human", "link", *lane._AS_PERSON, "--json"],
    sees=[
        "Paste the link code from the dashboard: ",
        "Propose {person} for account {account} ({address}) at {origin}?"
        " You then confirm it in that dashboard; a link grants no team access."
        " [y/N] ",
    ],
    signs=dict(operation="link to account {account} at {origin}"),
    output="idLinkOutput",
    keep=dict(link_status="status", link_service="service"),
)

# The service's exact answer to a link request it cannot authenticate.
UNSIGNED_STATUS = 401
UNSIGNED_BODY = {"code": "request_unauthenticated"}


def pending_faults(stdout, values):
    """What is wrong with stdout as the link command's pending proposal of
    values' person to values' account and address at values' origin."""
    try:
        answer = json.loads(stdout)
    except ValueError:
        return [f"not a JSON answer: {stdout!r}"]
    expected = dict(
        status="pending",
        service=values["origin"],
        account=values["account"],
        address=values["address"],
        did_aw=values["person"],
    )
    if not isinstance(answer, dict):
        return [f"not a JSON object: {stdout!r}"]
    faults = [
        f"{name} is {answer.get(name)!r}, not {value!r}"
        for name, value in expected.items()
        if answer.get(name) != value
    ]
    if set(answer) != set(expected):
        faults.append(f"fields {sorted(answer)}, not {sorted(expected)}")
    return faults


def refused_as(stdout, code):
    """Whether stdout is the native refusal envelope with code."""
    try:
        answer = json.loads(stdout)
    except ValueError:
        return False
    return (
        isinstance(answer, dict)
        and isinstance(answer.get("error"), dict)
        and answer["error"].get("code") == code
    )


def system_store_only(env):
    """The check proves the container's own trust store, so no variable may
    point curl or OpenSSL at another one."""
    for name in ("CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR"):
        if name in env:
            raise SystemExit(
                f"{name} is set: the origin check reads only the system trust store"
            )


def curl(*args, env):
    return subprocess.run(
        ["curl", "--silent", "--show-error", "--max-time", "20", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def origin_faults(origin, env):
    """What is wrong with origin as the link's service, seen from here: its
    TLS chain must verify with the trust store env gives curl, and an unsigned
    POST /auth/id-link must be refused exactly, with no-store."""
    reached = curl(
        "--output", "/dev/null", "--write-out", "%{http_code}", origin + "/", env=env
    )
    if reached.returncode != 0:
        return [
            f"TLS or reachability: {origin}/ exit {reached.returncode}: {reached.stderr.strip()}"
        ]
    answered = curl(
        "--dump-header",
        "-",
        "--request",
        "POST",
        "--header",
        "Content-Type: application/json",
        "--data",
        "{}",
        origin + "/auth/id-link",
        env=env,
    )
    if answered.returncode != 0:
        return [f"unsigned link: exit {answered.returncode}: {answered.stderr.strip()}"]
    head, _, body = answered.stdout.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    faults = []
    status = lines[0].split()
    if len(status) < 2 or status[1] != str(UNSIGNED_STATUS):
        faults.append(f"unsigned link answered {lines[0]!r}, not {UNSIGNED_STATUS}")
    try:
        if json.loads(body) != UNSIGNED_BODY:
            faults.append(f"unsigned link body {body!r}, not {UNSIGNED_BODY}")
    except ValueError:
        faults.append(f"unsigned link body {body!r} is not JSON")
    headers = {
        name.strip().lower(): value.strip()
        for name, _, value in (line.partition(":") for line in lines[1:])
    }
    if headers.get("cache-control") != "no-store":
        faults.append(
            f"unsigned link Cache-Control {headers.get('cache-control')!r}, not no-store"
        )
    return faults


def main(argv):
    if len(argv) != 3 or argv[0] != "check-origin":
        raise SystemExit(__doc__.split("Usage: ")[1])
    origin, output = argv[1], Path(argv[2])
    system_store_only(os.environ)
    faults = origin_faults(origin, dict(os.environ))
    output.write_text(json.dumps(dict(origin=origin, faults=faults), indent=2) + "\n")
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
