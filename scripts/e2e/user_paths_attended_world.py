#!/usr/bin/env python3
"""The attended run's customer on the user-paths stack, made in the lane's
`cli` container through the built aweb with user_paths_aweb.py's own helpers:

- the customer's namespace and team crew (team_owned): one owner home holds
  the namespace root and the team key, and the team is served by this
  stack's server;
- the machine: a registered identity with no address (id create
  --no-address), in a home of its own, which the person later issues.

Nothing here acts as the person. Writes PERSON_STEP_INPUTS, and the
environment every command on this stack carries, as JSON to the path given.
"""

import json
from pathlib import Path
import sys

sys.path.insert(0, "/work")
import user_paths_aweb as lane  # noqa: E402

FILES = Path("/work/attended")


def main(output: Path) -> int:
    customer = lane.team_owned("customer")
    owner_home = customer["owner"][customer["owner"].index("--identity-home") + 1]
    machine_home = str(lane.WORK / "aweb" / "attended-machine")
    machine = lane.answer(
        lane.aweb(
            "--json",
            "--identity-home",
            machine_home,
            "id",
            "create",
            "--no-address",
            "--registry",
            lane.REGISTRY,
        ),
        "aweb id create --no-address",
    )
    FILES.mkdir(exist_ok=True)
    inputs = dict(
        domain=customer["domain"],
        registry=lane.REGISTRY,
        service=lane.SERVICE,
        team="crew",
        team_id=customer["team_id"],
        person_name="person",
        machine=machine["did_aw"],
        root_home=owner_home,
        team_home=owner_home,
        machine_home=machine_home,
        person_request_file=str(FILES / "person-request.json"),
        person_response_file=str(FILES / "person-response.json"),
        membership_file=str(FILES / "membership.json"),
        machine_request_file=str(FILES / "machine-request.json"),
        machine_response_file=str(FILES / "machine-response.json"),
    )
    missing = set(lane.PERSON_STEP_INPUTS) - set(inputs)
    if missing:
        raise AssertionError(f"inputs lack {sorted(missing)}")
    # The stack's registry is private and served over http on an isolated
    # host, so every command carries the environment its user-path actors
    # carry (user_paths_aweb.global_member).
    env = dict(
        AWID_REGISTRY_URL=lane.REGISTRY,
        APP_ENV="development",
        AWEB_FEDERATION_TEST="1",
        AWEB_BIN=lane.AWEB,
    )
    output.write_text(
        json.dumps(dict(inputs=inputs, env=env, machine=machine), indent=2) + "\n"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
