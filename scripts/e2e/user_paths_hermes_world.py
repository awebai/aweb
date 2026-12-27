#!/usr/bin/env python3
"""The Hermes stage's actors on the user-paths stack, made in the lane's `cli`
container through the built aweb with user_paths_aweb.py's own helpers.

- hermes: a connected global identity owning its team (global_member); its
  home is the standing seat one Hermes gateway consumes, and nothing else.
  Every global identity here is served (user_paths_aweb.served): its
  namespace routes its address to this stack's server.
- alice: a local member of hermes's team, joined and admitted as seat()
  joins and admits a teammate, then connected: the verified teammate.
- other: a connected global identity in a team of its own (global_member),
  which reaches hermes only by address: the other-team sender.
- contact: another such identity, which hermes adds as a contact: a contact
  from another team.
- addressless: a registered identity with no address (id create
  --no-address), admitted to hermes's team as a global member by its did:key
  and did:aw, and connected: the sender whose mail is read while the
  registry is unavailable.

Writes the actors as JSON to the path given, for the Hermes container, with
the environment every actor's commands carry on this stack.
"""

import json
from pathlib import Path
import sys

sys.path.insert(0, "/work")
import user_paths_aweb as lane  # noqa: E402


def addressless(team, name):
    home = str(lane.WORK / "aweb" / f"hermes-{name}")
    flags = ["--json", "--identity-home", home]
    created = lane.answer(
        lane.aweb(*flags, "id", "create", "--no-address", "--registry", lane.REGISTRY),
        "aweb id create --no-address",
    )
    added = lane.answer(
        lane.aweb(
            *team["owner"],
            "id",
            "team",
            "add-member",
            "--team",
            "crew",
            "--namespace",
            team["domain"],
            "--did",
            created["did_key"],
            "--did-aw",
            created["did_aw"],
            "--global",
            "--name",
            name,
            "--registry",
            lane.REGISTRY,
        ),
        "aweb id team add-member --global --did",
    )
    fetched = lane.answer(
        lane.fetch_cert(dict(flags=flags), team, added["certificate_id"]),
        "aweb id team fetch-cert",
    )
    if (fetched["status"], fetched["team_id"]) != ("installed", team["team_id"]):
        raise AssertionError(f"fetch-cert answered {fetched}")
    lane.connect(home, team["team_id"])
    return dict(
        home=home, alias=name, team_id=team["team_id"], did_aw=created["did_aw"]
    )


def main(output: Path) -> int:
    hermes = lane.served(lane.global_member("hermes"))
    # hermes's home holds its namespace controller and team key, so it is
    # the team owner team_owned() describes, and its root admits teammates.
    team = dict(
        owner=["--json", "--identity-home", hermes["home"]],
        root=[
            "--json",
            "--identity-home",
            hermes["home"],
            "id",
            "child",
            "--as-root",
            "--domain",
            hermes["domain"],
        ],
        domain=hermes["domain"],
        team_id=hermes["team_id"],
    )
    alice = lane.joining(team, str(lane.WORK / "aweb" / "hermes-alice"), "alice")
    lane.admitted(team, alice)
    lane.connect(alice["home"], hermes["team_id"])
    other = lane.served(lane.global_member("other"))
    contact = lane.served(lane.global_member("contact"))
    unaddressed = addressless(team, "addressless")
    world = dict(
        client=lane.AWEB,
        env=hermes["env"],
        hermes={
            k: hermes[k] for k in ("home", "alias", "domain", "team_id", "address")
        },
        alice=dict(
            home=alice["home"],
            alias="alice",
            team_id=hermes["team_id"],
            did=alice["did"],
        ),
        other={k: other[k] for k in ("home", "alias", "domain", "team_id", "address")},
        contact={
            k: contact[k] for k in ("home", "alias", "domain", "team_id", "address")
        },
        addressless=unaddressed,
    )
    if not other["env"] == contact["env"] == hermes["env"]:
        raise AssertionError(
            f"actors carry different environments: {other['env']} {hermes['env']}"
        )
    output.write_text(json.dumps(world, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
