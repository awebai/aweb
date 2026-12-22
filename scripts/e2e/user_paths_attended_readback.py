#!/usr/bin/env python3
"""What the attended run produced, read back in the lane's `cli` container
after the run owner releases the hold:

- the server's own row for the person in the customer's team, and whether
  the server holds it as a verified human (aweb.human_kind's predicate);
- the native before_create seat-binding preflight on the person's machine,
  with an expected-binding file the harness writes from the run's own
  facts: the machine's home and id, the person's id, the customer's team as
  its served record names it, a seat home no one has used, and step 10's
  membership export unmodified, at its own path and digest. The client,
  enrollment and soul values are only parsed by this read: they are no
  evidence of an enrollment, a binary or a soul.

Nothing here acts as the person or reads secret input. Writes the run's
keeps and readback as JSON to the path given; every command's own answer
is kept beside it.
"""

import hashlib
import json
from pathlib import Path
import sys
import uuid

sys.path.insert(0, "/work")
import user_paths_aweb as lane  # noqa: E402

WORLD = Path("/work/attended-world.json")
STATE = Path("/work/attended/state.json")
BINDING = Path("/work/attended/expected-binding.json")
SEAT_HOME = lane.WORK / "aweb" / "attended-seat"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def expected_binding(world, keeps):
    inputs = world["inputs"]
    machine = world["machine"]
    return dict(
        surface=dict(name="standing-seat-binding", version=1),
        mode="check",
        stage="before_create",
        binding=dict(
            binding_id=str(uuid.uuid4()),
            client=dict(
                path=lane.AWEB,
                sha256=digest(lane.AWEB),
                edition="standing",
                integration_contract=1,
            ),
            instance_home=str(lane.WORK / "aweb" / "attended-instance"),
            seat_home=str(SEAT_HOME),
            issuer=dict(
                identity_home=inputs["machine_home"],
                id=machine["did_aw"],
                domain=inputs["domain"],
                registry_url=inputs["registry"],
                did_key=machine["did_key"],
            ),
            person=keeps["person"],
            enrollment=dict(
                path=str(lane.WORK / "attended" / "enrollment.json"),
                sha256="0" * 64,
            ),
            team=dict(
                id=inputs["team_id"],
                namespace=inputs["domain"],
                name=inputs["team"],
                registry_url=inputs["registry"],
                reader_home=inputs["machine_home"],
                admission_home=inputs["team_home"],
                service_origin=lane.SERVICE_ORIGIN,
                api_base=inputs["service"],
                delivery=dict(
                    mode="native-channel",
                    runtime_owner="native-channel",
                    primary_identity_home=str(SEAT_HOME),
                ),
            ),
            soul=dict(id="aweb/agent", resolution_revision="attended"),
        ),
        membership=dict(
            path=inputs["membership_file"], sha256=digest(inputs["membership_file"])
        ),
    )


def main(output: Path) -> int:
    world = json.loads(WORLD.read_text())
    state = json.loads(STATE.read_text()) if STATE.exists() else dict(keeps={})
    keeps = dict(
        state["keeps"],
        machine=world["machine"]["did_aw"],
        team_id=world["inputs"]["team_id"],
    )
    readback = {}
    if "person" in keeps:
        row = lane.server_row(
            "SELECT did_aw, certificate_id,"
            " (agent_type = 'human' AND human_verified_key = NULLIF(did_key, ''))"
            "::text AS verified_human"
            " FROM aweb.agents WHERE did_aw = $1 AND team_id = $2"
            " AND deleted_at IS NULL",
            keeps["person"],
            keeps["team_id"],
        )
        readback["server_person"] = row
    if "person" in keeps and Path(world["inputs"]["membership_file"]).exists():
        BINDING.write_text(json.dumps(expected_binding(world, keeps), indent=2) + "\n")
        checked = lane.aweb(
            "id",
            "seat-binding",
            "preflight",
            "--expected-binding-file",
            str(BINDING),
            "--json",
            env=world["env"],
        )
        (lane.WORK / "attended" / "preflight.json").write_text(checked.stdout)
        (lane.WORK / "attended" / "preflight-exit.txt").write_text(
            f"{checked.returncode}\n{checked.stderr}"
        )
        if checked.returncode == 0:
            answered = json.loads(checked.stdout)
            readback["preflight_machine"] = answered["machine"]
            readback["preflight_membership"] = {
                **answered["membership"],
                "verified": str(answered["membership"]["verified"]).lower(),
            }
            readback["preflight_team"] = {
                **answered["team"],
                "verified": str(answered["team"]["verified"]).lower(),
            }
    output.write_text(json.dumps(dict(keeps=keeps, readback=readback), indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
