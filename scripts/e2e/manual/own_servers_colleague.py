#!/usr/bin/env python3
"""The manual case ox: your own servers, with a colleague whose ID is at aweb.ai's live registry. Never a gate lane.

    own_servers_colleague.py up PAIR_DIR OUT
    own_servers_colleague.py down OUT

`up` admits the pair exactly as the installed lane does (stage_installed_pair.admitted_pair: the four
AWEB_GATE_PAIR_* pins; check_source: built from this checkout's source), builds the lane's images from this checkout (installed_images.build_all), and starts the
ox world (installed_world.up, shaped by founder_journey.CASES["ox"]). That is the founder's own registry and server
with member standing on, and a DNS that forwards every name it does not serve to the VM's resolver. Then it runs
the journey's founder half (founder_journey.py, case ox) and prints OUT/cases/ox/manual.json, which names the
founder's and the colleague's terminals. Nothing is taken down: the colleague's home and key live in that world
until the proof is closed. The steps after that are typed by hand (own_servers_colleague.md).

`down` takes the world down (installed_world.down: the Compose project, the case's containers, read back) and
removes OUT/cases/ox. Run it only when the proof is closed.

`up` refuses an OUT that exists; `down` refuses an OUT without the ox world's state.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
E2E = HERE.parent
sys.path.insert(0, str(E2E))
sys.path.insert(0, str(E2E / "installed"))
sys.path.insert(0, str(E2E.parent))

import installed_images  # noqa: E402
import installed_lane  # noqa: E402
import installed_world  # noqa: E402
from stage_installed_pair import admitted_pair, check_source  # noqa: E402

CASE = "ox"
REPO = E2E.parent.parent
# The founder half: two foundings' worth of calls and the key holder's start.
FOUNDER_TIMEOUT = 1800


def up(pair_dir: Path, out: Path, environ=os.environ, run=subprocess.run) -> int:
    if out.exists():
        raise SystemExit(f"{out} exists: the manual case starts in a fresh OUT")
    pair = admitted_pair(pair_dir, environ)
    check_source(pair, REPO)
    out.mkdir(parents=True)
    built = installed_images.build_all(
        REPO, out / "images", run=run, clock=time, environ=environ
    )
    work = out / "cases" / CASE
    awid = built["images"]["awid"]["image_id"]
    installed_world.up(
        work, awid, awid, run=run, **installed_lane.world_shape(CASE, built)
    )
    journey = run(
        [
            sys.executable,
            str(E2E / "installed" / "founder_journey.py"),
            str(work),
            CASE,
            str(pair["archive"]),
            str(pair["installer"]),
            str(pair["receipt"]),
            built["founder_read"]["path"],
        ],
        env={
            **environ,
            "INSTALLED_PERSON_IMAGE": built["images"]["person"]["image_id"],
            "INSTALLED_MACHINE_IMAGE": built["images"]["machine"]["image_id"],
            "FOUNDER_OPERATOR_IMAGE": built["images"]["operator"]["image_id"],
            "DOCKER_CLI_HINTS": "false",
        },
        timeout=FOUNDER_TIMEOUT,
    )
    verdict = json.loads((work / "journey.json").read_text(encoding="utf-8"))
    if journey.returncode or verdict.get("result") != "passed":
        print(
            f"the founder half failed: {verdict.get('reason')}; the world is still up: "
            f"{sys.argv[0]} down {out}",
            file=sys.stderr,
        )
        return 1
    print((work / "manual.json").read_text(encoding="utf-8"), end="")
    return 0


def down(out: Path, run=subprocess.run) -> int:
    work = out / "cases" / CASE
    state_path = work / "state.json"
    if not state_path.is_file():
        raise SystemExit(f"{out} holds no {CASE} world")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    errors = installed_world.down(work, state, run=run)
    if not errors:
        shutil.rmtree(work)
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors or work.exists() else 0


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[1] == "up":
        return up(Path(argv[2]).resolve(), Path(argv[3]).resolve())
    if len(argv) == 3 and argv[1] == "down":
        return down(Path(argv[2]).resolve())
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
