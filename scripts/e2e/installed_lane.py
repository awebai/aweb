#!/usr/bin/env python3
"""The installed-journeys lane: the candidate's admitted release pair, installed as a customer installs it, through
every required case, each in its own fresh world.

    installed_lane.py PAIR_DIR OUT

PAIR_DIR holds the admitted pair: the archive, aweb-release-pair and build-receipt.json. Their sha256 pins come
from AWEB_GATE_PAIR_ARCHIVE_SHA256, AWEB_GATE_PAIR_INSTALLER_SHA256 and AWEB_GATE_PAIR_RECEIPT_SHA256, the
receipt must name AWEB_GATE_PAIR_EXECUTABLE_SHA256, and nothing runs unless all four match. The images and founder-read are built once from the candidate's committed
tree (installed_images.py). Then each case in REQUIRED_CASES, in order and one at a time, gets a fresh world
(installed_world.held) shaped by its CASES entry, and its journey (installed/founder_journey.py) runs against it.

A case's row is PASSED only when its journey passed and its world was taken down cleanly. A case that fails does
not stop the lane; a world that could not be taken down does, and every case after it is NOT-RUN. OUT/rows.json
holds the rows; OUT/lane.json the pair's pins, the images record, the rows and the verdict. The lane passes only
when every required case has exactly one PASSED row. Each case's world and journey evidence is under OUT/cases/CASE;
its private directory is removed with the world's own files after teardown, and is never part of the evidence.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "installed"))

import founder_journey  # noqa: E402
import installed_images  # noqa: E402
import installed_world  # noqa: E402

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
    "j",
    "m",
    "k",
    "a",
]
PINS = {
    "archive": "AWEB_GATE_PAIR_ARCHIVE_SHA256",
    "installer": "AWEB_GATE_PAIR_INSTALLER_SHA256",
    "receipt": "AWEB_GATE_PAIR_RECEIPT_SHA256",
    "executable": "AWEB_GATE_PAIR_EXECUTABLE_SHA256",
}
JOURNEY_TIMEOUT = 3600


class LaneRefused(RuntimeError):
    """The lane's inputs are not the admitted ones."""


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def admitted_pair(pair_dir: Path, environ=os.environ) -> dict:
    """The pair's three files, each matching its pin; the archive is the one the receipt names."""
    receipt_path = pair_dir / "build-receipt.json"
    pins = {}
    for name, variable in PINS.items():
        pin = environ.get(variable, "")
        if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin):
            raise LaneRefused(f"{variable} is not one sha256")
        pins[name] = pin
    if sha256(receipt_path) != pins["receipt"]:
        raise LaneRefused("build-receipt.json does not match its pin")
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    archive, installer = pair_dir / receipt["archive"], pair_dir / receipt["installer"]
    for name, path in (("archive", archive), ("installer", installer)):
        if sha256(path) != pins[name] or receipt[f"{name}_sha256"] != pins[name]:
            raise LaneRefused(f"the {name} does not match its pin and the receipt")
    if receipt["executable_sha256"] != pins["executable"]:
        raise LaneRefused("the receipt does not name the pinned executable")
    return {
        "archive": archive,
        "installer": installer,
        "receipt": receipt_path,
        "pins": pins,
        "version": receipt["version"],
        "source_revision": receipt["framework"]["source_revision"],
    }


def world_shape(case: str, built: dict) -> dict:
    spec = founder_journey.CASES[case]
    return {
        "origin": spec["origin"],
        "namespaces": spec.get("namespaces", [founder_journey.DOMAIN]),
        "loss": spec["loss"],
        "services": spec.get("services"),
        "server_image": built["images"]["server"]["image_id"] if case == "k" else None,
    }


def run_case(
    case: str,
    pair: dict,
    built: dict,
    out: Path,
    run=subprocess.run,
    held=installed_world.held,
    clock=time,
) -> tuple[dict, bool]:
    """One case's row, and whether its world was taken down cleanly."""
    work = out / "cases" / case
    began = clock.monotonic()
    row = {"case": case, "status": "FAILED", "seconds": None, "reason": None}
    clean = True
    awid = built["images"]["awid"]["image_id"]
    environment = {
        **os.environ,
        "INSTALLED_PERSON_IMAGE": built["images"]["person"]["image_id"],
        "FOUNDER_OPERATOR_IMAGE": built["images"]["operator"]["image_id"],
        "DOCKER_CLI_HINTS": "false",
    }
    try:
        with held(work, awid, awid, **world_shape(case, built)):
            journey = run(
                [
                    sys.executable,
                    str(HERE / "installed" / "founder_journey.py"),
                    str(work),
                    case,
                    str(pair["archive"]),
                    str(pair["installer"]),
                    str(pair["receipt"]),
                    built["founder_read"]["path"],
                ],
                env=environment,
                timeout=JOURNEY_TIMEOUT,
            )
            verdict = (
                json.loads((work / "journey.json").read_text(encoding="utf-8"))
                if (work / "journey.json").exists()
                else None
            )
            if (
                journey.returncode == 0
                and verdict
                and verdict.get("result") == "passed"
            ):
                row["status"] = "PASSED"
            else:
                row["reason"] = (verdict or {}).get(
                    "reason"
                ) or f"the journey exited {journey.returncode}"
    except installed_world.WorldFailed as failed:
        teardown = work / "teardown.json"
        clean = not (
            teardown.exists()
            and json.loads(teardown.read_text(encoding="utf-8"))["errors"]
        )
        row["status"], row["reason"] = "FAILED", str(failed)
    except (
        Exception
    ) as error:  # the row records it; teardown already ran in held's finally
        row["reason"] = f"{type(error).__name__}: {error}"
        notes = getattr(error, "__notes__", [])
        clean = not any(note.startswith("world teardown:") for note in notes)
    finally:
        row["seconds"] = round(clock.monotonic() - began, 3)
        if (work / "private").exists():
            shutil.rmtree(work / "private", ignore_errors=True)
    return row, clean


# What of a case is public evidence: its verdict, its world's state (no secret is ever in it) and teardown, its
# recorded calls and a lost-answer record. Never its world directory (TLS keys), private directory (env-files, the
# signer), CLI file system (homes, custody, the exchange) or the resolved Compose overlay.
PUBLIC_CASE_FILES = ("journey.json", "state.json", "teardown.json")
PUBLIC_CASE_DIRECTORIES = ("calls", "loss")


def publish_evidence(out: Path, evidence: Path) -> None:
    evidence.mkdir(parents=True)
    for name in ("lane.json", "rows.json"):
        if (out / name).exists():
            shutil.copyfile(out / name, evidence / name)
    for case in sorted((out / "cases").iterdir()) if (out / "cases").exists() else []:
        kept = evidence / "cases" / case.name
        kept.mkdir(parents=True)
        for name in PUBLIC_CASE_FILES:
            if (case / name).is_file():
                shutil.copyfile(case / name, kept / name)
        for name in PUBLIC_CASE_DIRECTORIES:
            if (case / name).is_dir():
                shutil.copytree(case / name, kept / name, symlinks=False)


def lane(
    pair_dir: Path,
    repo: Path,
    out: Path,
    run=subprocess.run,
    held=installed_world.held,
    build=installed_images.build_all,
    clock=time,
    environ=os.environ,
) -> int:
    out.mkdir(parents=True)
    pair = admitted_pair(pair_dir, environ)
    built = build(repo, out / "images", run=run)
    rows, stopped = [], None
    for case in REQUIRED_CASES:
        if stopped:
            rows.append(
                {
                    "case": case,
                    "status": "NOT-RUN",
                    "seconds": 0,
                    "reason": f"teardown of {stopped} failed",
                }
            )
            continue
        row, clean = run_case(case, pair, built, out, run=run, held=held, clock=clock)
        rows.append(row)
        if not clean:
            stopped = case
    passed = [r["case"] for r in rows if r["status"] == "PASSED"]
    verdict = (
        "PASSED"
        if sorted(passed) == sorted(REQUIRED_CASES)
        and len(passed) == len(REQUIRED_CASES)
        else "FAILED"
    )
    (out / "rows.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    (out / "lane.json").write_text(
        json.dumps(
            {
                "verdict": verdict,
                "required": REQUIRED_CASES,
                "rows": rows,
                "pair": {
                    "pins": pair["pins"],
                    "version": pair["version"],
                    "source_revision": pair["source_revision"],
                },
                "images": built,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(
        f"installed-journeys {verdict}: {len(passed)}/{len(REQUIRED_CASES)} required cases passed"
    )
    return 0 if verdict == "PASSED" else 1


def main(argv: list[str], environ=os.environ, **seams) -> int:
    """PAIR_DIR OUT EVIDENCE: the lane in OUT (on the gate's bind root, where its worlds' mounts are), then its public
    record copied to EVIDENCE whatever the outcome. A lane that cannot start records why as a FAILED verdict."""
    if len(argv) != 3:
        raise SystemExit("usage: installed_lane.py PAIR_DIR OUT EVIDENCE")
    pair_dir, out, evidence = (Path(a).resolve() for a in argv)
    try:
        return lane(pair_dir, HERE.parents[1], out, environ=environ, **seams)
    except (LaneRefused, installed_images.BuildFailed) as refused:
        out.mkdir(parents=True, exist_ok=True)
        (out / "lane.json").write_text(
            json.dumps(
                {
                    "verdict": "FAILED",
                    "required": REQUIRED_CASES,
                    "reason": str(refused),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        print(f"installed-journeys FAILED: {refused}")
        return 1
    finally:
        publish_evidence(out, evidence)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
