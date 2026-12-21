#!/usr/bin/env python3
"""The installed-journeys lane: the candidate's admitted release pair, installed as a customer installs it, through
every required case, each in its own fresh world.

    installed_lane.py PAIR_DIR OUT EVIDENCE

PAIR_DIR holds the admitted pair: the archive, aweb-release-pair and build-receipt.json. Their sha256 pins come
from AWEB_GATE_PAIR_ARCHIVE_SHA256, AWEB_GATE_PAIR_INSTALLER_SHA256 and AWEB_GATE_PAIR_RECEIPT_SHA256, the
receipt must name AWEB_GATE_PAIR_EXECUTABLE_SHA256, and nothing runs unless all four match. The whole lane also
refuses a pair built from source other than the candidate's (stage_installed_pair.check_source); one selected case
may take one. The images and founder-read are built once from the candidate's committed
tree (installed_images.py). Then each case in REQUIRED_CASES, in order and one at a time, gets a fresh world
(installed_world.held) shaped by its CASES entry, and its journey (installed/founder_journey.py) runs against it.

OUT (on the gate's bind root, where the worlds' mounts are) holds each case's runtime under OUT/cases/CASE: its
world, private directory, CLI file system and records. After the case's world is down, only its public record is
copied to EVIDENCE/cases/CASE (PUBLIC_CASE_FILES, PUBLIC_CASE_DIRECTORIES and the person's command answers), and
then its whole runtime directory is removed and its absence checked.

A case's row is PASSED only when its journey passed, its world's own teardown reported no error, and its runtime
was removed. A case that fails does not stop the lane; a cleanup that is not established (teardown not run, any
teardown error, a runtime that could not be removed) does, and every case after it is NOT-RUN. The whole lane is
bounded by LANE_DEADLINE: a case starts only with CASE_MINIMUM left and its journey gets no more than what is left.
EVIDENCE/rows.json is rewritten after every case; EVIDENCE/lane.json holds the verdict, the rows, the pair's
identity and the images record. The lane passes only when every required case has exactly one PASSED row.

AWEB_GATE_INSTALLED_CASE (installed_cases.py) runs one required case alone. Its row decides the exit, every other
case is NOT-SELECTED, and the verdict is SELECTED-PASSED or FAILED with the case under "selected": never PASSED.
"""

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
from installed_cases import REQUIRED_CASES, SelectionRefused, selected_case  # noqa: E402
import installed_images  # noqa: E402
import installed_world  # noqa: E402

sys.path.insert(0, str(HERE.parent))
from stage_installed_pair import (  # noqa: E402
    PairRefused,
    admitted_pair,
    check_source,
    manifest,
)

JOURNEY_TIMEOUT = 3600
# The whole lane, its images and every case, ends within LANE_DEADLINE seconds, inside a VM gate run's default 7200;
# a case starts only with CASE_MINIMUM left. Each world's teardown keeps its own bounds (installed_world).
LANE_DEADLINE = 6000
CASE_MINIMUM = 600
# Held back from LANE_DEADLINE for the last world's teardown at its own bound (every installed_world.down call
# at COMMAND_TIMEOUT) plus headroom for the runtime's removal and the receipts, so every journey must complete by
# LANE_DEADLINE - TEARDOWN_RESERVE. The lane's deadline is checked again after each case's cleanup.
TEARDOWN_RESERVE = (
    installed_world.TEARDOWN_CALLS * installed_world.COMMAND_TIMEOUT + 600
)
# What of a case is public evidence: its verdict, its world's state (which holds no secret) and teardown, its
# recorded calls, a lost-answer record, and the person's command answers (EXCHANGE_ANSWERS) for independent
# judging. Never its world directory (TLS keys), private directory (env-files, the signer), the rest of its CLI file
# system (homes, custody, invitations) or the resolved Compose overlay.
PUBLIC_CASE_FILES = (
    "journey.json",
    "state.json",
    "teardown.json",
    "services.json",
    "service-logs.txt",
)
PUBLIC_CASE_DIRECTORIES = ("calls", "loss")
EXCHANGE_ANSWERS = "*.out"


def world_shape(case: str, built: dict) -> dict:
    spec = founder_journey.CASES[case]
    return {
        "origin": spec["origin"],
        "namespaces": spec.get("namespaces", [founder_journey.DOMAIN]),
        "loss": spec["loss"],
        "services": spec.get("services"),
        # A case's second registry (none of the required cases has one now; installed_world keeps the option).
        "second": spec.get("second"),
        # o's server runs member standing, as server/docker-compose.own.yml does.
        "member_standing": spec.get("member_standing", False),
        # The manual ox's world forwards the names it does not serve, so its server reaches the live registry.
        "forward_dns": spec.get("forward_dns", False),
        # A founding at the default registry has its teams served. w3's is refused first, and m founds nothing.
        "server_image": built["images"]["server"]["image_id"]
        if case not in ("w3", "w4", "m")
        else None,
    }


class LaneBound(RuntimeError):
    """A case's journey could not complete within the lane's completion bound."""


def publish_case(work: Path, kept: Path) -> None:
    kept.mkdir(parents=True)
    for name in PUBLIC_CASE_FILES:
        if (work / name).is_file():
            shutil.copyfile(work / name, kept / name)
    for name in PUBLIC_CASE_DIRECTORIES:
        if (work / name).is_dir():
            shutil.copytree(work / name, kept / name, symlinks=False)
    exchange = work / "fs" / "exchange"
    answers = sorted(exchange.glob(EXCHANGE_ANSWERS)) if exchange.is_dir() else []
    if answers:
        (kept / "exchange").mkdir()
        for answer in answers:
            shutil.copyfile(answer, kept / "exchange" / answer.name)


def publish_images(images: Path, kept: Path) -> None:
    """The images record, every build's whole output and the person image's package table with its reader's
    receipts (installed_images), whatever the builds' outcome."""
    if not images.is_dir():
        return
    kept.mkdir(parents=True, exist_ok=True)
    for path in sorted(
        [
            *images.glob("*.build.log"),
            *images.glob("images.json"),
            *images.glob("person-packages.*"),
        ]
    ):
        shutil.copyfile(path, kept / path.name)


def remove_runtime(work: Path) -> list[str]:
    """The case's whole runtime directory removed, and its absence read back."""
    try:
        if work.exists():
            shutil.rmtree(work)
    except OSError as error:
        return [f"the case's runtime was not removed: {type(error).__name__}: {error}"]
    return [f"the case's runtime {work} still exists"] if work.exists() else []


# The most a failed case's service-log read may take; never more than the lane's time left.
LOG_READ_BOUND = 60


def keep_service_logs(work: Path, world, logs, clock, finish: float) -> None:
    """Before teardown, what the services said when the journey failed (installed_world.service_logs: an
    fixed records), read within the lane's time left. Optional evidence: whatever happens to the read, the case's own
    failure stands, and a read that did not happen leaves a sentence saying why."""
    left = finish - clock.monotonic()
    if left < 1:
        kept = (
            "(the services' logs were not read: the lane's completion bound is spent)\n"
        )
    else:
        try:
            kept = logs(work, world, timeout=min(LOG_READ_BOUND, left))
        except Exception as error:
            kept = f"(the services' logs were not read: {type(error).__name__})\n"
    if kept:
        try:
            (work / "service-logs.txt").write_text(kept, encoding="utf-8")
        except OSError:
            pass  # optional evidence: an unwritten file leaves the case's own reason as it is


def run_case(
    case: str,
    pair: dict,
    built: dict,
    out: Path,
    evidence: Path,
    run=subprocess.run,
    held=installed_world.held,
    clock=time,
    finish: float | None = None,
    logs=installed_world.service_logs,
) -> tuple[dict, bool]:
    """One case's row, and whether its cleanup is established (its world's teardown reported no error and its
    runtime is gone). The case's own failure and its cleanup's are kept apart in the row. FINISH is the lane's
    absolute completion bound on CLOCK: the journey gets only what is left of it once the world is up, none if
    nothing is, and a journey that completes after it is not a pass."""
    finish = clock.monotonic() + JOURNEY_TIMEOUT if finish is None else finish
    timeout = None
    work = out / "cases" / case
    began = clock.monotonic()
    row = {
        "case": case,
        "status": "FAILED",
        "seconds": None,
        "reason": None,
        "cleanup": [],
        "world_ready": False,
    }
    awid = built["images"]["awid"]["image_id"]
    environment = {
        **os.environ,
        "INSTALLED_PERSON_IMAGE": built["images"]["person"]["image_id"],
        "INSTALLED_MACHINE_IMAGE": built["images"]["machine"]["image_id"],
        "FOUNDER_OPERATOR_IMAGE": built["images"]["operator"]["image_id"],
        "DOCKER_CLI_HINTS": "false",
    }
    outcome = {}
    try:
        with held(
            work, awid, awid, outcome=outcome, **world_shape(case, built)
        ) as world:
            row["world_ready"] = True
            left = finish - clock.monotonic()
            if left <= 0:
                raise LaneBound(
                    "the world was up only after the lane's completion bound; no journey ran"
                )
            timeout = min(JOURNEY_TIMEOUT, left)
            try:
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
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                keep_service_logs(work, world, logs, clock, finish)
                raise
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
                if clock.monotonic() > finish:
                    raise LaneBound(
                        "the journey passed only after the lane's completion bound"
                    )
                row["status"] = "PASSED"
            else:
                row["reason"] = (verdict or {}).get(
                    "reason"
                ) or f"the journey exited {journey.returncode}"
                keep_service_logs(work, world, logs, clock, finish)
    except subprocess.TimeoutExpired as expired:
        if timeout is None:
            command = " ".join(str(part) for part in expired.cmd[:4])
            row["reason"] = (
                f"the world did not start: {command} gave no answer within {expired.timeout}s; "
                "its completion is unknown"
            )
        else:
            row["reason"] = (
                f"the journey did not finish within {timeout:.0f}s; its effect is unknown"
            )
    except LaneBound as late:
        row["status"], row["reason"] = "FAILED", str(late)
    except (
        Exception
    ) as error:  # the world's teardown already ran in held; its outcome is read below
        row["reason"] = row["reason"] or f"{type(error).__name__}: {error}"
    teardown = outcome.get("teardown")
    row["cleanup"] = (
        list(teardown)
        if teardown is not None
        else ["the world's teardown was not established"]
    )
    try:
        publish_case(work, evidence / "cases" / case)
    except Exception as error:
        row["status"] = "FAILED"
        row["reason"] = (
            row["reason"]
            or f"the case's public record was not kept: {type(error).__name__}: {error}"
        )
    row["cleanup"] += remove_runtime(work)
    if row["cleanup"]:
        row["status"] = "FAILED"
    row["seconds"] = round(clock.monotonic() - began, 3)
    return row, not row["cleanup"]


def write(path: Path, record) -> None:
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def lane(
    pair_dir: Path,
    repo: Path,
    out: Path,
    evidence: Path,
    run=subprocess.run,
    held=installed_world.held,
    build=installed_images.build_all,
    clock=time,
    environ=os.environ,
    logs=installed_world.service_logs,
) -> int:
    selected = selected_case(environ)
    deadline = clock.monotonic() + LANE_DEADLINE
    out.mkdir(parents=True)
    evidence.mkdir(parents=True, exist_ok=True)
    pair = admitted_pair(pair_dir, environ)
    if not selected:
        check_source(pair, repo)
    try:
        built = build(
            repo,
            out / "images",
            run=run,
            deadline=deadline,
            clock=clock,
            environ=environ,
        )
    finally:
        publish_images(out / "images", evidence / "images")
    rows, stopped = [], None
    finish = deadline - TEARDOWN_RESERVE
    for case in REQUIRED_CASES:
        left = finish - clock.monotonic()
        if selected and case != selected:
            rows.append(
                {
                    "case": case,
                    "status": "NOT-SELECTED",
                    "seconds": 0,
                    "reason": f"case {selected} was selected alone",
                    "cleanup": [],
                }
            )
        elif stopped:
            rows.append(
                {
                    "case": case,
                    "status": "NOT-RUN",
                    "seconds": 0,
                    "reason": stopped,
                    "cleanup": [],
                }
            )
        elif left < CASE_MINIMUM:
            rows.append(
                {
                    "case": case,
                    "status": "NOT-RUN",
                    "seconds": 0,
                    "reason": f"the lane's {LANE_DEADLINE}s deadline leaves {max(left, 0):.0f}s",
                    "cleanup": [],
                }
            )
        else:
            row, clean = run_case(
                case,
                pair,
                built,
                out,
                evidence,
                run=run,
                held=held,
                clock=clock,
                finish=finish,
                logs=logs,
            )
            rows.append(row)
            if clock.monotonic() > deadline:
                # Its cleanup ran to its end; only the verdict changes: no case or lane passes late.
                row["status"] = "FAILED"
                late = f"the case's cleanup completed after the lane's {LANE_DEADLINE}s deadline"
                row["reason"] = f"{row['reason']}; {late}" if row["reason"] else late
                stopped = f"the lane's {LANE_DEADLINE}s deadline passed during {case}"
            elif not clean:
                stopped = f"the cleanup of {case} is not established"
            elif case == REQUIRED_CASES[0] and not row["world_ready"]:
                # The first case is the lane's startup check: a world never ready, or whose startup gave no
                # answer, is every case's.
                stopped = (
                    f"the first case's world ({case}) was not ready; no other case ran"
                )
        write(evidence / "rows.json", rows)
    passed = [r["case"] for r in rows if r["status"] == "PASSED"]
    expected = [selected] if selected else REQUIRED_CASES
    verdict = "FAILED"
    if sorted(passed) == sorted(expected):
        verdict = "SELECTED-PASSED" if selected else "PASSED"
    write(
        evidence / "lane.json",
        {
            "verdict": verdict,
            "required": REQUIRED_CASES,
            **({"selected": selected} if selected else {}),
            "rows": rows,
            "pair": manifest(pair),
            "images": built,
        },
    )
    if selected:
        print(
            f"installed-journeys {verdict}: case {selected} alone; "
            f"{len(REQUIRED_CASES) - 1} required cases not selected"
        )
    else:
        print(
            f"installed-journeys {verdict}: {len(passed)}/{len(REQUIRED_CASES)} required cases passed"
        )
    return 1 if verdict == "FAILED" else 0


def main(argv: list[str], environ=os.environ, **seams) -> int:
    """PAIR_DIR OUT EVIDENCE. A lane that cannot start (an unknown case, a pair off its pins, a failed build) leaves a FAILED
    verdict with its reason in EVIDENCE."""
    if len(argv) != 3:
        raise SystemExit("usage: installed_lane.py PAIR_DIR OUT EVIDENCE")
    pair_dir, out, evidence = (Path(a).resolve() for a in argv)
    try:
        return lane(pair_dir, HERE.parents[1], out, evidence, environ=environ, **seams)
    except (
        SelectionRefused,
        PairRefused,
        installed_images.BuildFailed,
    ) as refused:
        evidence.mkdir(parents=True, exist_ok=True)
        write(
            evidence / "lane.json",
            {"verdict": "FAILED", "required": REQUIRED_CASES, "reason": str(refused)},
        )
        print(f"installed-journeys FAILED: {refused}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
