#!/usr/bin/env python3
"""The manual case ox: your own servers, with a colleague whose ID is at aweb.ai's live registry. Never a gate lane.

    own_servers_colleague.py up PAIR_DIR OUT
    own_servers_colleague.py down OUT

`up` admits the pair exactly as the installed lane does (stage_installed_pair.admitted_pair: the four
AWEB_GATE_PAIR_* pins; check_source: built from this checkout's source), builds the lane's images from this checkout
(installed_images.build_all), and claims the ox world (installed_world.claim, shaped by founder_journey.CASES["ox"]).
It writes OUT/ox-owner.json naming the claimed project before anything starts, then starts the world: the founder's
own registry and server with member standing on, and a DNS that forwards every name it does not serve. It runs the
journey's founder half (founder_journey.py, case ox), then the forwarding checks from inside the world's CLI
container (forwarding_checks: the live names resolve to public addresses and their TLS verifies with the
container's trust; the world's own server still resolves privately and verifies with the world's CA), kept in
OUT/cases/ox/forwarding-check.json. Only when every check passes does it print OUT/cases/ox/manual.json, which names
the founder's and the colleague's terminals. Nothing is taken down: the colleague's home and key live in that world
until the proof is closed. The steps after that are typed by hand (own_servers_colleague.md). On any failure after
the claim, the world stays as it is and `up` prints the one command that takes it down.

`down` takes down only the world `up` claimed in OUT: OUT/ox-owner.json and OUT/cases/ox/state.json must name the
same project, and that state must be a forwarding world. It runs installed_world.down (the Compose project and the
case's containers, read back), then removes OUT/cases/ox and the owner record. Run it only when the proof is closed.

`up` refuses an OUT that exists.
"""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import shlex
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
OWNER = "ox-owner.json"
# The founder half: one founding's calls and the key holder's start.
FOUNDER_TIMEOUT = 1800
CHECK_TIMEOUT = 30
# Names the colleague's sign-in and the server's reads reach: the hosted service and its registry.
LIVE_HOSTS = ("dashboard.aweb.ai", "api.awdid.org")


class CheckFailed(Exception):
    """A step before the hand-off did not hold."""


def owner_path(out: Path) -> Path:
    return out / OWNER


def down_command(out: Path) -> str:
    return shlex.join([sys.executable, str(Path(__file__).resolve()), "down", str(out)])


def addresses(cli: str, host: str, run) -> list[str]:
    """HOST's IPv4 addresses as the CLI container resolves it: through the world's DNS."""
    result = run(
        ["docker", "exec", cli, "getent", "ahostsv4", host],
        capture_output=True,
        text=True,
        timeout=CHECK_TIMEOUT,
    )
    if result.returncode:
        raise CheckFailed(
            f"{host} does not resolve in the world (getent exit {result.returncode})"
        )
    found = sorted(
        {line.split()[0] for line in result.stdout.splitlines() if line.split()}
    )
    if not found:
        raise CheckFailed(f"{host} resolves to no address in the world")
    return found


# The world's CA as the CLI container holds it (founder_journey Journey.network).
WORLD_CA = "/b7/ca.pem"


def tls_verified(
    cli: str, host: str, address: str, run, world_ca: bool = False
) -> None:
    """A TLS handshake from the CLI container with ADDRESS, one HOST was just checked to resolve to, naming HOST
    for SNI and verified for HOST's name. The chain is verified against the roots the container's environment
    names (SSL_CERT_FILE and SSL_CERT_DIR, the two Go's roots read on Linux), or with WORLD_CA against the world's
    CA alone."""
    roots = f" -CAfile {WORLD_CA} -no-CApath -no-CAstore" if world_ca else ""
    result = run(
        [
            *("docker", "exec", cli, "sh", "-c"),
            f"openssl s_client -connect {address}:443 -servername {host} -verify_hostname {host}{roots} "
            "-verify_return_error -brief </dev/null",
        ],
        capture_output=True,
        text=True,
        timeout=CHECK_TIMEOUT,
    )
    if (
        result.returncode
        or "Verification: OK" not in f"{result.stdout}\n{result.stderr}"
    ):
        raise CheckFailed(
            f"{host}: TLS did not verify in the world (openssl exit {result.returncode})"
        )


def forwarding_checks(state: dict, run) -> dict:
    """The live names resolve publicly through the world's DNS and verify, for their names, with the container's
    trust; the world's own server resolves to exactly the world's front and verifies, for its name, with the world's
    CA alone. Each handshake dials an address just resolved. Only addresses and outcomes are kept."""
    cli = f"{state['project']}-cli"
    record = {}
    for host in LIVE_HOSTS:
        found = addresses(cli, host, run)
        private = [a for a in found if not ipaddress.ip_address(a).is_global]
        if private:
            raise CheckFailed(
                f"{host} resolves to non-public addresses in the world: {private}"
            )
        tls_verified(cli, host, found[0], run)
        record[host] = {
            "addresses": found,
            "dialled": found[0],
            "public": True,
            "tls": "verified",
        }
    own = state["server"]["host"]
    found = addresses(cli, own, run)
    if found != [installed_world.FRONT_IP]:
        raise CheckFailed(
            f"the world's own {own} resolves to {found}, not its front {installed_world.FRONT_IP}"
        )
    tls_verified(cli, own, found[0], run, world_ca=True)
    record[own] = {
        "addresses": found,
        "dialled": found[0],
        "public": False,
        "tls": "verified by the world CA",
    }
    return record


def handoff_text(work: Path) -> str:
    """WORK/manual.json, the founder half's hand-off, read and checked: the ox case's, naming both terminals and
    what removal needs."""
    try:
        text = (work / "manual.json").read_text(encoding="utf-8")
        handoff = json.loads(text)
    except (OSError, ValueError) as error:
        raise CheckFailed(f"no readable hand-off: {type(error).__name__}: {error}")
    needed = (
        "team",
        "team_name",
        "namespace",
        "founder_id",
        "founder_home",
        "founder_terminal",
        "colleague_terminal",
    )
    if (
        not isinstance(handoff, dict)
        or handoff.get("case") != CASE
        or any(not handoff.get(k) for k in needed)
    ):
        raise CheckFailed(
            f"the hand-off is not the ox case's: it must name {', '.join(needed)}"
        )
    return text


def founder_half(work: Path, pair: dict, built: dict, environ, run) -> None:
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
        raise CheckFailed(
            f"the founder half failed at step {verdict.get('step')}: {verdict.get('reason')}"
        )


def up(
    pair_dir: Path,
    out: Path,
    environ=os.environ,
    run=subprocess.run,
    build=installed_images.build_all,
    world=installed_world,
) -> int:
    if out.exists():
        raise SystemExit(f"{out} exists: the manual case starts in a fresh OUT")
    pair = admitted_pair(pair_dir, environ)
    check_source(pair, REPO)
    out.mkdir(parents=True)
    built = build(REPO, out / "images", run=run, clock=time, environ=environ)
    work = out / "cases" / CASE
    awid = built["images"]["awid"]["image_id"]
    state = world.claim(work, awid, awid, **installed_lane.world_shape(CASE, built))
    owner_path(out).write_text(
        json.dumps(
            {"case": CASE, "project": state["project"], "work": str(work)}, indent=2
        )
        + "\n",
        encoding="utf-8",
    )
    try:
        state = world.start(work, state, run=run)
        founder_half(work, pair, built, environ, run)
        checks = forwarding_checks(state, run)
        (work / "forwarding-check.json").write_text(
            json.dumps(checks, indent=2) + "\n", encoding="utf-8"
        )
        handoff = handoff_text(work)
    except BaseException as error:
        print(
            f"ox did not reach the hand-off: {type(error).__name__}: {error}\n"
            f"The world {state['project']} is left as it is; take it down with:\n  {down_command(out)}",
            file=sys.stderr,
        )
        if isinstance(error, Exception):
            return 1
        raise
    print(handoff, end="")
    return 0


def down(out: Path, run=subprocess.run, world=installed_world) -> int:
    work = out / "cases" / CASE
    try:
        owner = json.loads(owner_path(out).read_text(encoding="utf-8"))
        state = json.loads((work / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SystemExit(
            f"{out} holds no ox world claimed by `up`: {type(error).__name__}: {error}"
        )
    if (
        owner.get("project") != state.get("project")
        or Path(owner.get("work", "")) != work
    ):
        raise SystemExit(
            f"{out}: the owner record names {owner.get('project')}, the state {state.get('project')}"
        )
    if state.get("forward_dns") is not True:
        raise SystemExit(
            f"{out}: {state.get('project')} is not the ox case's forwarding world"
        )
    errors = world.down(work, state, run=run)
    if not errors:
        shutil.rmtree(work)
        owner_path(out).unlink()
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
