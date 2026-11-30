#!/usr/bin/env python3
"""User-path cases through the built aweb, run inside the lane's client container.

The stack runs this file in its `cli` container, on the stack's network, with
AWEB_BIN naming the head's own aweb build and USER_PATHS_SOURCE_SHA the source
it must have been built from. Each case is a named function in CASES. It runs
real aweb commands and checks their effect against the store or the registry,
not only the command's own output; it returns its evidence, or raises.

An aweb head that adds a provisioning or messaging command adds its case here,
and its name to REQUIRED_CASES in user_paths_result.py.
"""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys

AWEB = os.environ["AWEB_BIN"]
# Prepares a member's standing home on this stack until aweb can do it itself:
# a test tool only. Task aweb-aedb deletes it when aweb id create --local and
# aweb id team create land, and seat() then makes members through them.
SEAT = "/opt/user-paths/user-paths-seat"
SERVER_PYTHON = "/opt/candidate-browser/server/.venv/bin/python"
REGISTRY = "http://awid:8010"
# The server's public origin: a team server record may name it (see the stack).
SERVICE = "http://server.localhost:8000"
WORK = Path("/work")


def aweb(*args, timeout=60, cwd=None, env=None):
    return subprocess.run(
        [AWEB, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd,
        env=None if env is None else dict(os.environ, **env),
    )


def answer(result, command):
    if result.returncode != 0:
        raise AssertionError(f"{command} exited {result.returncode}: {result.stderr}")
    return json.loads(result.stdout)


def seat(name):
    """A member's standing home on this stack, made by the seat tool."""
    result = subprocess.run(
        [
            SEAT,
            "--home",
            str(WORK / "aweb" / name),
            "--zone",
            str(WORK / "dns/test.zone"),
            "--registry",
            REGISTRY,
            "--service",
            SERVICE,
            "--alias",
            name,
        ],
        capture_output=True,
        text=True,
        timeout=150,
    )
    return answer(result, "user-paths-seat")


def server_row(sql, *args):
    """One row read from the server's own database, as the store holds it."""
    result = subprocess.run(
        [
            SERVER_PYTHON,
            "-c",
            "import asyncio,json,sys,asyncpg\n"
            "async def main():\n"
            " c=await asyncpg.connect('postgresql://aweb:disposable@postgres:5432/aweb')\n"
            " row=await c.fetchrow(sys.argv[1],*sys.argv[2:])\n"
            " print(json.dumps(dict(row) if row else None,default=str))\n"
            " await c.close()\n"
            "asyncio.run(main())",
            sql,
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return answer(result, "server read-back")


def head_build():
    """The binary under test is the head's own build, not an installed client."""
    reported = answer(aweb("version", "--json"), "aweb version")
    if reported.get("commit") != os.environ["USER_PATHS_SOURCE_SHA"]:
        raise AssertionError(
            f"aweb under test was built from {reported.get('commit')!r}, "
            f"not the source {os.environ['USER_PATHS_SOURCE_SHA']!r}"
        )
    return reported


def workspace_connect_and_status():
    """A member connects its standing home and sees itself in its team's roster."""
    member = seat("member")
    home = ["--json", "--identity-home", member["home"]]
    connected = answer(
        aweb(
            *home,
            "workspace",
            "connect",
            "--service",
            SERVICE,
            "--team",
            member["team_id"],
        ),
        "aweb workspace connect",
    )
    if (connected["team_id"], connected["alias"]) != (
        member["team_id"],
        member["alias"],
    ):
        raise AssertionError(f"connect answered {connected}, not the member {member}")
    status = answer(aweb(*home, "workspace", "status"), "aweb workspace status")
    if status["selected_team"] != member["team_id"]:
        raise AssertionError(f"status selected {status['selected_team']!r}")
    if (status["workspace"]["alias"], status["workspace"]["workspace_id"]) != (
        member["alias"],
        connected["workspace_id"],
    ):
        raise AssertionError(
            f"status shows {status['workspace']}, not the connected workspace"
        )
    stored = server_row(
        "SELECT team_id, alias FROM aweb.workspaces "
        "WHERE workspace_id = $1::uuid AND deleted_at IS NULL",
        connected["workspace_id"],
    )
    if stored != {"team_id": member["team_id"], "alias": member["alias"]}:
        raise AssertionError(f"the server stores {stored} for the connected workspace")
    return dict(seat=member, connect=connected, status=status, stored=stored)


def init_unsupported_zero_effects():
    """The two specified unsupported admission forms refuse without state changes."""
    # These are independent real-store read-backs, including updates as well as
    # inserts. Only counts and fingerprints leave the store, never key material.
    tables = (
        "aweb.agents",
        "aweb.teams",
        "aweb.workspaces",
        "awid.dns_namespaces",
        "awid.id_identities",
        "awid.did_aw_mappings",
        "awid.public_addresses",
        "awid.team_certificates",
        "awid.teams",
    )

    def stored():
        fields = []
        for index, table in enumerate(tables):
            fields.append(
                f"(SELECT jsonb_build_object('rows', count(*), 'digest', "
                f"md5(COALESCE(string_agg(row_to_json(t)::text, '' "
                f"ORDER BY row_to_json(t)::text), ''))) FROM {table} t) AS s{index}"
            )
        return server_row("SELECT " + ", ".join(fields))

    def files(root):
        return {
            str(path.relative_to(root)): (
                path.stat().st_mode,
                path.read_bytes() if path.is_file() else None,
            )
            for path in root.rglob("*")
        }

    forms = (
        (
            "init_global_resident",
            ["init", "--global", "--name", "resident", "--json"],
            "This client cannot create a global resident from a setup key. "
            "Ask the organisation owner to prepare the resident identity or provide a standing invitation.",
        ),
        (
            "init_new_account",
            [
                "init",
                "--new-account",
                "--username",
                "fixture",
                "--name",
                "member",
                "--json",
            ],
            "This client cannot create a hosted account. "
            "Ask the organisation owner for a standing invitation.",
        ),
    )
    evidence = []
    for name, args, message in forms:
        for explicit in (False, True):
            with tempfile.TemporaryDirectory(
                prefix="init-refusal-", dir=WORK / "aweb"
            ) as directory:
                root = Path(directory)
                (root / "keep.txt").write_text("user content\n")
                env = dict(
                    HOME=str(root / "user"),
                    XDG_CONFIG_HOME=str(root / "config"),
                    XDG_STATE_HOME=str(root / "state"),
                    AWEB_STANDING_IDENTITY_HOME="",
                    AWEB_IDENTITY_HOME="",
                    AWID_REGISTRY_URL=REGISTRY,
                    AWEB_URL=SERVICE,
                )
                before_files, before_store = files(root), stored()
                selector = (
                    ["--identity-home", str(root / "fresh home")] if explicit else []
                )
                result = aweb(*selector, *args, cwd=root, env=env)
                expected = {
                    "error": {"code": "standing_owner_unavailable", "message": message}
                }
                if result.returncode != 2 or result.stderr.strip():
                    raise AssertionError(
                        f"{name} exit={result.returncode}, stderr={result.stderr!r}"
                    )
                reported = json.loads(result.stdout)
                if reported != expected:
                    raise AssertionError(
                        f"{name} answered {reported}, expected {expected}"
                    )
                if files(root) != before_files:
                    raise AssertionError(f"{name} changed local files")
                after_store = stored()
                if after_store != before_store:
                    raise AssertionError(f"{name} changed server or registry state")
                evidence.append(
                    dict(
                        scenario=name,
                        selector="explicit" if explicit else "default",
                        exit=result.returncode,
                        answer=reported,
                        files_unchanged=True,
                        stores_unchanged=True,
                    )
                )
    return dict(controls=evidence, checked_tables=tables)


CASES = {
    "aweb/version/head-build": head_build,
    "aweb/workspace/connect-and-status": workspace_connect_and_status,
    "aweb/init/unsupported-zero-effects": init_unsupported_zero_effects,
}


def main(output: Path) -> int:
    output.mkdir(parents=True, exist_ok=True)
    outcomes = []
    for name, case in CASES.items():
        try:
            outcomes.append(dict(case=name, status="PASSED", evidence=case()))
        except Exception as error:
            outcomes.append(dict(case=name, status="FAILED", error=repr(error)))
    (output / "results.json").write_text(
        json.dumps(dict(outcomes=outcomes), indent=2) + "\n"
    )
    return 0 if all(row["status"] == "PASSED" for row in outcomes) else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
