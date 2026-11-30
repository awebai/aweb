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
import re
import secrets
import subprocess
import tempfile
import sys
import time
import urllib.error
import urllib.request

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
    # No command reads the runner's input: a prompt sees no terminal.
    return subprocess.run(
        [AWEB, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        stdin=subprocess.DEVNULL,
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


def refusal(result, command):
    """A refused command's documented --json error, exit 2."""
    if result.returncode != 2:
        raise AssertionError(
            f"{command} exited {result.returncode}, not a refusal: {result.stdout}"
        )
    return json.loads(result.stdout)["error"]


def registry_get(path):
    """One record read from the stack's AWID, or None when it has none."""
    try:
        with urllib.request.urlopen(REGISTRY + path, timeout=30) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def home_files(home):
    """The files of a home, with their bytes, to compare before and after."""
    root = Path(home)
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def publish_txt(name, value):
    """Publish a TXT record in the stack's zone, as the seat tool does: the
    SOA serial advances and the record is appended; CoreDNS reloads it."""
    zone = WORK / "dns/test.zone"
    text = re.sub(
        r"\((\d+) 1 1 1 1\)",
        lambda match: f"({int(match.group(1)) + 1} 1 1 1 1)",
        zone.read_text(),
    )
    zone.write_text(text + f"{name}. 1 IN TXT {json.dumps(value)}\n")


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


def id_create_in_a_prepared_namespace():
    """An operator prepares a namespace controller in a fresh home, publishes
    the record it prints, and creates an addressed identity: the registry then
    holds the namespace under that controller and the address for that key."""
    domain = f"create-{secrets.token_hex(6)}.test"
    home = str(WORK / "aweb" / "creator")
    flags = ["--json", "--identity-home", home]
    prepared = answer(
        aweb(
            *flags,
            "id",
            "namespace",
            "prepare-controller",
            "--domain",
            domain,
            "--registry",
            REGISTRY,
        ),
        "aweb id namespace prepare-controller",
    )
    if prepared["status"] != "prepared" or prepared["registry_url"] != REGISTRY:
        raise AssertionError(f"prepare-controller answered {prepared}")
    publish_txt(prepared["dns_name"], prepared["dns_value"])
    # CoreDNS reloads the zone within a second. Until it serves the record,
    # create gives its documented refusal: exit 2, naming the record to
    # publish, with nothing written in the home or at the registry. Each
    # attempt is checked to be exactly that before the same command runs
    # again; any other failure fails the case.
    before = home_files(home)
    deadline = time.monotonic() + 30
    awaiting = 0
    while True:
        result = aweb(*flags, "id", "create", "--name", "alice", "--domain", domain)
        if result.returncode == 0:
            break
        refused = refusal(result, "aweb id create")
        if prepared["dns_value"] not in refused["message"]:
            raise AssertionError(
                f"id create failed, not awaiting the record: {refused}"
            )
        if home_files(home) != before:
            raise AssertionError("a create awaiting the record changed the home")
        if registry_get(f"/v1/namespaces/{domain}") is not None:
            raise AssertionError(
                "a create awaiting the record registered the namespace"
            )
        awaiting += 1
        if time.monotonic() > deadline:
            raise AssertionError(f"DNS never served the record: {refused}")
        time.sleep(0.5)
    created = answer(result, "aweb id create")
    if (
        created["status"] != "created"
        or created["address"] != f"{domain}/alice"
        or created["controller_did"] != prepared["controller_did"]
        or created["registry_url"] != REGISTRY
    ):
        raise AssertionError(f"id create answered {created}")
    namespace = registry_get(f"/v1/namespaces/{domain}")
    if namespace is None or namespace["controller_did"] != prepared["controller_did"]:
        raise AssertionError(f"the registry holds the namespace as {namespace}")
    address = registry_get(f"/v1/namespaces/{domain}/addresses/alice")
    if address is None or (address["did_aw"], address["current_did_key"]) != (
        created["did_aw"],
        created["did_key"],
    ):
        raise AssertionError(f"the registry holds the address as {address}")
    return dict(
        prepared=prepared,
        refusals_awaiting_the_record=awaiting,
        created=created,
        namespace=namespace,
        address=address,
    )


def id_create_refused_before_the_record():
    """Before the namespace's record names the controller, create refuses with
    the record to publish, and nothing changes: no file in the home and no
    namespace at the registry."""
    domain = f"unpublished-{secrets.token_hex(6)}.test"
    home = str(WORK / "aweb" / "unpublished")
    flags = ["--json", "--identity-home", home]
    prepared = answer(
        aweb(
            *flags,
            "id",
            "namespace",
            "prepare-controller",
            "--domain",
            domain,
            "--registry",
            REGISTRY,
        ),
        "aweb id namespace prepare-controller",
    )
    before = home_files(home)
    refused = refusal(
        aweb(*flags, "id", "create", "--name", "alice", "--domain", domain),
        "aweb id create",
    )
    if prepared["dns_value"] not in refused["message"]:
        raise AssertionError(f"the refusal does not give the record: {refused}")
    if home_files(home) != before:
        raise AssertionError("a refused create changed the home")
    namespace = registry_get(f"/v1/namespaces/{domain}")
    if namespace is not None:
        raise AssertionError(f"a refused create registered the namespace: {namespace}")
    return dict(prepared=prepared, refused=refused)


def id_create_local():
    """A seat's key-only identity: aweb id create --local writes aw's
    identity.yaml and signing.key under the standing marker, registers
    nothing, and a rerun returns the same identity."""
    home = str(WORK / "aweb" / "local-seat")
    flags = ["--json", "--identity-home", home]
    created = answer(aweb(*flags, "id", "create", "--local"), "aweb id create --local")
    if created["status"] != "created" or not created["did_key"].startswith("did:key:"):
        raise AssertionError(f"id create --local answered {created}")
    files = home_files(home)
    for name in ("standing-home.json", "identity.yaml", "signing.key"):
        if name not in files:
            raise AssertionError(f"the home lacks {name}: {sorted(files)}")
    if created["did_key"].encode() not in files["identity.yaml"]:
        raise AssertionError("identity.yaml does not name the created key")
    again = answer(
        aweb(*flags, "id", "create", "--local"), "aweb id create --local again"
    )
    if again["status"] != "already_exists" or again["did_key"] != created["did_key"]:
        raise AssertionError(f"the rerun answered {again}")
    return dict(created=created, again=again)


def id_create_no_address():
    """A machine's registered identity: aweb id create --no-address registers
    its own did:aw at the named registry, which then resolves it to the created
    key; a second create in the same home refuses with identity_exists, exit 1,
    and changes nothing."""
    home = str(WORK / "aweb" / "machine")
    flags = ["--json", "--identity-home", home]
    created = answer(
        aweb(*flags, "id", "create", "--no-address", "--registry", REGISTRY),
        "aweb id create --no-address",
    )
    if created["status"] != "created" or created["registry_url"] != REGISTRY:
        raise AssertionError(f"id create --no-address answered {created}")
    key = registry_get(f"/v1/did/{created['did_aw']}/key")
    if key is None or key.get("current_did_key") != created["did_key"]:
        raise AssertionError(f"the registry resolves {created['did_aw']} as {key}")
    before = home_files(home)
    result = aweb(*flags, "id", "create", "--no-address", "--registry", REGISTRY)
    if (
        result.returncode != 1
        or json.loads(result.stdout)["error"]["code"] != "identity_exists"
    ):
        raise AssertionError(
            f"a second create exited {result.returncode}: {result.stdout}"
        )
    if home_files(home) != before:
        raise AssertionError("a refused create changed the home")
    return dict(created=created, key=key)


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


def connected(name):
    """A member's standing home on this stack, connected to the service."""
    member = seat(name)
    answer(
        aweb(
            "--json",
            "--identity-home",
            member["home"],
            "workspace",
            "connect",
            "--service",
            SERVICE,
            "--team",
            member["team_id"],
        ),
        "aweb workspace connect",
    )
    return member


def key_command(member, *args):
    return aweb(
        "--json",
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
        "id",
        "encryption-key",
        *args,
    )


def published_keys(member):
    """The member's encryption keys as the service stores them, newest first."""
    return server_row(
        "SELECT count(*) AS keys, "
        "(array_agg(encryption_key_id ORDER BY assertion_created_at DESC))[1] AS key_id, "
        "(array_agg(encryption_public_key ORDER BY assertion_created_at DESC))[1] AS public_key, "
        "(array_agg(previous_encryption_key_id ORDER BY assertion_created_at DESC))[1] AS previous "
        "FROM aweb.agent_encryption_keys "
        "WHERE identity_did = $1 AND team_id = $2 AND revoked_at IS NULL",
        member["did"],
        member["team_id"],
    )


def home_files(member):
    """Every file under the member's home with its size and modification time."""
    root = Path(member["home"])
    return {
        str(path.relative_to(root)): (path.stat().st_size, path.stat().st_mtime_ns)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def encryption_key_setup():
    """setup creates the member's key and publishes it to the service; a repeat
    publishes the same key. Before it, show refuses a home with no keyring."""
    member = connected("keyholder")
    before = home_files(member)
    refused = key_command(member, "show")
    if (
        refused.returncode != 2
        or "no local E2E encryption key state" not in refused.stdout
    ):
        raise AssertionError(
            f"show with no keyring: {refused.returncode} {refused.stdout}"
        )
    if home_files(member) != before:
        raise AssertionError("show with no keyring changed the home")

    created = answer(key_command(member, "setup"), "aweb id encryption-key setup")
    if created["status"] != "created" or "aweb-service" not in created["published"]:
        raise AssertionError(f"setup answered {created}")
    if "awid: local identity has no did:aw" not in created.get("publish_skipped", []):
        raise AssertionError(
            f"setup did not report the local identity's skipped registry: {created}"
        )
    stored = published_keys(member)
    if (stored["key_id"], stored["public_key"]) != (
        created["key_id"],
        created["public_key"],
    ):
        raise AssertionError(
            f"the service stores {stored}, not the created key {created}"
        )
    mode = os.stat(created["private_key_path"]).st_mode & 0o777
    if mode != 0o600:
        raise AssertionError(f"the private key file has mode {oct(mode)}")

    again = answer(key_command(member, "setup"), "aweb id encryption-key setup, again")
    if again["status"] != "published" or again["key_id"] != created["key_id"]:
        raise AssertionError(f"a repeated setup answered {again}")
    if published_keys(member)["key_id"] != created["key_id"]:
        raise AssertionError("a repeated setup changed the service's key")
    return dict(
        seat=member, created=created, again=again, stored=stored, mode=oct(mode)
    )


def encryption_key_rotate():
    """rotate makes a new key active and publishes it, naming the old one as its
    predecessor, and keeps the old key's file."""
    member = connected("rotator")
    first = answer(key_command(member, "setup"), "aweb id encryption-key setup")
    rotated = answer(key_command(member, "rotate"), "aweb id encryption-key rotate")
    if rotated["status"] != "rotated" or rotated["key_id"] == first["key_id"]:
        raise AssertionError(f"rotate answered {rotated} after {first}")
    stored = published_keys(member)
    if (stored["key_id"], stored["public_key"], stored["previous"]) != (
        rotated["key_id"],
        rotated["public_key"],
        first["key_id"],
    ):
        raise AssertionError(f"the service stores {stored} after the rotation")
    if not Path(first["private_key_path"]).is_file():
        raise AssertionError("rotate did not keep the old key's file")
    return dict(seat=member, first=first, rotated=rotated, stored=stored)


def encryption_key_show():
    """show reports the key setup made, from the home alone: it changes neither
    the home nor the service's keys."""
    member = connected("inspector")
    created = answer(key_command(member, "setup"), "aweb id encryption-key setup")
    files, stored = home_files(member), published_keys(member)
    shown = answer(key_command(member, "show"), "aweb id encryption-key show")
    for field in (
        "key_id",
        "public_key",
        "private_key_path",
        "state_path",
        "assertion_path",
    ):
        if shown[field] != created[field]:
            raise AssertionError(
                f"show's {field} is {shown[field]!r}, setup's {created[field]!r}"
            )
    if shown["status"] != "present":
        raise AssertionError(f"show answered {shown}")
    if home_files(member) != files or published_keys(member) != stored:
        raise AssertionError("show changed the home or the service's keys")
    return dict(seat=member, shown=shown)


CASES = {
    "aweb/version/head-build": head_build,
    "aweb/workspace/connect-and-status": workspace_connect_and_status,
    "aweb/id-create/in-a-prepared-namespace": id_create_in_a_prepared_namespace,
    "aweb/id-create/refused-before-the-record": id_create_refused_before_the_record,
    "aweb/id-create/local": id_create_local,
    "aweb/id-create/no-address": id_create_no_address,
    "aweb/init/unsupported-zero-effects": init_unsupported_zero_effects,
    "aweb/encryption-key/setup": encryption_key_setup,
    "aweb/encryption-key/rotate": encryption_key_rotate,
    "aweb/encryption-key/show": encryption_key_show,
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
