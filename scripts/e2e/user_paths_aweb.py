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

import base64
import contextlib
import functools
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shlex
import subprocess
import tempfile
import threading
import time
import sys
import urllib.error
import urllib.request
import uuid

AWEB = os.environ["AWEB_BIN"]
SERVER_PYTHON = "/opt/candidate-browser/server/.venv/bin/python"
REGISTRY = "http://awid:8010"
# The server's public origin, which a team registration signs: a team server
# record may name it (see the stack). The API is mounted at /api under it, and
# SERVICE, that mounted base, is where `aweb id team register` reaches it,
# what a team server record names and what members connect to.
SERVICE_ORIGIN = "http://server.localhost:8000"
SERVICE = SERVICE_ORIGIN + "/api"
WORK = Path("/work")
# The stack's registry is private and served over http on an isolated host, so
# a command that reads another namespace carries the environment aw's
# user-path actors carry (main's scripts/e2e/user_paths.py, Lane.environment):
# a reader checks another namespace at the registry DNS names, which a client
# trusts as AWID_REGISTRY_URL and reaches over http only in isolated
# development (cli/go/aweb/awid/registry_pin.go).
ACROSS_NAMESPACES = dict(
    AWID_REGISTRY_URL=REGISTRY,
    APP_ENV="development",
    AWEB_FEDERATION_TEST="1",
)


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
    # With --json a refusal is the error envelope on stdout.
    if result.returncode != 0:
        raise AssertionError(
            f"{command} exited {result.returncode}: {result.stdout}{result.stderr}"
        )
    return json.loads(result.stdout)


def seat(name, teammates=()):
    """A member's standing home on this stack, made through the built aweb,
    with any teammates admitted to the same team, each with its own home.

    A team owner's home prepares a namespace's controller, whose _awid record
    the stack's zone then publishes, creates team crew, registers it with the
    service at its origin and publishes the mounted base as the team's
    server. Each member creates its own local did:key, asks the namespace
    root for its certificate against the root's agent invitation and imports
    the response, which pins its registry; the team key's owner then admits
    that exact key, and the member fetches its team certificate."""
    team = team_owned(name)
    members = []
    for alias in (name, *teammates):
        home = str(WORK / "aweb" / (name if alias == name else f"{name}-{alias}"))
        member = joining(team, home, alias)
        admitted(team, member)
        members.append(dict(home=home, alias=alias, did=member["did"]))
    member, others = members[0], members[1:]
    return dict(
        member,
        domain=team["domain"],
        team_id=team["team_id"],
        service=SERVICE,
        registry=REGISTRY,
        teammates=others,
    )


def team_owned(name):
    """Team crew in a fresh namespace, made by an owner home that prepares
    the namespace's controller, whose _awid record the stack's zone then
    publishes, creates the team, registers it with the service at its origin
    and publishes the mounted base as the team's server. The owner's home
    holds the team key. -> owner (its flags), root (its namespace-root
    flags), domain and team_id."""
    domain = f"seat-{secrets.token_hex(6)}.test"
    owner = ["--json", "--identity-home", str(WORK / "aweb" / f"{name}-team-owner")]
    root = [*owner, "id", "child", "--as-root", "--domain", domain]
    team_id = team_created(owner, domain)["team_id"]
    serve_team(owner, team_id, domain)
    return dict(owner=owner, root=root, domain=domain, team_id=team_id)


def joining(team, home, alias, *, before_import=None):
    """A key that may join team: a local did:key created in home, chained to
    the namespace root against the root's agent invitation, whose response
    the member imports, which pins its registry. It is not yet a member.
    before_import may exercise the outstanding request before its normal import.
    -> home, alias, did and flags."""
    domain, root = team["domain"], team["root"]
    flags = ["--json", "--identity-home", home]
    did = answer(aweb(*flags, "id", "create", "--local"), "aweb id create --local")[
        "did_key"
    ]
    invitation = answer(
        aweb(*root, "invite", "--kind", "agent", "--recipient", alias),
        "aweb id child --as-root invite",
    )
    request, response = f"{home}.request.json", f"{home}.response.json"
    answer(
        aweb(
            *flags,
            "id",
            "parent",
            "request",
            "--invitation-id",
            invitation["invitation_id"],
            "--root-parent",
            "--domain",
            domain,
            "--out",
            request,
        ),
        "aweb id parent request --root-parent",
    )
    received = answer(
        aweb(*root, "receive", request), "aweb id child --as-root receive"
    )
    if received["id"] != did:
        raise AssertionError(f"the root received {received}, not {did}'s request")
    approved = aweb(*root, "approve", received["request_id"], "--out", response)
    if approved.returncode != 0:
        raise AssertionError(
            f"aweb id child --as-root approve exited {approved.returncode}: {approved.stderr}"
        )
    if before_import is not None:
        before_import(
            dict(home=home, alias=alias, did=did, flags=flags), request, response
        )
    imported = answer(
        aweb(
            *flags,
            "id",
            "parent",
            "import",
            response,
            "--domain",
            domain,
            "--registry",
            REGISTRY,
        ),
        "aweb id parent import",
    )
    if imported["id"] != did or imported["registration"] != "":
        raise AssertionError(f"import answered {imported}, not {did}'s local chain")
    return dict(home=home, alias=alias, did=did, flags=flags)


def admitted(team, member):
    """member admitted to team as seat() admits it: the team key's owner adds
    its exact key with add-member, and the member fetches its certificate."""
    owner, team_id = team["owner"], team["team_id"]
    home, alias, did = member["home"], member["alias"], member["did"]
    added = answer(add_member(owner, team, member), "aweb id team add-member")
    fetched = answer(
        fetch_cert(member, team, added["certificate_id"]), "aweb id team fetch-cert"
    )
    if (fetched["status"], fetched["team_id"], fetched["alias"]) != (
        "installed",
        team_id,
        alias,
    ):
        raise AssertionError(f"fetch-cert answered {fetched}")
    identity = (Path(home) / "identity.yaml").read_text()
    if did not in identity or "did:aw:" in identity:
        raise AssertionError(f"{alias}'s identity is not its local did:key: {identity}")
    return added


def add_member(flags, team, member):
    """aweb id team add-member run in the home flags select, admitting
    member's exact key to team crew as a local member, at the stack's
    registry."""
    return aweb(
        *flags,
        "id",
        "team",
        "add-member",
        "--team",
        "crew",
        "--namespace",
        team["domain"],
        "--did",
        member["did"],
        "--name",
        member["alias"],
        "--local",
        "--registry",
        REGISTRY,
    )


def remove_member(flags, team, certificate_id):
    """aweb id team remove-member run in the home flags select, for a
    certificate of team crew. The controller's home is no member and holds no
    identity, so it records no registry for the team: it names the stack's, as
    add_member does."""
    return aweb(
        *flags,
        "id",
        "team",
        "remove-member",
        "--team",
        "crew",
        "--namespace",
        team["domain"],
        "--cert-id",
        certificate_id,
        "--registry",
        REGISTRY,
    )


def fetch_cert(member, team, certificate_id, *more):
    """aweb id team fetch-cert run in member's home for a certificate of team
    crew."""
    return aweb(
        *member["flags"],
        "id",
        "team",
        "fetch-cert",
        "--namespace",
        team["domain"],
        "--team",
        "crew",
        "--cert-id",
        certificate_id,
        *more,
    )


def serve_team(owner, team_id, domain):
    """Team crew registered with the service at its origin by the owner's
    home, and its server record published naming the mounted base."""
    answer(
        aweb(
            *owner,
            "id",
            "team",
            "register",
            "--service",
            SERVICE,
            "--team",
            team_id,
        ),
        "aweb id team register",
    )
    answer(
        aweb(
            *owner,
            "id",
            "team",
            "set-server",
            "--team",
            "crew",
            "--namespace",
            domain,
            "--url",
            SERVICE,
        ),
        "aweb id team set-server",
    )


def team_created(flags, domain):
    """Team crew created in domain by the home flags name, whose namespace
    controller that home prepares. Until DNS serves the published record,
    team create refuses with the record to publish; any other failure fails
    the case."""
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
    publish_txt(prepared["dns_name"], prepared["dns_value"])
    return once_served(
        flags,
        ["id", "team", "create", "--name", "crew", "--namespace", domain],
        prepared["dns_value"],
    )


def once_served(flags, command, record):
    """The command's answer once DNS serves the namespace's published record.
    Until then the command refuses naming the record; any other failure fails
    the case."""
    name = "aweb " + " ".join(command[:3])
    deadline = time.monotonic() + 30
    while True:
        result = aweb(*flags, *command)
        if result.returncode == 0:
            return answer(result, name)
        refused = refusal(result, name)
        if record not in refused["message"]:
            raise AssertionError(f"{name} failed, not awaiting the record: {refused}")
        if time.monotonic() > deadline:
            raise AssertionError(f"DNS never served the record: {refused}")
        time.sleep(0.5)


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


def registry_refused(refused, status, text):
    """Whether a refusal envelope is the registry's own refusal: http_error at
    status, whose message ends with the registry's text. The client reduces a
    registry's string detail to its text before the envelope is built, so the
    envelope's detail field stays empty and the text is in message only
    (cli/go/aweb/awid/registry_resolver.go readBodyString)."""
    return (
        refused.get("code") == "http_error"
        and refused.get("http_status") == status
        and refused.get("message", "").endswith(f"registry http {status}: {text}")
    )


def registry_get(path):
    """One record read from the stack's AWID, or None when it has none."""
    try:
        with urllib.request.urlopen(REGISTRY + path, timeout=30) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def home_bytes(home):
    """The files of a home, with their bytes, to compare before and after."""
    root = Path(home)
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def publish_txt(name, value):
    """Publish a TXT record in the stack's zone: the SOA serial advances and
    the record replaces any the name held, as an operator's DNS holds one
    _awid record a name; CoreDNS reloads it. Two records at one name would be
    refused by a reader that sees both (aweb: multiple awid TXT records)."""
    zone = WORK / "dns/test.zone"
    text = re.sub(
        r"\((\d+) 1 1 1 1\)",
        lambda match: f"({int(match.group(1)) + 1} 1 1 1 1)",
        zone.read_text(),
    )
    kept = "".join(
        line
        for line in text.splitlines(keepends=True)
        if not line.startswith(f"{name}. ")
    )
    zone.write_text(kept + f"{name}. 1 IN TXT {json.dumps(value)}\n")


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
            "team",
            "connect",
            "--service",
            SERVICE,
            "--team",
            member["team_id"],
        ),
        "aweb team connect",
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
    before = home_bytes(home)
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
        if home_bytes(home) != before:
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
    before = home_bytes(home)
    refused = refusal(
        aweb(*flags, "id", "create", "--name", "alice", "--domain", domain),
        "aweb id create",
    )
    if prepared["dns_value"] not in refused["message"]:
        raise AssertionError(f"the refusal does not give the record: {refused}")
    if home_bytes(home) != before:
        raise AssertionError("a refused create changed the home")
    namespace = registry_get(f"/v1/namespaces/{domain}")
    if namespace is not None:
        raise AssertionError(f"a refused create registered the namespace: {namespace}")
    return dict(prepared=prepared, refused=refused)


def id_team_create_in_a_prepared_namespace():
    """The namespace controller's home creates a team: the registry then pins
    the team to the key saved in that home, under that controller's act, and
    the same command again answers the same team with the same key."""
    domain = f"team-{secrets.token_hex(6)}.test"
    home = str(WORK / "aweb" / "team-controller")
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
    publish_txt(prepared["dns_name"], prepared["dns_value"])
    # As for id create: until DNS serves the record, team create refuses with
    # the record to publish and changes nothing; each attempt is checked.
    before = home_bytes(home)
    deadline = time.monotonic() + 30
    awaiting = 0
    command = ["id", "team", "create", "--name", "crew", "--namespace", domain]
    while True:
        result = aweb(*flags, *command)
        if result.returncode == 0:
            break
        refused = refusal(result, "aweb id team create")
        if prepared["dns_value"] not in refused["message"]:
            raise AssertionError(
                f"id team create failed, not awaiting the record: {refused}"
            )
        if home_bytes(home) != before:
            raise AssertionError("a team create awaiting the record changed the home")
        if registry_get(f"/v1/namespaces/{domain}") is not None:
            raise AssertionError(
                "a team create awaiting the record registered the namespace"
            )
        awaiting += 1
        if time.monotonic() > deadline:
            raise AssertionError(f"DNS never served the record: {refused}")
        time.sleep(0.5)
    created = answer(result, "aweb id team create")
    key_path = Path(home) / "team-keys" / domain / "crew.key"
    if created != {
        "status": "created",
        "team_id": f"crew:{domain}",
        "team_did_key": created.get("team_did_key"),
        "team_key_path": str(key_path),
        "registry_url": REGISTRY,
    } or not str(created.get("team_did_key", "")).startswith("did:key:"):
        raise AssertionError(f"id team create answered {created}")
    if not key_path.is_file() or key_path.stat().st_mode & 0o777 != 0o600:
        raise AssertionError(f"the team key file is {key_path}: not a 0600 file")
    act = registry_get(f"/v1/namespaces/{domain}/teams/crew/key-act")
    if act is None or (act["team_did_key"], act["signer_did_key"]) != (
        created["team_did_key"],
        prepared["controller_did"],
    ):
        raise AssertionError(f"the registry's team key act is {act}")
    key_bytes = key_path.read_bytes()
    again = answer(aweb(*flags, *command), "aweb id team create (again)")
    if again != created or key_path.read_bytes() != key_bytes:
        raise AssertionError(f"the same create again answered {again}")
    return dict(
        prepared=prepared,
        refusals_awaiting_the_record=awaiting,
        created=created,
        key_act=act,
        again=again,
    )


def id_team_register_and_set_server():
    """The team controller's home registers its team with the service at the
    service's origin and publishes the team's server record naming the
    mounted base: the service stores the team under the key the registry
    pins, and show-server reads the same base back, verified."""
    domain = f"service-{secrets.token_hex(6)}.test"
    flags = ["--json", "--identity-home", str(WORK / "aweb" / "service-controller")]
    created = team_created(flags, domain)
    team_id = created["team_id"]
    registered = answer(
        aweb(
            *flags,
            "id",
            "team",
            "register",
            "--service",
            SERVICE,
            "--team",
            team_id,
        ),
        "aweb id team register",
    )
    if (
        registered["status"],
        registered["awid_team_id"],
        registered["service_url"],
        registered["controller_did"],
    ) != ("created", team_id, SERVICE_ORIGIN, created["team_did_key"]):
        raise AssertionError(f"id team register answered {registered}")
    # The service names the base it answers at, its mount included.
    if SERVICE not in json.dumps(registered.get("next_steps")):
        raise AssertionError(
            f"the service's next steps do not name {SERVICE}: {registered}"
        )
    stored = server_row(
        "SELECT team_id, team_did_key FROM aweb.teams WHERE team_id = $1",
        team_id,
    )
    if stored != {"team_id": team_id, "team_did_key": created["team_did_key"]}:
        raise AssertionError(f"the server stores the team as {stored}")
    published = answer(
        aweb(
            *flags,
            "id",
            "team",
            "set-server",
            "--team",
            "crew",
            "--namespace",
            domain,
            "--url",
            SERVICE,
        ),
        "aweb id team set-server",
    )
    if (
        published["status"],
        published["team_id"],
        published["server_url"],
        published["team_did_key"],
        published["registry_url"],
    ) != ("published", team_id, SERVICE, created["team_did_key"], REGISTRY):
        raise AssertionError(f"id team set-server answered {published}")
    shown = answer(
        aweb(
            *flags, "id", "team", "show-server", "--team", "crew", "--namespace", domain
        ),
        "aweb id team show-server",
    )
    if shown != dict(published, status="verified"):
        raise AssertionError(f"show-server answered {shown}, not {published}")
    return dict(
        created=created,
        registered=registered,
        stored=stored,
        published=published,
        shown=shown,
    )


def id_team_create_refused_without_the_controller():
    """A home that holds no controller for the namespace refuses
    controller_key_missing, and nothing changes: no file in the home and no
    namespace at the registry."""
    domain = f"uncontrolled-{secrets.token_hex(6)}.test"
    home = str(WORK / "aweb" / "other-controller")
    flags = ["--json", "--identity-home", home]
    answer(
        aweb(
            *flags,
            "id",
            "namespace",
            "prepare-controller",
            "--domain",
            f"other-{domain}",
            "--registry",
            REGISTRY,
        ),
        "aweb id namespace prepare-controller",
    )
    before = home_bytes(home)
    refused = refusal(
        aweb(*flags, "id", "team", "create", "--name", "crew", "--namespace", domain),
        "aweb id team create",
    )
    if refused["code"] != "controller_key_missing":
        raise AssertionError(f"the refusal is not controller_key_missing: {refused}")
    if home_bytes(home) != before:
        raise AssertionError("a refused team create changed the home")
    namespace = registry_get(f"/v1/namespaces/{domain}")
    if namespace is not None:
        raise AssertionError(
            f"a refused team create registered the namespace: {namespace}"
        )
    return dict(refused=refused)


def registered(team, did):
    """The registry's own store rows for team crew's certificates naming did,
    oldest first, and the team's current key, read in one statement. Each
    row's certificate is the signed document the registry holds, decoded."""
    row = server_row(
        "SELECT t.team_did_key, COALESCE(("
        "SELECT jsonb_agg(jsonb_build_object("
        "'certificate_id', tc.certificate_id, 'alias', tc.alias, "
        "'identity_scope', tc.identity_scope, "
        "'revoked', tc.revoked_at IS NOT NULL, 'certificate', tc.certificate) "
        "ORDER BY tc.issued_at, tc.certificate_id) "
        "FROM awid.team_certificates tc "
        "WHERE tc.team_uuid = t.team_uuid AND tc.member_did_key = $2), "
        "'[]'::jsonb) AS certificates "
        "FROM awid.teams t "
        "WHERE t.domain = $1 AND t.name = 'crew' AND t.deleted_at IS NULL",
        team["domain"],
        did,
    )
    if row is None:
        raise AssertionError(f"the registry holds no team crew in {team['domain']}")
    rows = json.loads(row["certificates"])
    for each in rows:
        each["certificate"] = json.loads(base64.b64decode(each["certificate"]))
    return row["team_did_key"], rows


def installed(member):
    """The one team certificate member's home holds, and its teams.yaml."""
    home = Path(member["home"])
    files = [path for path in (home / "team-certs").iterdir() if path.is_file()]
    if len(files) != 1:
        raise AssertionError(f"{home} holds team certificates {files}, not one")
    return json.loads(files[0].read_text()), (home / "teams.yaml").read_text()


def held_as_registered(member, team, rows, certificate_id):
    """member's home holds exactly the certificate the registry stores as
    certificate_id, and records its membership of team at the registry."""
    held, teams = installed(member)
    stored = [
        row["certificate"] for row in rows if row["certificate_id"] == certificate_id
    ]
    if [held] != stored:
        raise AssertionError(f"{member['alias']} holds {held}, the registry {stored}")
    if team["team_id"] not in teams or REGISTRY not in teams:
        raise AssertionError(
            f"{member['alias']}'s teams.yaml records no {team['team_id']} at {REGISTRY}: {teams}"
        )
    return held


def id_team_add_member():
    """The team key's owner admits a joining key with add-member: the
    registry stores exactly that certificate, active, signed by the team's
    current key and naming the key, its alias and the local scope, and
    add-member writes nothing in the owner's or the member's home. Two
    neighbours store nothing and change no home: the member's own home, which
    holds no team key, is refused before any request, and a home holding
    another key where crew's team key belongs is refused by the registry,
    403, only the team controller."""
    team = team_owned("admit")
    member = joining(team, str(WORK / "aweb" / "admit-ada"), "ada")
    owner_home = team["owner"][2]
    crossed = str(WORK / "aweb" / "admit-crossed")
    answer(
        aweb("--json", "--identity-home", crossed, "id", "create", "--local"),
        "aweb id create --local",
    )
    keys = Path(crossed) / "team-keys" / team["domain"]
    keys.mkdir(parents=True)
    for directory in (keys.parent, keys):
        directory.chmod(0o700)
    (keys / "crew.key").write_bytes((Path(crossed) / "signing.key").read_bytes())
    (keys / "crew.key").chmod(0o600)
    homes = (owner_home, member["home"], crossed)
    before = [home_bytes(home) for home in homes]

    absent = refusal(
        add_member(member["flags"], team, member), "add-member with no team key"
    )
    if "team controller key" not in absent["message"]:
        raise AssertionError(f"add-member with no team key refused otherwise: {absent}")
    other = refusal(
        add_member(["--json", "--identity-home", crossed], team, member),
        "add-member with another key",
    )
    if not registry_refused(
        other, 403, "Only the team controller can perform this action"
    ):
        raise AssertionError(f"the registry did not refuse another key: {other}")
    if registered(team, member["did"])[1]:
        raise AssertionError("a refused add-member left a certificate at the registry")
    if [home_bytes(home) for home in homes] != before:
        raise AssertionError("a refused add-member changed a home")

    added = answer(add_member(team["owner"], team, member), "aweb id team add-member")
    if (added["status"], added["team_id"], added["member"]) != (
        "added",
        team["team_id"],
        member["did"],
    ):
        raise AssertionError(f"add-member answered {added}")
    key, rows = registered(team, member["did"])
    if [
        (row["certificate_id"], row["alias"], row["identity_scope"], row["revoked"])
        for row in rows
    ] != [(added["certificate_id"], "ada", "local", False)]:
        raise AssertionError(f"the registry stores {rows} for {member['did']}")
    issued = rows[0]["certificate"]
    if (issued["team_id"], issued["team_did_key"], issued["member_did_key"]) != (
        team["team_id"],
        key,
        member["did"],
    ):
        raise AssertionError(f"the stored certificate is {issued}")
    status = registry_get(
        f"/v1/namespaces/{team['domain']}/teams/crew/certificates/{added['certificate_id']}/status"
    )
    if (status["status"], status["team_did_key"]) != ("active", key):
        raise AssertionError(f"the registry's status is {status}")
    if [home_bytes(home) for home in homes] != before:
        raise AssertionError("add-member changed a home")
    return dict(
        certificate_id=added["certificate_id"],
        team_did_key=key,
        refused=dict(no_team_key=absent["message"], another_key=other),
    )


def reissued(team, member, certificate_id):
    """member's certificate_id ended and another issued in its place, by the
    team's owner. The registry keeps one standing certificate for each member:
    it refuses a second one and says which one stands, and the client has no
    way to name that one as replaced. So the owner removes the member and adds
    them again. -> the new certificate's ID and the refusal."""
    refused = refusal(
        add_member(team["owner"], team, member), "add-member of a standing member"
    )
    if (
        refused["code"],
        refused.get("http_status"),
        refused.get("reason"),
        refused.get("detail"),
    ) != (
        "http_error",
        409,
        "member_has_certificate",
        f"This member already stands in the team as {member['alias']}, with"
        f" certificate {certificate_id}. To issue again, name that certificate"
        " in replaces",
    ):
        raise AssertionError(f"add-member of a standing member answered {refused}")
    rows = [
        (row["certificate_id"], row["revoked"])
        for row in registered(team, member["did"])[1]
    ]
    if rows != [(certificate_id, False)]:
        raise AssertionError(f"a refused add-member left {rows} at the registry")
    removed = answer(
        remove_member(team["owner"], team, certificate_id),
        "aweb id team remove-member",
    )
    if (removed["status"], removed["certificate_id"]) != ("revoked", certificate_id):
        raise AssertionError(f"remove-member answered {removed}")
    added = answer(
        add_member(team["owner"], team, member), "aweb id team add-member again"
    )
    return added["certificate_id"], refused


def id_team_fetch_cert():
    """A member fetches its own certificate with fetch-cert: the home then
    holds exactly the certificate the registry stores and records the
    membership at its pinned registry, and a rerun is already_installed with
    the home unchanged. Neighbours, each with the home unchanged: another
    member's key fetching it is refused by the registry, 403, and a reissued
    certificate for the member is certificate_conflict without --force; with
    --force it replaces the one held."""
    team = team_owned("fetch")
    ada = joining(team, str(WORK / "aweb" / "fetch-ada"), "ada")
    bob = joining(team, str(WORK / "aweb" / "fetch-bob"), "bob")
    first = answer(add_member(team["owner"], team, ada), "aweb id team add-member")[
        "certificate_id"
    ]

    unchanged = home_bytes(bob["home"])
    crossed = refusal(
        fetch_cert(bob, team, first), "fetch-cert of another member's certificate"
    )
    if not registry_refused(crossed, 403, "Certificate is not readable by this DID"):
        raise AssertionError(
            f"another member's fetch was not refused by the registry: {crossed}"
        )
    if home_bytes(bob["home"]) != unchanged:
        raise AssertionError("a refused fetch-cert changed the home")

    fetched = answer(fetch_cert(ada, team, first), "aweb id team fetch-cert")
    if (
        fetched["status"],
        fetched["team_id"],
        fetched["alias"],
        fetched["certificate_id"],
    ) != (
        "installed",
        team["team_id"],
        "ada",
        first,
    ):
        raise AssertionError(f"fetch-cert answered {fetched}")
    held_as_registered(ada, team, registered(team, ada["did"])[1], first)
    unchanged = home_bytes(ada["home"])
    again = answer(fetch_cert(ada, team, first), "aweb id team fetch-cert again")
    if again["status"] != "already_installed" or home_bytes(ada["home"]) != unchanged:
        raise AssertionError(f"a rerun answered {again} or changed the home")

    second, standing = reissued(team, ada, first)
    conflict = refusal(
        fetch_cert(ada, team, second), "fetch-cert of a reissued certificate"
    )
    if (
        conflict["code"] != "certificate_conflict"
        or home_bytes(ada["home"]) != unchanged
    ):
        raise AssertionError(
            f"a reissued certificate answered {conflict} or changed the home"
        )
    forced = answer(
        fetch_cert(ada, team, second, "--force"), "aweb id team fetch-cert --force"
    )
    if (forced["status"], forced["certificate_id"]) != ("installed", second):
        raise AssertionError(f"fetch-cert --force answered {forced}")
    held_as_registered(ada, team, registered(team, ada["did"])[1], second)
    return dict(
        certificate_ids=[first, second],
        refused=dict(
            another_member=crossed, standing=standing, reissued=conflict["code"]
        ),
    )


def id_team_install_cert():
    """A member installs the certificate the registry issued for its key
    with install-cert: the home then holds exactly that certificate and
    records the membership at its pinned registry, and a rerun is
    already_installed with the home unchanged. Neighbours, each refused with
    its code and the home unchanged: the same file in another member's home
    is member_mismatch, and a reissued certificate for the member is
    certificate_conflict, since install-cert never replaces one."""
    team = team_owned("install")
    ada = joining(team, str(WORK / "aweb" / "install-ada"), "ada")
    bob = joining(team, str(WORK / "aweb" / "install-bob"), "bob")

    def issued_file(certificate_id):
        """The certificate the registry holds as certificate_id, as a file."""
        rows = registered(team, ada["did"])[1]
        [document] = [
            row["certificate"]
            for row in rows
            if row["certificate_id"] == certificate_id
        ]
        path = WORK / "aweb" / f"install-{certificate_id}.json"
        path.write_text(json.dumps(document))
        return path

    def install(member, path):
        return aweb(
            *member["flags"], "id", "team", "install-cert", "--certificate", str(path)
        )

    first = answer(add_member(team["owner"], team, ada), "aweb id team add-member")[
        "certificate_id"
    ]
    path = issued_file(first)

    unchanged = home_bytes(bob["home"])
    mismatch = refusal(
        install(bob, path), "install-cert of another member's certificate"
    )
    if mismatch["code"] != "member_mismatch" or home_bytes(bob["home"]) != unchanged:
        raise AssertionError(
            f"another member's install answered {mismatch} or changed the home"
        )

    out = answer(install(ada, path), "aweb id team install-cert")
    if (
        out["status"],
        out["team_id"],
        out["alias"],
        out["certificate_id"],
        out["did_key"],
    ) != (
        "installed",
        team["team_id"],
        "ada",
        first,
        ada["did"],
    ):
        raise AssertionError(f"install-cert answered {out}")
    held_as_registered(ada, team, registered(team, ada["did"])[1], first)
    unchanged = home_bytes(ada["home"])
    again = answer(install(ada, path), "aweb id team install-cert again")
    if again["status"] != "already_installed" or home_bytes(ada["home"]) != unchanged:
        raise AssertionError(f"a rerun answered {again} or changed the home")

    second, standing = reissued(team, ada, first)
    conflict = refusal(
        install(ada, issued_file(second)), "install-cert of a reissued certificate"
    )
    if (
        conflict["code"] != "certificate_conflict"
        or home_bytes(ada["home"]) != unchanged
    ):
        raise AssertionError(
            f"a reissued certificate answered {conflict} or changed the home"
        )
    return dict(
        certificate_id=first,
        refused=dict(
            another_member=mismatch["code"],
            standing=standing,
            reissued=conflict["code"],
        ),
    )


def id_exchange_cross_issuer_admission():
    """A root-A local agent joins team B with its original key and chain.

    Identity issuance and membership have different owners. This is a
    fixture-controlled agent path, not attended person enrollment, invitation
    acceptance, customer delegation or federation between services.
    """
    issuer = team_owned("exchange-issuer")
    team = team_owned("exchange-team")
    other = joining(issuer, str(WORK / "aweb/exchange-other"), "exchange-other")

    def substitute_request_id(path, request_id):
        # Preserve canonical signed-response bytes; only the unsigned response
        # request id changes. Default json.dumps whitespace is noncanonical.
        raw = Path(path).read_bytes()
        original = json.loads(raw)["request_id"].encode()
        if raw.count(original) != 1:
            raise AssertionError("response request id does not occur exactly once")
        return raw.replace(original, request_id.encode(), 1)

    fresh_refusals = []

    def refuse_other_key(member, request, response):
        request_id = json.loads(Path(request).read_bytes())["request"]["request_id"]
        record = json.loads(
            (Path(member["home"]) / "requests" / f"{request_id}.json").read_bytes()
        )
        if record["state"] != "outstanding" or record.get("response"):
            raise AssertionError(
                "the key-binding control is not an outstanding request"
            )
        # Both actual signed leaves came from A. Only the recipient key/id
        # differs; the valid exact response is imported by joining afterwards.
        good = json.loads(Path(response).read_bytes())["chain"]["certificates"][0][
            "certificate"
        ]
        decoy = json.loads(Path(f"{other['home']}.response.json").read_bytes())[
            "chain"
        ]["certificates"][0]["certificate"]
        if (
            any(
                good[field] != decoy[field]
                for field in ("issuer_key", "domain", "parent", "kind")
            )
            or good["id"] == decoy["id"]
        ):
            raise AssertionError(
                "the fresh control does not isolate the recipient binding"
            )
        bad = Path(f"{member['home']}.outstanding-crossed.json")
        bad.write_bytes(
            substitute_request_id(f"{other['home']}.response.json", request_id)
        )
        homes = [issuer["owner"][2], team["owner"][2], member["home"], other["home"]]
        before = ([home_bytes(path) for path in homes], store_digests())
        refused = refusal(
            aweb(
                *member["flags"],
                "id",
                "parent",
                "import",
                str(bad),
                "--domain",
                issuer["domain"],
                "--registry",
                REGISTRY,
            ),
            "import a same-issuer response for another key on an outstanding request",
        )
        if (refused["code"], refused["message"]) != (
            "error",
            "request_binding_mismatch",
        ):
            raise AssertionError(f"fresh key binding refused otherwise: {refused}")
        if ([home_bytes(path) for path in homes], store_digests()) != before:
            raise AssertionError(
                "the fresh key-binding refusal changed a home or store"
            )
        fresh_refusals.append(
            dict(request_id=request_id, state=record["state"], error=refused)
        )

    member = joining(
        issuer,
        str(WORK / "aweb/exchange-agent"),
        "exchange-agent",
        before_import=refuse_other_key,
    )
    if len(fresh_refusals) != 1:
        raise AssertionError("the fresh key-binding control did not run once")
    home = Path(member["home"])
    request = Path(f"{home}.request.json")
    response = Path(f"{home}.response.json")
    issued = json.loads(response.read_text())
    chain = json.loads((home / "id-chain.json").read_text())
    if chain != issued["chain"] or len(chain["certificates"]) != 1:
        raise AssertionError("the installed chain differs from the exact issued leaf")
    leaf = chain["certificates"][0]["certificate"]
    namespace = registry_get(f"/v1/namespaces/{issuer['domain']}")
    controller = namespace["controller_did"]
    if (
        leaf["id"],
        leaf["domain"],
        leaf["parent"],
        leaf["kind"],
        leaf["issuer_key"],
    ) != (
        member["did"],
        issuer["domain"],
        {"kind": "namespace", "id": issuer["domain"]},
        "agent",
        controller,
    ):
        raise AssertionError(f"the issued leaf has another binding: {leaf}")
    if registered(issuer, member["did"])[1] or registered(team, member["did"])[1]:
        raise AssertionError("identity issuance conferred team membership")

    # Retained result: root approval returns the same signed response, and
    # reimport of that exact response changes no home or registry/server row.
    homes = [issuer["owner"][2], team["owner"][2], member["home"], other["home"]]
    before = ([home_bytes(path) for path in homes], store_digests())
    replay = Path(f"{home}.replay.json")
    approved = aweb(
        *issuer["root"], "approve", issued["request_id"], "--out", str(replay)
    )
    if approved.returncode != 0 or replay.read_bytes() != response.read_bytes():
        raise AssertionError(
            "approval retry did not return the exact retained response"
        )
    imported = answer(
        aweb(
            *member["flags"],
            "id",
            "parent",
            "import",
            str(response),
            "--domain",
            issuer["domain"],
            "--registry",
            REGISTRY,
        ),
        "reimport the retained response",
    )
    if (imported["id"], imported["request_id"], imported["registration"]) != (
        member["did"],
        issued["request_id"],
        "",
    ):
        raise AssertionError(f"reimport selected another attempt: {imported}")
    if ([home_bytes(path) for path in homes], store_digests()) != before:
        raise AssertionError("retained-result retry changed a home or store")

    refused_issuer = refusal(
        aweb(*team["root"], "receive", str(request)),
        "receive A's request in B's controller home",
    )
    if (refused_issuer["code"], refused_issuer["message"]) != (
        "error",
        "request_binding_mismatch",
    ):
        raise AssertionError(f"crossed issuer refused otherwise: {refused_issuer}")
    if ([home_bytes(path) for path in homes], store_digests()) != before:
        raise AssertionError("crossed issuer changed a home or store")

    # Once imported, the exact retained response-byte comparison refuses
    # any other response. This is distinct from the outstanding-key control.
    crossed_file = Path(f"{home}.crossed.json")
    crossed_file.write_bytes(
        substitute_request_id(f"{other['home']}.response.json", issued["request_id"])
    )
    refused_import = refusal(
        aweb(
            *member["flags"],
            "id",
            "parent",
            "import",
            str(crossed_file),
            "--domain",
            issuer["domain"],
            "--registry",
            REGISTRY,
        ),
        "replace an already imported response",
    )
    if (refused_import["code"], refused_import["message"]) != (
        "error",
        "request_binding_mismatch",
    ):
        raise AssertionError(
            f"response substitution refused otherwise: {refused_import}"
        )
    if ([home_bytes(path) for path in homes], store_digests()) != before:
        raise AssertionError("a refused response substitution changed a home or store")

    added = admitted(team, member)
    team_key, rows = registered(team, member["did"])
    if len(rows) != 1 or rows[0]["revoked"] or rows[0]["identity_scope"] != "local":
        raise AssertionError(f"the registry holds unexpected membership: {rows}")
    cert = held_as_registered(member, team, rows, added["certificate_id"])
    if (cert["team_id"], cert["team_did_key"], cert["member_did_key"]) != (
        team["team_id"],
        team_key,
        member["did"],
    ) or len({controller, team_key, member["did"], other["did"]}) != 4:
        raise AssertionError(
            "identity issuer, team authority and recipient keys were conflated"
        )
    if json.loads((home / "id-chain.json").read_text()) != chain:
        raise AssertionError("admission replaced the identity's original chain")
    if registered(issuer, member["did"])[1]:
        raise AssertionError("joining B also admitted the agent to issuer A's team")
    status = registry_get(
        f"/v1/namespaces/{team['domain']}/teams/crew/certificates/{added['certificate_id']}/status"
    )
    if (status["status"], status["team_did_key"]) != ("active", team_key):
        raise AssertionError(
            f"membership is not current under the team's key: {status}"
        )

    # An independent SDK verifier checks the signed artifacts, not the CLI's
    # claim of success. Current namespace and team keys above come from the
    # real registry. This is signature/binding proof, not a person-kind claim.
    verified = subprocess.run(
        [
            SERVER_PYTHON,
            "-c",
            "import json,sys\n"
            "from pathlib import Path\n"
            "from awid.id_certificate_request import parse_id_certificate_response\n"
            "from awid.id_certificates import verify_id_certificate,IDCertificateError\n"
            "from awid.team_certificate import verify_team_certificate_signature\n"
            "x=json.load(sys.stdin)\n"
            "r=parse_id_certificate_response(Path(x['response']).read_bytes(),request=Path(x['request']).read_bytes())\n"
            "verify_id_certificate(r['chain']['certificates'][0],issuer_key=x['controller'])\n"
            "verify_team_certificate_signature(x['certificate'],x['team_key'])\n"
            "try: verify_id_certificate(r['chain']['certificates'][0],issuer_key=x['team_key'])\n"
            "except IDCertificateError: pass\n"
            "else: raise AssertionError('a team key passed as identity issuer')\n"
            "print(json.dumps({'signatures_verified':True,'wrong_issuer_refused':True}))",
        ],
        input=json.dumps(
            dict(
                request=str(request),
                response=str(response),
                controller=controller,
                certificate=cert,
                team_key=team_key,
            )
        ),
        capture_output=True,
        text=True,
        timeout=30,
    )
    verification = answer(verified, "independent SDK artifact verification")

    before = ([home_bytes(path) for path in homes], store_digests())
    refused_team = refusal(
        fetch_cert(member, issuer, added["certificate_id"]),
        "fetch B's certificate from issuer A's team",
    )
    if not registry_refused(refused_team, 404, "Certificate not found"):
        raise AssertionError(f"crossed team fetch refused otherwise: {refused_team}")
    if ([home_bytes(path) for path in homes], store_digests()) != before:
        raise AssertionError("crossed team fetch changed a home or store")
    connected = answer(
        aweb(
            *member["flags"],
            "team",
            "connect",
            "--service",
            SERVICE,
            "--team",
            team["team_id"],
        ),
        "connect cross-issuer member",
    )
    stored = server_row(
        "SELECT w.team_id, w.alias, a.did_key FROM aweb.workspaces w "
        "JOIN aweb.agents a ON a.agent_id = w.agent_id "
        "WHERE w.workspace_id = $1::uuid AND w.deleted_at IS NULL",
        connected["workspace_id"],
    )
    if stored != {
        "team_id": team["team_id"],
        "alias": member["alias"],
        "did_key": member["did"],
    }:
        raise AssertionError(f"the server connected another member: {stored}")
    return dict(
        pairing="self-hosted",
        identity_issuer=issuer["domain"],
        team_id=team["team_id"],
        subject_key=member["did"],
        controller=controller,
        team_key=team_key,
        request_id=issued["request_id"],
        certificate_id=added["certificate_id"],
        status=status,
        verification=verification,
        outstanding_key_refusal=fresh_refusals[0],
        refused_issuer=refused_issuer,
        refused_import=refused_import,
        refused_team=refused_team,
        stored=stored,
    )


def roster(team):
    """The registry's own store rows for team crew's active certificates, as
    (certificate_id, alias, member_did_key, identity_scope), sorted."""
    row = server_row(
        "SELECT COALESCE(jsonb_agg(jsonb_build_array("
        "tc.certificate_id, tc.alias, tc.member_did_key, tc.identity_scope)), "
        "'[]'::jsonb) AS certificates "
        "FROM awid.team_certificates tc "
        "JOIN awid.teams t ON t.team_uuid = tc.team_uuid "
        "WHERE t.domain = $1 AND t.name = 'crew' AND t.deleted_at IS NULL "
        "AND tc.revoked_at IS NULL",
        team["domain"],
    )
    return sorted(tuple(each) for each in json.loads(row["certificates"]))


def id_team_list():
    """A member lists its recorded memberships with id team list: one
    membership of its team, active, at its registry, naming the certificate
    its home holds, with no service until the home connects; after
    team connect it names the service and the workspace the server
    stores. A chained key that was never admitted has no memberships to
    list: refused, with its home unchanged."""
    team = team_owned("lister")
    ada = joining(team, str(WORK / "aweb" / "lister-ada"), "ada")
    bob = joining(team, str(WORK / "aweb" / "lister-bob"), "bob")
    admitted(team, ada)
    held, _ = installed(ada)

    def membership(aweb_url, workspace_id):
        return dict(
            active_team=team["team_id"],
            memberships=[
                dict(
                    team_id=team["team_id"],
                    alias="ada",
                    identity_scope="local",
                    issued_at=held["issued_at"],
                    active=True,
                    registry_url=REGISTRY,
                    aweb_url=aweb_url,
                    certificate_id=held["certificate_id"],
                    workspace_id=workspace_id,
                )
            ],
        )

    listed = answer(aweb(*ada["flags"], "id", "team", "list"), "aweb id team list")
    if listed != membership("", ""):
        raise AssertionError(f"id team list answered {listed} before connect")
    connect(ada["home"], team["team_id"])
    stored = server_row(
        "SELECT workspace_id::text AS workspace_id FROM aweb.workspaces "
        "WHERE team_id = $1 AND alias = 'ada' AND deleted_at IS NULL",
        team["team_id"],
    )
    if stored is None:
        raise AssertionError("the server stores no workspace for ada")
    connected = answer(aweb(*ada["flags"], "id", "team", "list"), "aweb id team list")
    if connected != membership(SERVICE, stored["workspace_id"]):
        raise AssertionError(f"id team list answered {connected} after connect")

    unchanged = home_bytes(bob["home"])
    refused = refusal(
        aweb(*bob["flags"], "id", "team", "list"), "id team list unadmitted"
    )
    if (
        "join a team first" not in refused["message"]
        or home_bytes(bob["home"]) != unchanged
    ):
        raise AssertionError(f"an unadmitted home answered {refused} or changed")
    return dict(
        before_connect=listed, after_connect=connected, refused=refused["message"]
    )


def id_team_members():
    """A member reads its team's roster with id team members, by --team-id
    and by its active team: exactly the active certificates the registry
    stores for the team. The team is private, so a chained key that was never
    admitted is refused by the registry, naming the team private, even when
    it names the registry; its home is unchanged."""
    team = team_owned("roster")
    ada = joining(team, str(WORK / "aweb" / "roster-ada"), "ada")
    bob = joining(team, str(WORK / "aweb" / "roster-bob"), "bob")
    carol = joining(team, str(WORK / "aweb" / "roster-carol"), "carol")
    admitted(team, ada)
    admitted(team, bob)
    stored = roster(team)
    if sorted(entry[1] for entry in stored) != ["ada", "bob"]:
        raise AssertionError(f"the registry stores roster {stored}")

    def listed(members):
        if members["team_id"] != team["team_id"] or any(
            member["team_id"] != team["team_id"] for member in members["members"]
        ):
            raise AssertionError(f"id team members answered another team: {members}")
        return sorted(
            (m["certificate_id"], m["alias"], m["member_did_key"], m["identity_scope"])
            for m in members["members"]
        )

    named = answer(
        aweb(*ada["flags"], "id", "team", "members", "--team-id", team["team_id"]),
        "aweb id team members --team-id",
    )
    active = answer(
        aweb(*bob["flags"], "id", "team", "members"), "aweb id team members"
    )
    if listed(named) != stored or listed(active) != stored:
        raise AssertionError(
            f"members answered {named} and {active}, the registry {stored}"
        )

    unchanged = home_bytes(carol["home"])
    refused = refusal(
        aweb(
            *carol["flags"],
            "id",
            "team",
            "members",
            "--team-id",
            team["team_id"],
            "--registry",
            REGISTRY,
        ),
        "id team members by a non-member",
    )
    if "is private" not in refused["message"] or home_bytes(carol["home"]) != unchanged:
        raise AssertionError(f"a non-member answered {refused} or changed")
    return dict(roster=stored, refused=refused["message"])


def who():
    """A seat verifies its own identity with aweb who: its installed chain,
    one agent leaf the namespace root signed, verifies against the namespace
    evidence its pinned registry serves, with no human above it. Admission to
    a team changes nothing in the answer. A seat with no installed chain is
    answered offline as unknown, and a --registry other than the home's pin is
    refused; neither changes a home."""
    team = team_owned("who")
    seat = joining(team, str(WORK / "aweb" / "who-ada"), "ada")
    chain = json.loads((Path(seat["home"]) / "id-chain.json").read_text())
    leaf = chain["certificates"][-1]["certificate"]
    controller = registry_get(f"/v1/namespaces/{team['domain']}")["controller_did"]
    if (len(chain["certificates"]), leaf["id"], leaf["kind"], leaf["issuer_key"]) != (
        1,
        seat["did"],
        "agent",
        controller,
    ):
        raise AssertionError(f"the seat's chain is not its root-signed leaf: {chain}")
    verified = dict(
        id=seat["did"],
        domain=team["domain"],
        outcome="no_human",
        human_id=None,
        identity_valid=True,
        kind="agent",
        reason="verified",
        chain=[dict(id=seat["did"], kind="agent")],
    )
    unchanged = home_bytes(seat["home"])
    joined = answer(aweb(*seat["flags"], "who"), "aweb who")
    if joined != verified or home_bytes(seat["home"]) != unchanged:
        raise AssertionError(
            f"who answered {joined}, not {verified}, or changed the home"
        )
    admitted(team, seat)
    member = answer(aweb(*seat["flags"], "who"), "aweb who after admission")
    if member != verified:
        raise AssertionError(f"admission changed who's answer: {member}")

    unchanged = home_bytes(seat["home"])
    crossed = refusal(
        aweb(*seat["flags"], "who", "--registry", "http://registry.invalid:8010"),
        "aweb who --registry another registry",
    )
    if (
        "is not this home's pinned registry" not in crossed["message"]
        or home_bytes(seat["home"]) != unchanged
    ):
        raise AssertionError(f"another registry answered {crossed} or changed the home")

    bare = ["--json", "--identity-home", str(WORK / "aweb" / "who-bare")]
    did = answer(aweb(*bare, "id", "create", "--local"), "aweb id create --local")[
        "did_key"
    ]
    unchanged = home_bytes(bare[2])
    offline = answer(aweb(*bare, "who"), "aweb who without a chain")
    if (
        offline
        != dict(
            id=did,
            domain="",
            outcome="unknown",
            human_id=None,
            identity_valid=None,
            kind=None,
            reason="legacy_no_chain",
        )
        or home_bytes(bare[2]) != unchanged
    ):
        raise AssertionError(f"a chainless seat answered {offline} or changed")
    return dict(verified=member, chainless=offline, refused=crossed["message"])


def workspace_status_roster():
    """A member's workspace status shows its team's connected workspaces as a
    bounded display roster: at a page that holds them all, every other
    connected member, exactly the workspaces the server stores for the team,
    and no admitted member that never connected, since the roster shows
    workspaces, not membership; at a smaller page, no more than the page and
    team_has_more set, so a truncated roster says so. A member home that never
    connected has no service binding to read a roster with: refused, home
    unchanged."""
    team = team_owned("roster-view")
    members = {}
    for alias in ("ada", "bob", "carol", "dan"):
        members[alias] = joining(
            team, str(WORK / "aweb" / f"roster-view-{alias}"), alias
        )
        admitted(team, members[alias])
    connected = {
        alias: connect(members[alias]["home"], team["team_id"])
        for alias in ("ada", "bob", "carol")
    }
    # The server's own rows: each workspace's alias, id and member key.
    stored = server_row(
        "SELECT COALESCE(jsonb_object_agg(w.alias, jsonb_build_array("
        "w.workspace_id::text, a.did_key)), '{}'::jsonb) AS workspaces "
        "FROM aweb.workspaces w JOIN aweb.agents a ON a.agent_id = w.agent_id "
        "WHERE w.team_id = $1 AND w.deleted_at IS NULL",
        team["team_id"],
    )
    stored = {
        alias: tuple(row) for alias, row in json.loads(stored["workspaces"]).items()
    }
    expected = {
        alias: (connected[alias]["workspace_id"], members[alias]["did"])
        for alias in ("ada", "bob", "carol")
    }
    if stored != expected:
        raise AssertionError(f"the server stores {stored}, connect answered {expected}")
    ada = members["ada"]

    def status(limit):
        shown = answer(
            aweb(*ada["flags"], "workspace", "status", "--limit", str(limit)),
            f"aweb workspace status --limit {limit}",
        )
        if (
            shown["selected_team"],
            shown["workspace"]["alias"],
            shown["workspace"]["workspace_id"],
            shown["team_limit"],
        ) != (team["team_id"], "ada", stored["ada"][0], limit):
            raise AssertionError(f"status --limit {limit} answered {shown}")
        return shown, sorted(
            (each["alias"], each["workspace_id"]) for each in shown["team"]
        )

    others = sorted((alias, stored[alias][0]) for alias in ("bob", "carol"))
    whole, listed = status(10)
    if listed != others or whole["team_has_more"]:
        raise AssertionError(f"the whole roster is {listed}, not {others}: {whole}")
    page, listed = status(1)
    if not page["team_has_more"] or len(listed) > 1 or not set(listed) <= set(others):
        raise AssertionError(f"a one-entry roster page answered {page}")

    unchanged = home_bytes(members["dan"]["home"])
    refused = refusal(
        aweb(*members["dan"]["flags"], "workspace", "status"),
        "workspace status from a member that never connected",
    )
    if (
        "service binding" not in refused["message"]
        or home_bytes(members["dan"]["home"]) != unchanged
    ):
        raise AssertionError(f"an unconnected member answered {refused} or changed")
    return dict(whole=whole, page=page, refused=refused["message"])


def id_team_remove_member():
    """The team controller revokes one member's exact certificate with
    `aweb id team remove-member`, the controller and the members each in
    their own home, no key copied. The registry, read independently, holds
    the certificate active before and revoked after, and its neighbour
    active throughout; a repeat answers already_revoked. A home holding
    another team's key is refused, and nothing changes. The revoked member's
    own home then meets the revocation: install-cert of its exact
    certificate file, already_installed before, is certificate_revoked
    after, and fetch-cert of it is the registry's 409, each leaving the home
    and the stores as they were just before it."""
    team = team_owned("remove")
    domain = team["domain"]
    ada = joining(team, str(WORK / "aweb" / "remove-ada"), "ada")
    bob = joining(team, str(WORK / "aweb" / "remove-bob"), "bob")
    target = admitted(team, ada)["certificate_id"]
    neighbour = admitted(team, bob)["certificate_id"]

    def status(certificate_id):
        return registry_get(
            f"/v1/namespaces/{domain}/teams/crew/certificates/{certificate_id}/status"
        )["status"]

    def statuses():
        return status(target), status(neighbour)

    if statuses() != ("active", "active"):
        raise AssertionError(f"before removal the registry holds {statuses()}")
    # The exact certificate file ada's home holds, kept outside the home.
    (held,) = [
        path for path in (Path(ada["home"]) / "team-certs").iterdir() if path.is_file()
    ]
    retained = Path(f"{ada['home']}.certificate.json")
    retained.write_bytes(held.read_bytes())

    def install():
        return aweb(
            *ada["flags"], "id", "team", "install-cert", "--certificate", str(retained)
        )

    before = answer(install(), "install-cert of the held certificate")
    if (before["status"], before["certificate_id"]) != ("already_installed", target):
        raise AssertionError(f"install-cert before removal answered {before}")

    def remove(flags):
        return remove_member(flags, team, target)

    other = team_owned("remove-other")
    other_home = other["owner"][2]
    snapshot = (home_bytes(other_home), store_digests())
    crossed = refusal(remove(other["owner"]), "remove-member with another team's key")
    if "team controller key" not in crossed["message"]:
        raise AssertionError(
            f"remove-member with another team's key answered {crossed}"
        )
    if (home_bytes(other_home), store_digests()) != snapshot or statuses() != (
        "active",
        "active",
    ):
        raise AssertionError("a refused remove-member changed a home or a store")

    owner_home = team["owner"][2]
    owner_before = home_bytes(owner_home)
    removed = answer(remove(team["owner"]), "aweb id team remove-member")
    if removed != dict(
        status="revoked", team_id=team["team_id"], certificate_id=target
    ):
        raise AssertionError(f"remove-member answered {removed}")
    if statuses() != ("revoked", "active"):
        raise AssertionError(f"after removal the registry holds {statuses()}")
    again = answer(remove(team["owner"]), "aweb id team remove-member again")
    if again["status"] != "already_revoked" or statuses() != ("revoked", "active"):
        raise AssertionError(f"remove-member again answered {again}, {statuses()}")
    if home_bytes(owner_home) != owner_before:
        raise AssertionError("remove-member wrote to the controller's home")

    snapshot = (home_bytes(ada["home"]), store_digests())
    fetched = refusal(
        fetch_cert(ada, team, target), "fetch-cert of a revoked certificate"
    )
    if not registry_refused(fetched, 409, "Certificate has been revoked"):
        raise AssertionError(f"fetch-cert of a revoked certificate answered {fetched}")
    if (home_bytes(ada["home"]), store_digests()) != snapshot:
        raise AssertionError("a refused fetch-cert changed the home or a store")

    snapshot = (home_bytes(ada["home"]), store_digests())
    refused = refusal(install(), "install-cert of a revoked certificate")
    if refused["code"] != "certificate_revoked":
        raise AssertionError(
            f"install-cert of a revoked certificate answered {refused}"
        )
    if (home_bytes(ada["home"]), store_digests()) != snapshot:
        raise AssertionError("a refused install-cert changed the home or a store")
    return dict(
        removed=removed,
        again=again["status"],
        crossed=crossed["message"],
        fetch=fetched,
        install=refused,
        statuses=dict(target=status(target), neighbour=status(neighbour)),
    )


def id_create_local():
    """A seat's key-only identity: aweb id create --local writes aw's
    identity.yaml and signing.key under the standing marker, registers
    nothing, and a rerun returns the same identity."""
    home = str(WORK / "aweb" / "local-seat")
    flags = ["--json", "--identity-home", home]
    created = answer(aweb(*flags, "id", "create", "--local"), "aweb id create --local")
    if created["status"] != "created" or not created["did_key"].startswith("did:key:"):
        raise AssertionError(f"id create --local answered {created}")
    files = home_bytes(home)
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
    before = home_bytes(home)
    result = aweb(*flags, "id", "create", "--no-address", "--registry", REGISTRY)
    if (
        result.returncode != 1
        or json.loads(result.stdout)["error"]["code"] != "identity_exists"
    ):
        raise AssertionError(
            f"a second create exited {result.returncode}: {result.stdout}"
        )
    if home_bytes(home) != before:
        raise AssertionError("a refused create changed the home")
    return dict(created=created, key=key)


# The server and registry tables a refused command must leave as they were.
STORE_TABLES = (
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


def store_digests(tables=STORE_TABLES):
    """Each of tables as its row count and digest: independent real-store
    read-backs that see updates as well as inserts. Only counts and
    fingerprints leave the store, never key material."""
    fields = []
    for index, table in enumerate(tables):
        fields.append(
            f"(SELECT jsonb_build_object('rows', count(*), 'digest', "
            f"md5(COALESCE(string_agg(row_to_json(t)::text, '' "
            f"ORDER BY row_to_json(t)::text), ''))) FROM {table} t) AS s{index}"
        )
    return server_row("SELECT " + ", ".join(fields))


def standing_cached(member):
    """The member's home with its member-standing statement cached. A home's
    first authenticated request caches the registry's statement in its
    membership record (cmd/aweb/member_standing.go, StoreMemberStanding),
    valid for 30 minutes and renewed with under a minute left: credential
    upkeep, not a read's effect. A case that requires a refused read to leave
    the reader's home unchanged makes this read, which acknowledges nothing,
    before its snapshot."""
    answer(mail(member, "inbox", "--count-only"), "aweb mail inbox --count-only")


def tree_snapshot(root):
    """Every path under root, with its mode and, for a file, its bytes."""
    return {
        str(path.relative_to(root)): (
            path.stat().st_mode,
            path.read_bytes() if path.is_file() else None,
        )
        for path in root.rglob("*")
    }


def init_unsupported_zero_effects():
    """The two specified unsupported admission forms refuse without state changes."""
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
            for json_output in (True, False):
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
                    before_files, before_store = tree_snapshot(root), store_digests()
                    selector = (
                        ["--identity-home", str(root / "fresh home")]
                        if explicit
                        else []
                    )
                    run_args = args if json_output else args[:-1]
                    result = aweb(*selector, *run_args, cwd=root, env=env)
                    expected = {
                        "error": {
                            "code": "standing_owner_unavailable",
                            "message": message,
                        }
                    }
                    if result.returncode != 2:
                        raise AssertionError(
                            f"{name} exit={result.returncode}, stderr={result.stderr!r}"
                        )
                    reported = None
                    if json_output:
                        if result.stderr.strip():
                            raise AssertionError(
                                f"{name} JSON refusal wrote stderr: {result.stderr!r}"
                            )
                        reported = json.loads(result.stdout)
                        if reported != expected:
                            raise AssertionError(
                                f"{name} answered {reported}, expected {expected}"
                            )
                    elif result.stdout or result.stderr != message + "\n":
                        raise AssertionError(
                            f"{name} did not print a readable refusal: {result}"
                        )
                    if tree_snapshot(root) != before_files:
                        raise AssertionError(f"{name} changed local files")
                    after_store = store_digests()
                    if after_store != before_store:
                        raise AssertionError(f"{name} changed server or registry state")
                    evidence.append(
                        dict(
                            scenario=name,
                            mode="json" if json_output else "human",
                            selector="explicit" if explicit else "default",
                            exit=result.returncode,
                            answer=reported,
                            human_message=result.stderr.strip()
                            if not json_output
                            else None,
                            files_unchanged=True,
                            stores_unchanged=True,
                        )
                    )
    return dict(controls=evidence, checked_tables=STORE_TABLES)


# The person's steps on the customer's own services, in order: the person
# prepares their ID, the namespace root issues it, the team admits it, the
# person installs and connects their membership, exports it, and signs for
# their machine. They are data, run by an attended entry and never by this
# lane: a person's command needs a human at a terminal, who types their own
# passphrase and confirms each fingerprint. Each step runs as its actor: a
# person command selects the person with --human and no home; the root, team
# and machine run from their own homes. `sees` is what the attendee is shown,
# in the native client's words, empty when the command asks nothing, and
# `signs` its signing session's operation, shown through PERSON_UNLOCK and
# PERSON_SIGN; `keep` names the public outputs kept from the
# command's JSON, as placeholder: field, of its native output type
# `output`. No step takes or keeps a secret; the person types their own
# passphrase and confirmations.
PERSON_FIXTURE_LABEL = (
    "attended: a person at the client container's terminal types their own"
    " passphrase and confirmations; the harness supplies the derived client"
    " image's session bus and Secret Service keyring, and nothing else"
)
PERSON_STEP_INPUTS = (
    "domain",
    "registry",
    "service",
    "team",
    "team_id",
    "person_name",
    "machine",
    "root_home",
    "team_home",
    "machine_home",
    "person_request_file",
    "person_response_file",
    "membership_file",
    "machine_request_file",
    "machine_response_file",
)
_AS_PERSON = ["--human", "{person}", "--human-domain", "{domain}"]
# The native signing session's two lines (human_session.go): the one unlock
# of a command, then one line per signature, whose description names the
# request it signs. How many signatures a command makes depends on what it
# must read first (a private team, the person's standing), so a step names
# only its session's operation, which every line carries.
PERSON_UNLOCK = "Unlock human {person} for {operation}."
PERSON_SIGN = "Sign as {person} to signature {n}: {operation}; {description}."


PERSON_STEPS = [
    dict(
        name="person prepares their ID",
        actor="person",
        attended=True,
        argv=["id", "human", "init", "--domain", "{domain}", "--json"],
        sees=[
            "Choose a passphrase for your human key",
            "Type the passphrase again: ",
        ],
        signs=None,
        output="idHumanInitOutput",
        keep=dict(person="id", person_key="did_key"),
    ),
    dict(
        name="root invites the person",
        actor="root",
        attended=False,
        argv=[
            "--identity-home",
            "{root_home}",
            "id",
            "child",
            "--as-root",
            "--domain",
            "{domain}",
            "invite",
            "--kind",
            "human",
            "--recipient",
            "{person_name}",
            "--json",
        ],
        sees=[],
        signs=None,
        output="idChildInviteOutput",
        keep=dict(person_invitation="invitation_id"),
    ),
    dict(
        name="person requests their certificate",
        actor="person",
        attended=True,
        argv=[
            "id",
            "parent",
            "request",
            *_AS_PERSON,
            "--root-parent",
            "--invitation-id",
            "{person_invitation}",
            "--out",
            "{person_request_file}",
            "--json",
        ],
        sees=[
            "Tell your parent this fingerprint through a different trusted channel: "
        ],
        signs=dict(operation="aweb id parent"),
        output="idParentRequestOutput",
        keep=dict(person_request="request_id", person_fingerprint="fingerprint"),
    ),
    dict(
        name="root receives the person's request",
        actor="root",
        attended=False,
        argv=[
            "--identity-home",
            "{root_home}",
            "id",
            "child",
            "--as-root",
            "--domain",
            "{domain}",
            "receive",
            "{person_request_file}",
            "--json",
        ],
        sees=[],
        signs=None,
        output=None,
        keep=dict(),
    ),
    dict(
        name="root approves the person",
        actor="root",
        attended=True,
        argv=[
            "--identity-home",
            "{root_home}",
            "id",
            "child",
            "--as-root",
            "--domain",
            "{domain}",
            "approve",
            "{person_request}",
            "--out",
            "{person_response_file}",
        ],
        sees=[
            "Fingerprint {person_fingerprint}. Does it match what {person_name} told you? [y/N] "
        ],
        signs=None,
        output=None,
        keep=dict(),
    ),
    dict(
        name="person imports and registers their certificate",
        actor="person",
        attended=True,
        argv=[
            "id",
            "parent",
            "import",
            "{person_response_file}",
            *_AS_PERSON,
            "--registry",
            "{registry}",
            "--json",
        ],
        sees=[],
        signs=dict(operation="aweb id parent"),
        output="idParentImportOutput",
        keep=dict(person_registration="registration"),
    ),
    dict(
        name="team admits the person",
        actor="team",
        attended=False,
        argv=[
            "--identity-home",
            "{team_home}",
            "id",
            "team",
            "add-member",
            "--team",
            "{team}",
            "--namespace",
            "{domain}",
            "--did",
            "{person_key}",
            "--did-aw",
            "{person}",
            "--name",
            "{person_name}",
            "--global",
            "--json",
        ],
        sees=[],
        signs=None,
        output="teamAddMemberOutput",
        keep=dict(certificate_id="certificate_id"),
    ),
    dict(
        name="person installs their membership",
        actor="person",
        attended=True,
        argv=[
            "id",
            "team",
            "fetch-cert",
            *_AS_PERSON,
            "--team",
            "{team}",
            "--namespace",
            "{domain}",
            "--cert-id",
            "{certificate_id}",
            "--json",
        ],
        sees=[],
        signs=dict(
            operation="install membership certificate {certificate_id} of {team_id}"
        ),
        output=None,
        keep=dict(),
    ),
    dict(
        name="person connects to the customer's service",
        actor="person",
        attended=True,
        argv=[
            "team",
            "connect",
            *_AS_PERSON,
            "--service",
            "{service}",
            "--team",
            "{team_id}",
            "--json",
        ],
        sees=[],
        signs=dict(operation="connect to {service} as {person_name} of {team_id}"),
        output=None,
        keep=dict(),
    ),
    dict(
        name="person exports their membership",
        actor="person",
        attended=True,
        argv=[
            "id",
            "team",
            "fetch-cert",
            *_AS_PERSON,
            "--team",
            "{team}",
            "--namespace",
            "{domain}",
            "--cert-id",
            "{certificate_id}",
            "--export",
            "{membership_file}",
            "--json",
        ],
        sees=[],
        signs=dict(
            operation="export membership certificate {certificate_id} of {team_id}"
        ),
        output=None,
        keep=dict(),
    ),
    dict(
        name="person invites their machine",
        actor="person",
        attended=True,
        argv=[
            "id",
            "child",
            *_AS_PERSON,
            "invite",
            "--kind",
            "agent",
            "--subject-id",
            "{machine}",
            "--recipient",
            "{machine}",
            "--json",
        ],
        sees=[],
        signs=None,
        output="idChildInviteOutput",
        keep=dict(machine_invitation="invitation_id"),
    ),
    dict(
        name="machine requests its certificate",
        actor="machine",
        attended=False,
        argv=[
            "--identity-home",
            "{machine_home}",
            "id",
            "parent",
            "request",
            "--invitation-id",
            "{machine_invitation}",
            "--parent",
            "{person}",
            "--domain",
            "{domain}",
            "--out",
            "{machine_request_file}",
            "--json",
        ],
        sees=[],
        signs=None,
        output="idParentRequestOutput",
        keep=dict(machine_request="request_id", machine_fingerprint="fingerprint"),
    ),
    dict(
        name="person receives the machine's request",
        actor="person",
        attended=True,
        argv=[
            "id",
            "child",
            *_AS_PERSON,
            "receive",
            "{machine_request_file}",
            "--json",
        ],
        sees=[],
        signs=None,
        output=None,
        keep=dict(),
    ),
    dict(
        name="person approves their machine",
        actor="person",
        attended=True,
        argv=[
            "id",
            "child",
            *_AS_PERSON,
            "approve",
            "{machine_request}",
            "--out",
            "{machine_response_file}",
        ],
        sees=[
            "Fingerprint {machine_fingerprint}. Does it match what {machine} told you? [y/N] "
        ],
        signs=dict(operation="issue a child as human {person}"),
        output=None,
        keep=dict(),
    ),
    dict(
        name="machine imports its certificate",
        actor="machine",
        attended=False,
        argv=[
            "--identity-home",
            "{machine_home}",
            "id",
            "parent",
            "import",
            "{machine_response_file}",
            "--domain",
            "{domain}",
            "--json",
        ],
        sees=[],
        signs=None,
        output="idParentImportOutput",
        keep=dict(machine_registration="registration"),
    ),
]
_PERSON_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


def filled_person_step(step, values):
    """step's argv, shown texts and signing operation with each {name}
    replaced by values[name], in one pass: a value is one argument, never
    read for placeholders itself. A name values does not hold yet is a
    KeyError naming it."""

    def fill(text):
        return _PERSON_PLACEHOLDER.sub(lambda found: values[found.group(1)], text)

    return dict(
        name=step["name"],
        actor=step["actor"],
        attended=step["attended"],
        argv=[fill(part) for part in step["argv"]],
        sees=[fill(text) for text in step["sees"]],
        operation=fill(step["signs"]["operation"]) if step["signs"] else None,
    )


# A person's key signs only at a human's interactive terminal; the lane runs
# every command with no terminal and outside an agent runtime.
NO_TERMINAL = (
    "This command must be run by you, at a terminal of your own: it needs your answer"
    " at the terminal. Open a terminal and run the same command there."
)


def refused_without_a_terminal(scenario, args, message):
    """A person-path command run with no terminal refuses with message, exit 2,
    in JSON and human modes, and changes no local file, server or registry
    state. The JSON envelope is the ordinary error report: the message on
    stderr and in the envelope, with the code human_approval_required."""
    evidence = []
    for json_output in (True, False):
        with tempfile.TemporaryDirectory(
            prefix="no-terminal-", dir=WORK / "aweb"
        ) as directory:
            root = Path(directory)
            env = dict(
                HOME=str(root / "user"),
                XDG_CONFIG_HOME=str(root / "config"),
                XDG_STATE_HOME=str(root / "state"),
                AWEB_STANDING_IDENTITY_HOME="",
                AWEB_IDENTITY_HOME="",
                AWID_REGISTRY_URL=REGISTRY,
                AWEB_URL=SERVICE,
            )
            before_files, before_store = tree_snapshot(root), store_digests()
            run_args = [*args(root), *(["--json"] if json_output else [])]
            result = aweb(*run_args, cwd=root, env=env)
            if result.returncode != 2:
                raise AssertionError(
                    f"{scenario} exit={result.returncode}, stderr={result.stderr!r}"
                )
            if result.stderr != message + "\n":
                raise AssertionError(
                    f"{scenario} did not print its refusal: {result.stderr!r}"
                )
            reported = None
            if json_output:
                reported = json.loads(result.stdout)
                error = reported["error"]
                if (error["code"], error["message"]) != (
                    "human_approval_required",
                    message,
                ):
                    raise AssertionError(f"{scenario} answered {reported}")
            elif result.stdout:
                raise AssertionError(f"{scenario} wrote stdout: {result.stdout!r}")
            if tree_snapshot(root) != before_files:
                raise AssertionError(f"{scenario} changed local files")
            if store_digests() != before_store:
                raise AssertionError(f"{scenario} changed server or registry state")
            evidence.append(
                dict(
                    scenario=scenario,
                    mode="json" if json_output else "human",
                    exit=result.returncode,
                    answer=reported,
                    human_message=result.stderr.strip(),
                    files_unchanged=True,
                    stores_unchanged=True,
                )
            )
    return dict(controls=evidence, checked_tables=STORE_TABLES)


def id_human_init_without_a_terminal():
    """aweb id human init prepares a person only at a human's terminal."""
    return refused_without_a_terminal(
        "id_human_init",
        lambda root: ["id", "human", "init", "--domain", "example.com"],
        NO_TERMINAL,
    )


def id_parent_request_as_a_person_without_a_terminal():
    """aweb id parent request --human signs as the person only at a human's
    terminal, and asks before it reads the person or writes --out."""
    person = "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w"
    return refused_without_a_terminal(
        "id_parent_request_human",
        lambda root: [
            "id",
            "parent",
            "request",
            "--human",
            person,
            "--human-domain",
            "example.com",
            "--invitation-id",
            "11111111-1111-4111-8111-111111111111",
            "--root-parent",
            "--out",
            str(root / "request.json"),
        ],
        f"--human signs as {person}: {NO_TERMINAL}",
    )


def connect(home, team_id):
    return answer(
        aweb(
            "--json",
            "--identity-home",
            home,
            "team",
            "connect",
            "--service",
            SERVICE,
            "--team",
            team_id,
        ),
        "aweb team connect",
    )


def connected(name):
    """A member's standing home on this stack, connected to the service."""
    member = seat(name)
    connect(member["home"], member["team_id"])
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
        env=member.get("env"),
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


def member_file_stats(member):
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
    before = member_file_stats(member)
    refused = key_command(member, "show")
    if (
        refused.returncode != 2
        or "no local E2E encryption key state" not in refused.stdout
    ):
        raise AssertionError(
            f"show with no keyring: {refused.returncode} {refused.stdout}"
        )
    if member_file_stats(member) != before:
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
    files, stored = member_file_stats(member), published_keys(member)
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
    if member_file_stats(member) != files or published_keys(member) != stored:
        raise AssertionError("show changed the home or the service's keys")
    return dict(seat=member, shown=shown)


def correspondents(name, *others):
    """A connected member and a connected teammate of the same team, who sends
    the member mail through aweb, then any further connected teammates named."""
    member = seat(name, teammates=("sender", *others))
    teammates = [dict(t, team_id=member["team_id"]) for t in member["teammates"]]
    connect(member["home"], member["team_id"])
    for teammate in teammates:
        connect(teammate["home"], member["team_id"])
    return (member, *teammates)


def send(sender, *args, body):
    path = WORK / "aweb" / f"body-{os.getpid()}-{len(body)}-{abs(hash(body))}.md"
    path.write_text(body + "\n")
    return answer(
        aweb(
            "--json",
            "--identity-home",
            sender["home"],
            "--team",
            sender["team_id"],
            "mail",
            "send",
            *args,
            "--body-file",
            str(path),
            env=sender.get("env"),
        ),
        "aweb mail send",
    )


def mail(member, *args):
    return aweb(
        "--json",
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
        "mail",
        *args,
        env=member.get("env"),
    )


def unread_rows(*conversation_ids):
    """How many messages of the conversations the service holds unread."""
    return server_row(
        "SELECT count(*) AS unread FROM aweb.messages "
        "WHERE conversation_id = ANY(string_to_array($1, ',')::uuid[]) AND read_at IS NULL",
        ",".join(conversation_ids),
    )["unread"]


def mail_show_conversation():
    """mail show --conversation-id returns the conversation's messages, oldest
    first, as the service holds them, and --limit windows it from the oldest."""
    member, sender = correspondents("reader")
    first = send(sender, "--to", member["alias"], "--subject", "plans", body="one")
    for body in ("two", "three"):
        send(sender, "--conversation-id", first["conversation_id"], body=body)
    shown = answer(
        mail(member, "show", "--conversation-id", first["conversation_id"]),
        "aweb mail show --conversation-id",
    )
    bodies = [message["body"] for message in shown["messages"]]
    if bodies != ["one", "two", "three"]:
        raise AssertionError(f"the conversation read as {bodies}")
    stored = server_row(
        "SELECT count(*) AS messages FROM aweb.messages WHERE conversation_id = $1::uuid",
        first["conversation_id"],
    )
    if stored["messages"] != len(bodies):
        raise AssertionError(f"the service holds {stored} for the conversation")
    window = answer(
        mail(
            member,
            "show",
            "--conversation-id",
            first["conversation_id"],
            "--limit",
            "2",
        ),
        "aweb mail show --conversation-id --limit 2",
    )
    if [message["body"] for message in window["messages"]] != ["one", "two"]:
        raise AssertionError(f"a window of two read as {window['messages']}")
    return dict(member=member, conversation=first, bodies=bodies, stored=stored)


def mail_threads():
    """mail threads lists the member's conversations with their titles, and
    listing marks nothing read."""
    member, sender = correspondents("lister")
    threads = [
        send(sender, "--to", member["alias"], "--subject", subject, body=subject)
        for subject in ("first thread", "second thread")
    ]
    ids = [thread["conversation_id"] for thread in threads]
    before = unread_rows(*ids)
    listed = answer(mail(member, "threads"), "aweb mail threads")
    titles = {
        thread["conversation_id"]: thread["title"] for thread in listed["conversations"]
    }
    if [titles.get(i) for i in ids] != ["first thread", "second thread"]:
        raise AssertionError(f"threads listed {titles}")
    after = unread_rows(*ids)
    if (before, after) != (2, 2):
        raise AssertionError(f"unread before and after listing: {before}, {after}")
    return dict(member=member, threads=threads, titles=titles)


def mail_unread_count():
    """mail inbox --count-only counts the member's unread mail as the service
    holds it, and acknowledges none of it."""
    member, sender = correspondents("counter")
    sent = [
        send(sender, "--to", member["alias"], "--subject", subject, body=subject)
        for subject in ("one", "two", "three")
    ]
    ids = [message["conversation_id"] for message in sent]
    counted = answer(
        mail(member, "inbox", "--count-only"), "aweb mail inbox --count-only"
    )
    stored = unread_rows(*ids)
    if counted["unread_count"] != stored or stored != 3:
        raise AssertionError(f"counted {counted}, the service holds {stored} unread")
    again = answer(
        mail(member, "inbox", "--count-only"), "aweb mail inbox --count-only, again"
    )
    if again["unread_count"] != 3 or unread_rows(*ids) != 3:
        raise AssertionError("counting acknowledged mail")
    return dict(member=member, counted=counted, stored=stored)


def message_row(message_id):
    """One message as the service stores it, read independently of aweb."""
    return server_row(
        "SELECT conversation_id::text AS conversation_id, from_did, to_did, "
        "subject, body, team_id, content_mode, message_version, "
        "signature IS NOT NULL AS signed, "
        "read_at IS NOT NULL AS read FROM aweb.messages WHERE message_id = $1::uuid",
        message_id,
    )


def exact_read(
    reader, author, recipient, message_id, conversation, subject, body, encrypted=False
):
    """mail show --message-id through the reader's home: the exact message,
    verified, from the author's did:key to the recipient's, as the service
    stores it. Plain mail's signed payload, or encrypted mail's envelope, binds
    the same message. The checks are aw's read_message (main's
    scripts/e2e/user_paths.py) and the v1 delivery probe's two bindings
    (docs/design/aweb-cli.md, A.5)."""
    shown = answer(
        mail(reader, "show", "--message-id", message_id),
        "aweb mail show --message-id",
    )
    if len(shown["messages"]) != 1:
        raise AssertionError(f"show --message-id answered {shown}")
    message = shown["messages"][0]
    expected = dict(
        message_id=message_id,
        conversation_id=conversation,
        subject=subject,
        body=body,
        content_mode="encrypted_v2" if encrypted else "legacy_plaintext_v1",
        verification_status="verified",
        from_did=author["did"],
        to_did=recipient["did"],
        message_version=message_row(message_id)["message_version"],
    )
    got = {key: message.get(key) for key in expected}
    # An empty subject may be omitted.
    got["subject"] = message.get("subject") or ""
    if got != expected or message.get("type") not in (None, "mail"):
        raise AssertionError(f"read {got} ({message.get('type')}), expected {expected}")
    if encrypted:
        envelope = message.get("encrypted_envelope") or {}
        bound = dict(
            message_version=envelope.get("message_version"),
            envelope_type=envelope.get("envelope_type"),
            kind=envelope.get("kind"),
            message_id=envelope.get("message_id"),
            conversation_id=envelope.get("conversation_id"),
            from_did=(envelope.get("from") or {}).get("did"),
            from_stable_id=(envelope.get("from") or {}).get("stable_id"),
            recipients=[
                (r.get("did"), r.get("encryption_key_id"))
                for r in envelope.get("recipients") or []
            ],
        )
        binds = dict(
            message_version=2,
            envelope_type="aweb.e2ee.message",
            kind="mail",
            message_id=message_id,
            conversation_id=conversation,
            from_did=author["did"],
            from_stable_id=None,
            recipients=[(recipient["did"], published_keys(recipient)["key_id"])],
        )
        if bound != binds:
            raise AssertionError(f"the envelope binds {bound}, not {binds}")
        return message
    if not message.get("signed_payload"):
        raise AssertionError(f"plain mail read with no signed payload: {message}")
    proof = json.loads(message["signed_payload"])
    fields = ("type", "body", "message_id", "conversation_id", "from_did", "to_did")
    signed = {key: proof.get(key) for key in fields}
    binds = dict(
        type="mail",
        body=body,
        message_id=message_id,
        conversation_id=conversation,
        from_did=author["did"],
        to_did=recipient["did"],
    )
    if signed != binds:
        raise AssertionError(f"the signed payload binds {signed}, not {binds}")
    # A local identity's label is team-scoped, never a global address.
    if message.get("from_address") not in (
        None,
        "",
        f"{author['domain']}/{author['alias']}",
        f"members:{author['domain']}/{author['alias']}",
    ):
        raise AssertionError(f"from_address {message.get('from_address')}")
    return message


def refusal_of(result, *ids):
    """A refused command's exit and error envelope, each of ids replaced by
    <id>, to compare two refusals."""
    if result.returncode == 0:
        raise AssertionError(f"not refused: {result.stdout}")
    error = json.loads(result.stdout)["error"]
    for value in ids:
        error = {
            k: v.replace(value, "<id>") if isinstance(v, str) else v
            for k, v in error.items()
        }
    return result.returncode, error


def same_not_found(foreign, foreign_id, missing, missing_id):
    """A non-participant's exact read refused as the service's 404 for an id
    that does not exist (the matrix's durable row 2): both exit 2, the
    ordinary error's status, with http_status 404 and the same envelope once
    each id is masked. Returns that envelope."""
    refused = []
    for result, value in ((foreign, foreign_id), (missing, missing_id)):
        code, error = refusal_of(result, value)
        if code != 2 or error.get("http_status") != 404:
            raise AssertionError(f"not the service's 404: exit {code}, {error}")
        refused.append(error)
    if refused[0] != refused[1]:
        raise AssertionError(
            f"a non-participant's read {refused[0]}, a missing id's {refused[1]}"
        )
    return dict(exit=2, error=refused[0])


def mail_send_reply_show():
    """mail send, reply and show --message-id between members of one team on
    one server: each message is read back from the service's store and through
    each participant's exact read, which marks nothing read. A teammate who
    is no participant is refused exactly as for an id that does not exist,
    and a --team the home is no member of is refused, neither changing the
    store, the messages or the home."""
    member, sender, bystander = correspondents("replier", "bystander")
    elsewhere = connected("elsewhere")
    # Teammates are admitted under the member's namespace.
    sender = dict(sender, domain=member["domain"])
    subject = f"plans {secrets.token_hex(4)}"
    body = f"send {secrets.token_hex(8)}"
    sent = send(sender, "--to", member["alias"], "--subject", subject, body=body)
    first, conversation = sent["message_id"], sent["conversation_id"]
    if not (
        isinstance(first, str)
        and first
        and isinstance(conversation, str)
        and conversation
    ):
        raise AssertionError(f"send answered {sent}")
    stored = message_row(first)
    expected = dict(
        conversation_id=conversation,
        from_did=sender["did"],
        to_did=member["did"],
        subject=subject,
        body=body,
        team_id=member["team_id"],
        content_mode="legacy_plaintext_v1",
        message_version=1,
        signed=True,
        read=False,
    )
    if stored != expected:
        raise AssertionError(f"the service holds {stored}, expected {expected}")
    # Exact reads, by the recipient and by the author, mark nothing read.
    exact_read(member, sender, member, first, conversation, subject, body)
    exact_read(sender, sender, member, first, conversation, subject, body)
    if message_row(first)["read"]:
        raise AssertionError("an exact read marked the message read")
    # A teammate who is no participant, and an id that does not exist, are
    # refused alike, and neither read changes the store or the messages.
    tables = (*STORE_TABLES, "aweb.messages")
    standing_cached(bystander)
    before = store_digests(tables)
    bystander_home = home_bytes(bystander["home"])
    absent = str(uuid.uuid4())
    not_found = same_not_found(
        mail(bystander, "show", "--message-id", first),
        first,
        mail(bystander, "show", "--message-id", absent),
        absent,
    )
    if home_bytes(bystander["home"]) != bystander_home:
        raise AssertionError("a refused read changed the reader's home")
    # A --team the home is no member of: refused, nothing written anywhere.
    home = home_bytes(member["home"])
    wrong = mail(
        dict(member, team_id=elsewhere["team_id"]), "show", "--message-id", first
    )
    code, error = refusal_of(wrong)
    if code != 2 or "is not a member of team" not in error["message"]:
        raise AssertionError(f"a wrong --team answered {code} {error}")
    if store_digests(tables) != before or home_bytes(member["home"]) != home:
        raise AssertionError(
            "a refused read changed the store, the messages or the home"
        )
    # The recipient replies in the conversation; the author reads the reply,
    # and replies to it in turn (aw's flow: send, reply, continuation).
    replied = answer(
        mail(member, "reply", first, "--body-file", body_file(body + "/reply")),
        "aweb mail reply",
    )
    if replied["conversation_id"] != conversation:
        raise AssertionError(f"the reply went to {replied}")
    reply_row = message_row(replied["message_id"])
    if (reply_row["conversation_id"], reply_row["from_did"], reply_row["to_did"]) != (
        conversation,
        member["did"],
        sender["did"],
    ):
        raise AssertionError(f"the service holds the reply as {reply_row}")
    exact_read(
        sender,
        member,
        sender,
        replied["message_id"],
        conversation,
        f"Re: {subject}",
        body + "/reply",
    )
    continued = answer(
        mail(
            sender,
            "reply",
            replied["message_id"],
            "--body-file",
            body_file(body + "/continuation"),
        ),
        "aweb mail reply, continued",
    )
    if continued["conversation_id"] != conversation:
        raise AssertionError(f"the continuation went to {continued}")
    exact_read(
        member,
        sender,
        member,
        continued["message_id"],
        conversation,
        f"Re: {subject}",
        body + "/continuation",
    )
    return dict(
        member=member["alias"],
        sender=sender["alias"],
        sent=sent,
        stored=stored,
        reply=replied,
        continuation=continued,
        # Reply acknowledges its source best-effort (the matrix's durable row 5).
        source_read_after_reply=message_row(first)["read"],
        refused_non_participant_as_missing=not_found,
        refused_wrong_team=dict(exit=code, error=error),
    )


def read_at(message_id):
    """When the service recorded the message read, or None."""
    return server_row(
        "SELECT read_at::text AS read_at FROM aweb.messages WHERE message_id = $1::uuid",
        message_id,
    )["read_at"]


def mail_ack():
    """aweb mail ack: the recipient marks one exact message read; a repeat
    keeps the first read time; the sender acknowledging its own message is
    refused exactly as for an id that does not exist, and changes nothing
    (docs/messaging-contract-matrix.md:130-138)."""
    member, sender = correspondents("acker")
    ids = [
        send(sender, "--to", member["alias"], "--subject", f"ack {n}", body=f"ack {n}")[
            "message_id"
        ]
        for n in (1, 2)
    ]
    acked = answer(mail(member, "ack", ids[0]), "aweb mail ack")
    if acked["message_id"] != ids[0] or not acked.get("acknowledged_at"):
        raise AssertionError(f"mail ack answered {acked}")
    first = read_at(ids[0])
    if first is None or read_at(ids[1]) is not None:
        raise AssertionError(
            f"after one ack the store reads {first}, {read_at(ids[1])}"
        )
    answer(mail(member, "ack", ids[0]), "aweb mail ack, repeated")
    if read_at(ids[0]) != first:
        raise AssertionError(
            f"a repeat ack moved read_at from {first} to {read_at(ids[0])}"
        )
    tables = (*STORE_TABLES, "aweb.messages")
    before = store_digests(tables)
    absent = str(uuid.uuid4())
    not_found = same_not_found(
        mail(sender, "ack", ids[1]), ids[1], mail(sender, "ack", absent), absent
    )
    if store_digests(tables) != before or read_at(ids[1]) is not None:
        raise AssertionError("a refused ack changed the store")
    return dict(
        acked=acked,
        read_at=first,
        refused_own_message_as_missing=not_found,
    )


def stored_plaintext(message_id, *texts, table="aweb.messages"):
    """Which of texts the service's stored row for the message contains."""
    row = server_row(
        f"SELECT row_to_json(t)::text AS row FROM {table} t "
        "WHERE message_id = $1::uuid",
        message_id,
    )
    return [text for text in texts if text in row["row"]]


def encrypted_row(message_id, *plaintexts):
    """An encrypted message as the service stores it: v2, its body withheld,
    and none of its nonempty plaintexts (subject, body) in any stored field."""
    row = message_row(message_id)
    if (row["content_mode"], row["message_version"], row["body"]) != (
        "encrypted_v2",
        2,
        "",
    ):
        raise AssertionError(f"the service holds {row}")
    leaked = stored_plaintext(message_id, *(text for text in plaintexts if text))
    if leaked:
        raise AssertionError(f"the service stores the plaintext {leaked}")
    return row


def mail_encrypted_send_reply_show():
    """Encrypted mail between members of one team on one server: --e2ee
    encrypts to the recipient's published key, the service stores no plaintext
    of it, and the recipient's exact read opens it. A reply, and a send that
    continues the conversation, stay encrypted with no flag (no downgrade);
    plaintext follows only an explicit --plaintext. --e2ee to a teammate with no
    published key refuses, storing nothing and sending no plaintext instead."""
    member, sender, keyless = correspondents("cipher", "keyless")
    sender = dict(sender, domain=member["domain"])
    answer(key_command(member, "setup"), "aweb id encryption-key setup")
    subject = f"sealed {secrets.token_hex(4)}"
    body = f"secret {secrets.token_hex(8)}"
    sent = send(
        sender, "--e2ee", "--to", member["alias"], "--subject", subject, body=body
    )
    first, conversation = sent["message_id"], sent["conversation_id"]
    stored = encrypted_row(first, subject, body)
    if (stored["from_did"], stored["to_did"], stored["conversation_id"]) != (
        sender["did"],
        member["did"],
        conversation,
    ):
        raise AssertionError(f"the service holds {stored}")
    exact_read(member, sender, member, first, conversation, subject, body, True)
    # The reply, with no flag, is encrypted: a reply never downgrades.
    replied = answer(
        mail(member, "reply", first, "--body-file", body_file(body + "/reply")),
        "aweb mail reply",
    )
    if replied["conversation_id"] != conversation:
        raise AssertionError(f"the reply went to {replied}")
    encrypted_row(replied["message_id"], f"Re: {subject}", body + "/reply")
    exact_read(
        sender,
        member,
        sender,
        replied["message_id"],
        conversation,
        f"Re: {subject}",
        body + "/reply",
        True,
    )
    # A send that names the conversation inherits its encryption.
    continued = send(sender, "--conversation-id", conversation, body=body + "/more")
    encrypted_row(continued["message_id"], body + "/more")
    exact_read(
        member,
        sender,
        member,
        continued["message_id"],
        conversation,
        # send --conversation-id with no --subject sends none.
        "",
        body + "/more",
        True,
    )
    # Plaintext only by the explicit choice.
    chosen = answer(
        mail(
            member,
            "reply",
            continued["message_id"],
            "--plaintext",
            "--body-file",
            body_file(body + "/plain"),
        ),
        "aweb mail reply --plaintext",
    )
    if message_row(chosen["message_id"])["content_mode"] != "legacy_plaintext_v1":
        raise AssertionError("an explicit --plaintext reply was not plaintext")
    # --e2ee to a teammate with no published key fails closed: nothing stored,
    # no plaintext sent in its place.
    keyless = dict(keyless, domain=member["domain"])
    if published_keys(keyless)["keys"] != 0:
        raise AssertionError("the keyless teammate has a published key")
    before = store_digests((*STORE_TABLES, "aweb.messages"))
    path = WORK / "aweb" / f"body-keyless-{secrets.token_hex(4)}.md"
    path.write_text("never sent\n")
    refused = mail(
        sender,
        "send",
        "--e2ee",
        "--to",
        keyless["alias"],
        "--subject",
        "never",
        "--body-file",
        str(path),
    )
    if refused.returncode == 0:
        raise AssertionError(f"--e2ee to a keyless teammate sent: {refused.stdout}")
    if store_digests((*STORE_TABLES, "aweb.messages")) != before:
        raise AssertionError("a refused encrypted send changed the store")
    return dict(
        member=member["alias"],
        sender=sender["alias"],
        sent=sent,
        stored=stored,
        reply=replied,
        continuation=continued,
        explicit_plaintext=chosen,
        refused_keyless=dict(exit=refused.returncode, stdout=refused.stdout),
    )


CHAT_TABLES = (
    "aweb.chat_sessions",
    "aweb.chat_participants",
    "aweb.chat_messages",
    "aweb.chat_read_receipts",
    "aweb.chat_message_reads",
)


def chat_history(reader, session_id, *args):
    return aweb(*chat_args(reader, "history", "--session-id", session_id, *args))


def history_read(
    reader, author, recipient, session_id, message_id, body, encrypted=False
):
    """The exact message of a chat session through the reader's chat history:
    verified, from the author's did:key, in its session. Plain chat's signed
    payload, or encrypted chat's envelope, binds the same message and session.
    The checks are aw's read_message for chat (main's scripts/e2e/user_paths.py)."""
    shown = answer(
        chat_history(reader, session_id, "--message-id", message_id),
        "aweb chat history --message-id",
    )
    if shown.get("session_id") != session_id or len(shown.get("messages") or []) != 1:
        raise AssertionError(f"chat history --message-id answered {shown}")
    message = shown["messages"][0]
    expected = dict(
        message_id=message_id,
        body=body,
        content_mode="encrypted_v2" if encrypted else "legacy_plaintext_v1",
        verification_status="verified",
        from_did=author["did"],
    )
    got = {key: message.get(key) for key in expected}
    if got != expected:
        raise AssertionError(f"read {got}, expected {expected}")
    if message.get("conversation_id") not in (None, session_id):
        raise AssertionError(f"the message is in {message.get('conversation_id')}")
    if encrypted:
        envelope = message.get("encrypted_envelope") or {}
        bound = (
            envelope.get("kind"),
            envelope.get("message_id"),
            envelope.get("conversation_id"),
            (envelope.get("from") or {}).get("did"),
        )
        if bound != ("chat", message_id, session_id, author["did"]):
            raise AssertionError(f"the envelope binds {bound}")
        wrapped = [
            (r.get("did"), r.get("encryption_key_id"))
            for r in envelope.get("recipients") or []
        ]
        if (recipient["did"], published_keys(recipient)["key_id"]) not in wrapped:
            raise AssertionError(f"the envelope's recipients are {wrapped}")
        return message
    if not message.get("signed_payload"):
        raise AssertionError(f"plain chat read with no signed payload: {message}")
    proof = json.loads(message["signed_payload"])
    if (proof.get("message_id"), proof.get("conversation_id")) != (
        message_id,
        session_id,
    ):
        raise AssertionError(f"the signed payload binds {proof}")
    return message


def chat_history_plain_and_encrypted():
    """chat history reads a session's exact messages, plain and encrypted, on
    one server, and changes no read state. A teammate who is no participant is
    refused exactly as for a session that does not exist. Encrypted chat stores
    no plaintext, the recipient's history opens it, and a continuation with no
    flag stays encrypted; --e2ee to a teammate with no published key refuses
    and stores nothing."""
    member, sender, bystander = correspondents("chatter", "bystander")
    # A plain session: the teammate starts it, the member continues it.
    started = answer(
        aweb(
            *chat_args(
                sender,
                "send-and-leave",
                member["alias"],
                "--body-file",
                body_file("p1"),
            )
        ),
        "aweb chat send-and-leave",
    )
    session = started["session_id"]
    continued = answer(
        aweb(
            *chat_args(
                member, "send", "--session-id", session, "--body-file", body_file("p2")
            )
        ),
        "aweb chat send --session-id",
    )
    rows = chat_rows(session)
    if [(row["from"], row["body"]) for row in rows] != [
        (sender["alias"], "p1"),
        (member["alias"], "p2"),
    ]:
        raise AssertionError(f"the service stores {rows} for the session")
    first = rows[0]["message_id"]
    bound_message_id(continued, rows[1], "aweb chat send --session-id")
    # History is read-only: the whole session, then each exact message.
    before = store_digests(CHAT_TABLES)
    whole = answer(chat_history(member, session), "aweb chat history")
    if [m["message_id"] for m in whole["messages"]] != [r["message_id"] for r in rows]:
        raise AssertionError(f"chat history read {whole}")
    history_read(member, sender, member, session, first, "p1")
    history_read(sender, member, sender, session, continued["message_id"], "p2")
    if store_digests(CHAT_TABLES) != before:
        raise AssertionError("chat history changed the chat store")
    # A teammate who is no participant is refused as for a missing session.
    standing_cached(bystander)
    bystander_home = home_bytes(bystander["home"])
    absent = str(uuid.uuid4())
    not_found = same_not_found(
        chat_history(bystander, session),
        session,
        chat_history(bystander, absent),
        absent,
    )
    if (
        store_digests(CHAT_TABLES) != before
        or home_bytes(bystander["home"]) != bystander_home
    ):
        raise AssertionError("a refused history changed the store or the reader's home")
    # Encrypted chat with the bystander, once it has published its key.
    answer(key_command(bystander, "setup"), "aweb id encryption-key setup")
    sealed = f"sealed {secrets.token_hex(8)}"
    opened = answer(
        aweb(
            *chat_args(
                sender,
                "send-and-leave",
                bystander["alias"],
                "--e2ee",
                "--body-file",
                body_file(sealed),
            )
        ),
        "aweb chat send-and-leave --e2ee",
    )
    private = opened["session_id"]
    sealed_rows = chat_rows(private)
    if [(r["from"], r["body"]) for r in sealed_rows] != [(sender["alias"], "")]:
        raise AssertionError(
            f"the service stores {sealed_rows} for the encrypted session"
        )
    sealed_id = sealed_rows[0]["message_id"]
    if stored_plaintext(sealed_id, sealed, table="aweb.chat_messages"):
        raise AssertionError("the service stores the encrypted chat's plaintext")
    history_read(bystander, sender, bystander, private, sealed_id, sealed, True)
    # The continuation, with no flag, stays encrypted.
    answered = answer(
        aweb(
            *chat_args(
                bystander,
                "send",
                "--session-id",
                private,
                "--body-file",
                body_file(sealed + "/reply"),
            )
        ),
        "aweb chat send --session-id, encrypted session",
    )
    reply_row = chat_rows(private)[-1]
    bound_message_id(answered, reply_row, "aweb chat send --session-id")
    if reply_row["body"] != "" or stored_plaintext(
        reply_row["message_id"], sealed + "/reply", table="aweb.chat_messages"
    ):
        raise AssertionError("the encrypted session's continuation stores plaintext")
    history_read(
        sender,
        bystander,
        sender,
        private,
        reply_row["message_id"],
        sealed + "/reply",
        True,
    )
    # --e2ee to the member, who has no published key: refused, nothing stored.
    if published_keys(member)["keys"] != 0:
        raise AssertionError("the member has a published key")
    before = store_digests(CHAT_TABLES)
    refused = aweb(
        *chat_args(
            sender,
            "send-and-leave",
            member["alias"],
            "--e2ee",
            "--body-file",
            body_file("never sent"),
        )
    )
    if refused.returncode == 0:
        raise AssertionError(f"--e2ee chat to a keyless member sent: {refused.stdout}")
    if store_digests(CHAT_TABLES) != before:
        raise AssertionError("a refused encrypted chat changed the chat store")
    return dict(
        session=session,
        rows=rows,
        refused_non_participant_as_missing=not_found,
        encrypted_session=private,
        refused_keyless=dict(exit=refused.returncode, stdout=refused.stdout),
    )


@functools.cache
def person():
    """The person who answers for this lane's addressed agents: they found an
    organisation at a domain of their own, which makes their ID. They are
    another user of the machine, with a HOME of their own, so that no other
    actor of the lane acts as them. A founding that failed is not cached: the
    next case that needs a person founds afresh. -> id, domain and env."""
    label = f"person-{secrets.token_hex(3)}"
    user = WORK / "aweb" / f"{label}-user"
    user.mkdir(mode=0o700, parents=True)
    env = dict(ACROSS_NAMESPACES, HOME=str(user))
    domain, cwd, prepared, finish = founder_prepared(label, env)
    publish_txt(prepared["dns"]["name"], prepared["dns"]["value"])
    created, _ = org_created(domain, cwd, finish, env)
    return dict(id=created["founder_id"], domain=domain, env=env)


def signed_for(flags, name, did_aw):
    """The person signs for the registered agent did_aw, whose home flags
    name, as aweb tells the owner of an agent nobody signed for: they invite
    it, it asks for its certificate, they approve it at their terminal by its
    key's fingerprint, and it imports and registers the certificate."""
    owner = person()
    home = flags[flags.index("--identity-home") + 1]
    child = ["--json", "id", "child", "--human", owner["id"]]
    child += ["--human-domain", owner["domain"]]
    request, response = f"{home}.request.json", f"{home}.response.json"
    invitation = answer(
        aweb(
            *child,
            "invite",
            "--kind",
            "agent",
            "--subject-id",
            did_aw,
            "--recipient",
            name,
            env=owner["env"],
        ),
        "aweb id child --human invite",
    )
    requested = answer(
        aweb(
            *flags,
            "id",
            "parent",
            "request",
            "--invitation-id",
            invitation["invitation_id"],
            "--parent",
            owner["id"],
            "--domain",
            owner["domain"],
            "--out",
            request,
            env=ACROSS_NAMESPACES,
        ),
        "aweb id parent request --parent",
    )
    received = answer(
        aweb(*child, "receive", request, env=owner["env"]),
        "aweb id child --human receive",
    )
    if (received["id"], received["request_id"]) != (did_aw, requested["request_id"]):
        raise AssertionError(f"the person received {received}, not {requested}")
    # The stack puts scripts/e2e/installed/dialogue.py beside this file.
    from dialogue import Rule, terminal

    question = (
        f"Fingerprint {requested['fingerprint']}. "
        f"Does it match what {name} told you? [y/N] "
    )
    setting = [f"{key}={value}" for key, value in owner["env"].items()]
    approved = terminal(
        ["env", *setting, AWEB, *child]
        + ["approve", requested["request_id"], "--out", response],
        [Rule("fingerprint", re.escape(question), "y")],
        timeout=60,
    )
    if (approved["exit"], approved["prompts"], approved["error"]) != (
        0,
        ["fingerprint"],
        None,
    ):
        raise AssertionError(f"aweb id child --human approve answered {approved}")
    imported = answer(
        aweb(
            *flags,
            "id",
            "parent",
            "import",
            response,
            "--domain",
            owner["domain"],
            env=ACROSS_NAMESPACES,
        ),
        "aweb id parent import",
    )
    if imported["id"] != did_aw or imported["registration"] != "registered":
        raise AssertionError(f"import answered {imported}, not {did_aw} registered")


def global_member(name):
    """A connected global identity with its own address, team and namespace on
    this stack, made through the built aweb as aw's user-path actors are
    (main's scripts/e2e/user_paths.py): the home prepares its namespace's
    controller and creates its addressed identity there, which the lane's
    person signs for, creates team crew, serves it, admits its own address as
    a global member and fetches the certificate, then connects."""
    domain = f"global-{secrets.token_hex(6)}.test"
    home = str(WORK / "aweb" / name)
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
    publish_txt(prepared["dns_name"], prepared["dns_value"])
    created = once_served(
        flags,
        ["id", "create", "--name", name, "--domain", domain],
        prepared["dns_value"],
    )
    address = f"{domain}/{name}"
    if (created["status"], created["address"]) != ("created", address):
        raise AssertionError(f"id create answered {created}")
    signed_for(flags, name, created["did_aw"])
    team_id = team_created(flags, domain)["team_id"]
    serve_team(flags, team_id, domain)
    added = answer(
        aweb(
            *flags,
            "id",
            "team",
            "add-member",
            "--team",
            "crew",
            "--namespace",
            domain,
            "--member",
            address,
            "--registry",
            REGISTRY,
            env=ACROSS_NAMESPACES,
        ),
        "aweb id team add-member --member",
    )
    if added["member_address"] != address:
        raise AssertionError(f"add-member answered {added}")
    fetched = answer(
        aweb(
            *flags,
            "id",
            "team",
            "fetch-cert",
            "--namespace",
            domain,
            "--team",
            "crew",
            "--cert-id",
            added["certificate_id"],
        ),
        "aweb id team fetch-cert",
    )
    if (fetched["status"], fetched["team_id"], fetched["alias"]) != (
        "installed",
        team_id,
        name,
    ):
        raise AssertionError(f"fetch-cert answered {fetched}")
    connect(home, team_id)
    return dict(
        home=home,
        alias=name,
        domain=domain,
        team_id=team_id,
        address=address,
        did=created["did_key"],
        did_aw=created["did_aw"],
        env=ACROSS_NAMESPACES,
    )


def sender_discovery(reader, author, message_id, message, shown_stderr):
    """What the reader's side saw of the author's namespace when a read is not
    as expected: the read's own warnings and message row, the _awid record
    this container's DNS answers, the stack registry's record of the author's
    address and of its did:aw's key and audit log, what the standing trust
    store under this container's HOME, which every lane actor shares, holds
    of the author (the pins and addresses naming its did:aw or address, and
    its received identity heads: public keys, addresses and log heads), and
    the same read again with Go's host lookups (GODEBUG netdns=go+2) and the
    server calls (AW_TRACE) written to its stderr."""
    probe = subprocess.run(
        [
            SERVER_PYTHON,
            "-c",
            "import json,os,sys,urllib.parse,urllib.request,dns.resolver,yaml\n"
            "out={}\n"
            "try:\n"
            " out['txt']=[b''.join(r.strings).decode() for r in "
            "dns.resolver.resolve('_awid.'+sys.argv[1],'TXT')]\n"
            "except Exception as e:\n"
            " out['txt']=repr(e)\n"
            "try:\n"
            " out['address']=json.load(urllib.request.urlopen("
            "sys.argv[2]+'/v1/namespaces/'+sys.argv[1]+'/addresses/'+sys.argv[3],"
            "timeout=10))\n"
            "except Exception as e:\n"
            " out['address']=repr(e)\n"
            "did=out['address'].get('did_aw','') if isinstance(out['address'],dict) else ''\n"
            "for part in ('key','log'):\n"
            " try:\n"
            "  out[part]=json.load(urllib.request.urlopen(sys.argv[2]+'/v1/did/'"
            "+urllib.parse.quote(did,safe='')+'/'+part,timeout=10))\n"
            " except Exception as e:\n"
            "  out[part]=repr(e)\n"
            "author=sys.argv[1]+'/'+sys.argv[3]\n"
            "def names(entry):\n"
            " text=json.dumps(entry,default=str)\n"
            " return bool(did) and did in text or author in text\n"
            "try:\n"
            " store=yaml.safe_load(open(os.path.expanduser("
            "'~/.config/aweb-standing/known_agents.yaml'))) or {}\n"
            " heads=store.get('received_identity_heads') or {}\n"
            " out['trust_store']={\n"
            "  'pins':{k:v for k,v in (store.get('pins') or {}).items() if names([k,v])},\n"
            "  'addresses':{k:v for k,v in (store.get('addresses') or {}).items() if names([k,v])},\n"
            "  'received_identity_heads':{r:m.get(did) for r,m in heads.items() if did in m},\n"
            " }\n"
            "except Exception as e:\n"
            " out['trust_store']=repr(e)\n"
            "print(json.dumps(out,default=str))",
            author["domain"],
            REGISTRY,
            author["alias"],
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    traced = aweb(
        "--json",
        "--identity-home",
        reader["home"],
        "--team",
        reader["team_id"],
        "mail",
        "show",
        "--message-id",
        message_id,
        env=dict(reader.get("env") or {}, GODEBUG="netdns=go+2", AW_TRACE="1"),
    )
    return (
        f"the reader's warnings {shown_stderr.strip()!r}; "
        f"the reader's message {json.dumps(message)[:4000]}; "
        f"from the reader's side {probe.stdout.strip() or probe.stderr.strip()}; "
        f"the read again, exit {traced.returncode}, traced "
        f"{traced.stderr.strip()[-4000:]!r}"
    )


def global_read(reader, author, message_id, conversation, subject, body, encrypted):
    """mail show --message-id through the global reader's home: the exact
    message, verified, from the author's address, its signed payload or
    envelope binding the same message. The service stores it between the
    parties' stable identities. The checks are aw's read_message for a sender
    with an address (main's scripts/e2e/user_paths.py)."""
    result = mail(reader, "show", "--message-id", message_id)
    shown = answer(result, "aweb mail show --message-id")
    if len(shown["messages"]) != 1:
        raise AssertionError(f"show --message-id answered {shown}")
    message = shown["messages"][0]
    expected = dict(
        message_id=message_id,
        conversation_id=conversation,
        subject=subject,
        body=body,
        content_mode="encrypted_v2" if encrypted else "legacy_plaintext_v1",
        verification_status="verified",
        from_address=author["address"],
    )
    got = {key: message.get(key) for key in expected}
    got["subject"] = message.get("subject") or ""
    if got != expected:
        raise AssertionError(
            f"read {got}, expected {expected}; "
            f"{sender_discovery(reader, author, message_id, message, result.stderr)}"
        )
    if encrypted:
        proof = message.get("encrypted_envelope") or {}
        if proof.get("kind") != "mail":
            raise AssertionError(f"the envelope is {proof}")
    else:
        proof = json.loads(message.get("signed_payload") or "{}")
    if (proof.get("message_id"), proof.get("conversation_id")) != (
        message_id,
        conversation,
    ):
        raise AssertionError(f"the message's proof binds {proof}")
    # A global party is stored by its stable identity: the sender's did:aw
    # (mail_send.py, sender_did) and the address's (mail_target_decision.py,
    # _did).
    row = message_row(message_id)
    if (row["from_did"], row["to_did"]) != (author["did_aw"], reader["did_aw"]):
        raise AssertionError(f"the service stores the message as {row}")
    if encrypted:
        encrypted_row(message_id, subject, body)
    return message


def mail_global_send_by_address():
    """Two global identities, each with its own address, team and namespace on
    one server, mail each other by address: send --to-address, the reply and
    its reply, plain and then encrypted, as aw's user-path flow does for its
    g1 and g2. Each read is the exact message, verified, from the sender's
    address; the encrypted conversation stores no plaintext."""
    first, second = global_member("g1"), global_member("g2")
    for member in (first, second):
        answer(key_command(member, "setup"), "aweb id encryption-key setup")
    flows = []
    for sender, receiver, mode in (
        (first, second, "--plaintext"),
        (second, first, "--e2ee"),
    ):
        encrypted = mode == "--e2ee"
        subject = f"global {sender['alias']} to {receiver['alias']} {mode}"
        body = f"{subject}/{uuid.uuid4().hex}"
        sent = send(
            sender,
            mode,
            "--to-address",
            receiver["address"],
            "--subject",
            subject,
            body=body,
        )
        conversation = sent["conversation_id"]
        global_read(
            receiver, sender, sent["message_id"], conversation, subject, body, encrypted
        )
        replied = answer(
            mail(
                receiver,
                "reply",
                sent["message_id"],
                "--body-file",
                body_file(body + "/reply"),
            ),
            "aweb mail reply",
        )
        if replied["conversation_id"] != conversation:
            raise AssertionError(f"the reply went to {replied}")
        global_read(
            sender,
            receiver,
            replied["message_id"],
            conversation,
            f"Re: {subject}",
            body + "/reply",
            encrypted,
        )
        continued = answer(
            mail(
                sender,
                "reply",
                replied["message_id"],
                "--body-file",
                body_file(body + "/continuation"),
            ),
            "aweb mail reply",
        )
        global_read(
            receiver,
            sender,
            continued["message_id"],
            conversation,
            f"Re: {subject}",
            body + "/continuation",
            encrypted,
        )
        flows.append(
            dict(
                sender=sender["address"],
                receiver=receiver["address"],
                mode=mode,
                conversation=conversation,
                messages=[
                    sent["message_id"],
                    replied["message_id"],
                    continued["message_id"],
                ],
            )
        )
    return dict(members=[first["address"], second["address"]], flows=flows)


def served(member):
    """The member's namespace routes its addresses to this stack's server: the
    member's home, the namespace's controller, sets the server's origin as the
    namespace's delivery origin, as aw's user-path actors do (main's
    scripts/e2e/user_paths.py, provision). A contact is bound through that
    route."""
    answered = answer(
        aweb(
            "--json",
            "--identity-home",
            member["home"],
            "org",
            "set-delivery-origin",
            "--namespace",
            member["domain"],
            "--origin",
            SERVICE_ORIGIN,
            env=member.get("env"),
        ),
        "aweb org set-delivery-origin",
    )
    if (answered.get("domain"), answered.get("origin")) != (
        member["domain"],
        SERVICE_ORIGIN,
    ):
        raise AssertionError(f"set-delivery-origin answered {answered}")
    return member


def local_teammate(member, alias):
    """A connected local member of the global member's own team, made as
    seat() makes one: the global member's home owns the team and is its
    namespace's root."""
    flags = ["--json", "--identity-home", member["home"]]
    team = dict(
        owner=flags,
        root=[*flags, "id", "child", "--as-root", "--domain", member["domain"]],
        domain=member["domain"],
        team_id=member["team_id"],
    )
    home = str(WORK / "aweb" / f"{member['alias']}-{alias}")
    joined = joining(team, home, alias)
    admitted(team, joined)
    connect(home, member["team_id"])
    return dict(
        home=home,
        alias=alias,
        did=joined["did"],
        domain=member["domain"],
        team_id=member["team_id"],
        env=member["env"],
    )


def inbound_mode(member, *mode):
    """aweb inbound-mode through the member's home: shown, or set to mode."""
    return answer(
        aweb(
            "--json",
            "--identity-home",
            member["home"],
            "--team",
            member["team_id"],
            "inbound-mode",
            *mode,
            env=member.get("env"),
        ),
        "aweb inbound-mode",
    )


def policy_set(member, mode, stored):
    """The member's delivery policy set to mode: the command answers stored,
    the policy shown again is stored, and the service holds it for the
    member's address."""
    answered = inbound_mode(member, mode)
    shown = inbound_mode(member)
    row = server_row(
        "SELECT inbound_mode FROM aweb.agents WHERE address = $1 AND deleted_at IS NULL",
        member["address"],
    )
    got = (answered.get("inbound_mode"), shown.get("inbound_mode"), row)
    if got != (stored, stored, {"inbound_mode": stored}):
        raise AssertionError(f"inbound-mode {mode}: answered, shown and stored {got}")
    return shown


POLICY_TABLES = ("aweb.messages", *CHAT_TABLES)


def refused_delivery(sender, receiver, kind, status, reason):
    """sender's mail or chat to receiver's address refused by the service at
    status with reason, exit 2, and nothing stored: the message and chat
    tables are as they were (aw's refused, main's scripts/e2e/user_paths.py,
    checks the receiver's reads)."""
    body = f"refused {reason} {kind} {secrets.token_hex(8)}"
    if kind == "mail":
        args = ["mail", "send", "--to-address", receiver["address"]]
        args += ["--subject", reason]
    else:
        args = ["chat", "send-and-leave", receiver["address"]]
    before = store_digests(POLICY_TABLES)
    result = aweb(
        "--json",
        "--identity-home",
        sender["home"],
        "--team",
        sender["team_id"],
        *args,
        "--body-file",
        body_file(body),
        env=sender.get("env"),
    )
    error = refusal(result, f"aweb {args[0]} {args[1]}")
    if (error.get("http_status"), error.get("reason")) != (status, reason):
        raise AssertionError(
            f"aweb {args[0]} {args[1]} to {receiver['address']} refused with {error}, "
            f"not {status} {reason}"
        )
    if store_digests(POLICY_TABLES) != before:
        raise AssertionError(f"a refused {kind} changed the store")
    return dict(kind=kind, exit=2, error=error)


def delivered_read(sender, receiver, subject):
    """sender's mail to receiver's address, read through receiver's exact read:
    the same message, verified, from sender."""
    body = f"{subject}/{secrets.token_hex(8)}"
    sent = send(
        sender, "--to-address", receiver["address"], "--subject", subject, body=body
    )
    shown = answer(
        mail(receiver, "show", "--message-id", sent["message_id"]),
        "aweb mail show --message-id",
    )
    messages = shown.get("messages") or []
    got = [
        {
            key: m.get(key)
            for key in ("message_id", "body", "from_alias", "verification_status")
        }
        for m in messages
    ]
    expected = [
        dict(
            message_id=sent["message_id"],
            body=body,
            from_alias=sender["alias"],
            verification_status="verified",
        )
    ]
    if got != expected:
        raise AssertionError(f"{receiver['alias']} read {got}, expected {expected}")
    return sent["message_id"]


def inbound_mode_team_and_contacts_admits_a_teammate():
    """Under team-and-contacts a verified teammate's mail by address is
    delivered: aw's same-team control (main's scripts/e2e/user_paths.py,
    same_team_policy)."""
    member = served(global_member("policy"))
    teammate = local_teammate(member, "mate")
    policy = policy_set(member, "team-and-contacts", "team_and_contacts")
    message = delivered_read(teammate, member, "a teammate under team-and-contacts")
    return dict(member=member["address"], policy=policy, message_id=message)


def inbound_mode_contacts_only_refuses_a_non_contact():
    """Under contacts-only another namespace's member that is no contact is
    refused, mail and chat alike, with the service's 403
    recipient_policy_rejected, and nothing is stored: aw's contacts-only
    control (main's scripts/e2e/user_paths.py, contacts_only)."""
    receiver = served(global_member("guarded"))
    sender = local_teammate(served(global_member("outsider")), "stranger")
    policy = policy_set(receiver, "contacts-only", "contacts_only")
    refused = [
        refused_delivery(sender, receiver, kind, 403, "recipient_policy_rejected")
        for kind in ("mail", "chat")
    ]
    return dict(receiver=receiver["address"], policy=policy, refused=refused)


def contact_rows(owner, address):
    """The service's contact rows for address that owner's home made."""
    row = server_row(
        "SELECT json_agg(json_build_object('status', status, 'reference_type', "
        "reference_type, 'contact_did_aw', contact_did_aw, 'label', label)) AS rows "
        "FROM aweb.contacts WHERE owner_did IN ($1, $2) AND contact_address = $3",
        owner["did"],
        owner["did_aw"],
        address,
    )
    return json.loads(row["rows"] or "[]")


def contacts(owner, *args):
    return answer(
        aweb(
            "--json",
            "--identity-home",
            owner["home"],
            "--team",
            owner["team_id"],
            "contacts",
            *args,
            env=owner.get("env"),
        ),
        "aweb contacts " + args[0],
    )


def contacts_admit_under_contacts_only_until_removed():
    """Under contacts-only an exact active contact is admitted and a removed
    one is refused again (identity-messaging-contract.md:90-123): the
    receiver's contacts add binds the sender's address to its did:aw, the
    sender's mail is then delivered verified, and contacts remove deletes the
    binding and the sender is refused as before. This proves removal; it
    claims nothing about an address rebound to another identity."""
    receiver = served(global_member("keeper"))
    sender = served(global_member("friend"))
    policy = policy_set(receiver, "contacts-only", "contacts_only")
    before = refused_delivery(
        sender, receiver, "mail", 403, "recipient_policy_rejected"
    )
    added = contacts(receiver, "add", sender["address"], "--label", "friend")
    if added.get("contact_address") != sender["address"]:
        raise AssertionError(f"contacts add answered {added}")
    bound = contact_rows(receiver, sender["address"])
    expected = [
        dict(
            status="active",
            reference_type="identity",
            contact_did_aw=sender["did_aw"],
            label="friend",
        )
    ]
    if bound != expected:
        raise AssertionError(
            f"the service stores the contact as {bound}, not {expected}"
        )
    listed = [
        c.get("contact_address")
        for c in contacts(receiver, "list").get("contacts") or []
    ]
    if listed != [sender["address"]]:
        raise AssertionError(f"contacts list answered {listed}")
    message = global_read_by_address(sender, receiver)
    contacts(receiver, "remove", sender["address"])
    if contact_rows(receiver, sender["address"]) != []:
        raise AssertionError("contacts remove left the contact stored")
    if contacts(receiver, "list").get("contacts"):
        raise AssertionError("contacts list still names a contact")
    after = refused_delivery(sender, receiver, "mail", 403, "recipient_policy_rejected")
    return dict(
        receiver=receiver["address"],
        policy=policy,
        refused_before=before,
        contact=bound,
        message_id=message,
        refused_after=after,
    )


def global_read_by_address(sender, receiver):
    """A plain mail from one global member to another's address, read as the
    global case reads it (global_read)."""
    subject = f"admitted {secrets.token_hex(4)}"
    body = f"{subject}/{secrets.token_hex(8)}"
    sent = send(
        sender,
        "--plaintext",
        "--to-address",
        receiver["address"],
        "--subject",
        subject,
        body=body,
    )
    global_read(
        receiver,
        sender,
        sent["message_id"],
        sent["conversation_id"],
        subject,
        body,
        False,
    )
    return sent["message_id"]


def nonresident(name):
    """An addressed global identity whose namespace routes to this server but
    which never joined a team or connected: no identity resident there, as
    aw's nonresident actor (main's scripts/e2e/user_paths.py, provision)."""
    domain = f"global-{secrets.token_hex(6)}.test"
    home = str(WORK / "aweb" / name)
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
    publish_txt(prepared["dns_name"], prepared["dns_value"])
    created = once_served(
        flags,
        ["id", "create", "--name", name, "--domain", domain],
        prepared["dns_value"],
    )
    member = dict(
        home=home,
        alias=name,
        domain=domain,
        address=f"{domain}/{name}",
        did_aw=created["did_aw"],
        env=ACROSS_NAMESPACES,
    )
    return served(member)


def mail_and_chat_to_a_nonresident_refused():
    """Mail and chat to an address that routes to this server but has no
    resident identity are refused with the service's 404
    recipient_identity_not_found, and nothing is stored: aw's nonresident
    control (main's scripts/e2e/user_paths.py, controls)."""
    sender = served(global_member("seeker"))
    absent = nonresident("absent")
    refused = [
        refused_delivery(sender, absent, kind, 404, "recipient_identity_not_found")
        for kind in ("mail", "chat")
    ]
    return dict(recipient=absent["address"], refused=refused)


def chat_reads(session_id):
    """Which messages of the session the service records read, by whom and
    when."""
    row = server_row(
        "SELECT json_agg(json_build_object('message_id', message_id, 'did', did, "
        "'read_at', read_at::text) ORDER BY message_id) AS reads "
        "FROM aweb.chat_message_reads WHERE session_id = $1::uuid",
        session_id,
    )
    return json.loads(row["reads"] or "[]")


def chat_repeat_digests(session_id, did):
    """The chat tables as store_digests reads them, less what an exact repeat
    read may move: the read position, time and stream number of the reader's
    own receipt for the session (messaging/chat.py, mark_messages_read), and
    that session's last_seq, from which the receipt's update takes its
    number. The receipt's row, session, did and agent, every other field and
    row of the sessions, and every other receipt are read whole."""

    def digest(rows):
        return (
            "(SELECT jsonb_build_object('rows', count(*), 'digest', "
            "md5(COALESCE(string_agg(x, '' ORDER BY x), ''))) "
            f"FROM ({rows}) r)"
        )

    fields = [
        digest(f"SELECT row_to_json(t)::text AS x FROM {table} t") + f" AS s{index}"
        for index, table in enumerate(
            ("aweb.chat_participants", "aweb.chat_messages", "aweb.chat_message_reads")
        )
    ]
    fields.append(
        digest(
            "SELECT CASE WHEN session_id = $1::uuid "
            "THEN (to_jsonb(t) - 'last_seq')::text ELSE row_to_json(t)::text END AS x "
            "FROM aweb.chat_sessions t"
        )
        + " AS sessions"
    )
    fields.append(
        digest(
            "SELECT row_to_json(t)::text AS x FROM aweb.chat_read_receipts t "
            "WHERE NOT (session_id = $1::uuid AND did = $2)"
        )
        + " AS receipts"
    )
    fields.append(
        digest(
            "SELECT (to_jsonb(t) - ARRAY['last_read_message_id', 'last_read_at', "
            "'seq'])::text AS x FROM aweb.chat_read_receipts t "
            "WHERE session_id = $1::uuid AND did = $2"
        )
        + " AS receipt"
    )
    return server_row("SELECT " + ", ".join(fields), session_id, did)


def chat_repeat_then_refused(member, bystander, session, first, second, reads):
    """The member's repeat of an exact chat read marks nothing new, then a
    teammate outside the session is refused exactly as for a missing session.

    The repeat marks 0, the contract's promise (aweb-sot.md:1123: exactly the
    presented ids are marked), and leaves every recorded message read (its
    time included) and the chat tables as they were, but for the reader's
    receipt for the session and that session's last_seq. The exact-id read
    stamps the receipt on every call (messaging/chat.py, mark_messages_read),
    and the receipt's update trigger allocates it a new stream number from
    the session's last_seq (migrations/aweb/001_initial.sql,
    assign_chat_session_seq; aweb-sot.md:1122; test_chat_session_seq.py);
    only the read_receipt wake is conditional on a newly marked message
    (aw-hooks-sot.md:199-202). The refused reads,
    against a baseline taken after the repeat, change no chat table at all,
    the receipt and last_seq included, and not the bystander's home."""
    repeat_before = (chat_repeat_digests(session, member["did"]), reads)
    again = answer(
        aweb(
            *chat_args(member, "read", "--session-id", session, "--message-id", first)
        ),
        "aweb chat read, repeated",
    )
    repeat_after = (chat_repeat_digests(session, member["did"]), chat_reads(session))
    if again["messages_marked"] != 0 or repeat_after != repeat_before:
        raise AssertionError(
            f"a repeat chat read answered {again}; "
            f"the store went from {repeat_before} to {repeat_after}"
        )
    absent = str(uuid.uuid4())
    standing_cached(bystander)
    refused_before = store_digests(CHAT_TABLES)
    bystander_home = home_bytes(bystander["home"])
    not_found = same_not_found(
        aweb(
            *chat_args(
                bystander, "read", "--session-id", session, "--message-id", second
            )
        ),
        session,
        aweb(
            *chat_args(
                bystander, "read", "--session-id", absent, "--message-id", second
            )
        ),
        absent,
    )
    if (
        store_digests(CHAT_TABLES) != refused_before
        or home_bytes(bystander["home"]) != bystander_home
    ):
        raise AssertionError(
            "a refused chat read changed the store or the reader's home"
        )
    return again, not_found


def chat_read_and_extend_wait():
    """aweb chat read marks one exact message of a session read for the
    reader, and a repeat marks nothing; a teammate outside the session is
    refused exactly as for a session that does not exist, and nothing
    changes. aweb chat extend-wait answers in the existing session with that
    teammate, flagged as asking them to wait, and with no session refuses
    without starting one."""
    member, sender, bystander = correspondents("chat-reader", "bystander")
    started = answer(
        aweb(
            *chat_args(
                sender,
                "send-and-leave",
                member["alias"],
                "--body-file",
                body_file("c1"),
            )
        ),
        "aweb chat send-and-leave",
    )
    session = started["session_id"]
    answer(
        aweb(
            *chat_args(
                sender, "send", "--session-id", session, "--body-file", body_file("c2")
            )
        ),
        "aweb chat send --session-id",
    )
    first, second = [row["message_id"] for row in chat_rows(session)]
    marked = answer(
        aweb(
            *chat_args(member, "read", "--session-id", session, "--message-id", first)
        ),
        "aweb chat read",
    )
    reads = chat_reads(session)
    if marked["messages_marked"] != 1 or [
        (r["message_id"], r["did"]) for r in reads
    ] != [(first, member["did"])]:
        raise AssertionError(f"chat read answered {marked}; the store reads {reads}")
    _, not_found = chat_repeat_then_refused(
        member, bystander, session, first, second, reads
    )
    # The member asks the sender to keep waiting, in their session.
    extended = answer(
        aweb(
            *chat_args(
                member,
                "extend-wait",
                sender["alias"],
                "--body-file",
                body_file("one more minute"),
            )
        ),
        "aweb chat extend-wait",
    )
    if extended["session_id"] != session:
        raise AssertionError(f"extend-wait went to {extended}, not {session}")
    last = server_row(
        "SELECT from_alias, body, hang_on FROM aweb.chat_messages "
        "WHERE session_id = $1::uuid ORDER BY created_at DESC LIMIT 1",
        session,
    )
    if last != {
        "from_alias": member["alias"],
        "body": "one more minute",
        "hang_on": True,
    }:
        raise AssertionError(f"the session's last message is {last}")
    # With no session with the bystander there is nothing to extend.
    before = store_digests(CHAT_TABLES)
    refused = aweb(
        *chat_args(
            member, "extend-wait", bystander["alias"], "--body-file", body_file("never")
        )
    )
    if refused.returncode == 0 or store_digests(CHAT_TABLES) != before:
        raise AssertionError(
            f"extend-wait with no session: {refused.returncode} {refused.stdout}"
        )
    return dict(
        session=session,
        marked=marked,
        reads=reads,
        refused_non_participant_as_missing=not_found,
        extended=extended,
        refused_without_a_session=dict(exit=refused.returncode, stdout=refused.stdout),
    )


def shell_quoted(value):
    """value single-quoted as the wake notice quotes the command and home
    (packages/channel-core/src/terminal.ts, quotedAbsolutePath)."""
    return "'" + value.replace("'", "'\\''") + "'"


def chat_pending_and_held_recovery():
    """chat pending lists every pending session of the member and changes
    nothing: a session sealed to a key the member has lost keeps its row,
    blank with encryption_key_missing, beside the readable ones, plain and
    encrypted (aw's partial list, cli/go/cmd/aw/e2ee_rotation_real_test.go:
    346-360). The command a held or session-less chat notice teaches,
    `<command> --identity-home <home> chat pending`
    (packages/channel-core/src/terminal.ts:286-291), run through a shell as
    typed with this exact binary, lists the sessions each with its history
    hint, and the hinted read, run with the same binary and home, opens the
    session's message verified."""
    member, plain_sender, lost_sender, sealed_sender = correspondents(
        "pending", "lost", "sealed"
    )
    first = answer(key_command(member, "setup"), "aweb id encryption-key setup")

    def started(sender, body, *flags):
        return answer(
            aweb(
                *chat_args(
                    sender,
                    "send-and-leave",
                    member["alias"],
                    *flags,
                    "--body-file",
                    body_file(body),
                )
            ),
            "aweb chat send-and-leave",
        )["session_id"]

    plain_body = f"pending plain {secrets.token_hex(8)}"
    lost_body = f"pending lost {secrets.token_hex(8)}"
    sealed_body = f"pending sealed {secrets.token_hex(8)}"
    plain = started(plain_sender, plain_body)
    lost = started(lost_sender, lost_body, "--e2ee")
    rotated = answer(key_command(member, "rotate"), "aweb id encryption-key rotate")
    if rotated["key_id"] == first["key_id"]:
        raise AssertionError(f"rotate answered {rotated} after {first}")
    sealed = started(sealed_sender, sealed_body, "--e2ee")
    # The member loses the key the first sealed chat was sent to.
    Path(first["private_key_path"]).unlink()
    before = store_digests(CHAT_TABLES)
    listed = answer(aweb(*chat_args(member, "pending")), "aweb chat pending")
    got = {
        row["session_id"]: (
            row.get("last_message"),
            row.get("last_from"),
            row.get("last_decrypt_error"),
        )
        for row in listed.get("pending") or []
    }
    expected = {
        plain: (plain_body, plain_sender["alias"], None),
        lost: ("", lost_sender["alias"], "encryption_key_missing"),
        sealed: (sealed_body, sealed_sender["alias"], None),
    }
    if got != expected or len(listed["pending"]) != len(expected):
        raise AssertionError(f"chat pending listed {got}, expected {expected}")
    # The held notice's command, typed into a shell.
    taught = f"{shell_quoted(AWEB)} --identity-home {shell_quoted(member['home'])} chat pending"
    recovery = subprocess.run(
        ["/bin/sh", "-c", taught],
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )
    if recovery.returncode != 0:
        raise AssertionError(
            f"{taught} exited {recovery.returncode}: {recovery.stdout}{recovery.stderr}"
        )
    hints = {
        session: f'Run "aweb chat history --session-id {session}"'
        for session in expected
    }
    missing = [
        text
        for text in ["CHATS: 3 unread conversation(s)", *hints.values()]
        if text not in recovery.stdout
    ]
    if missing:
        raise AssertionError(f"{taught} printed {recovery.stdout!r}, without {missing}")
    if store_digests(CHAT_TABLES) != before:
        raise AssertionError("chat pending changed the chat store")
    # The read each readable hint teaches, with the same binary and home.
    opened = {}
    for session, body, sender, encrypted in [
        (plain, plain_body, plain_sender, False),
        (sealed, sealed_body, sealed_sender, True),
    ]:
        read = answer(
            aweb(
                "--identity-home",
                member["home"],
                "chat",
                "history",
                "--session-id",
                session,
                "--json",
            ),
            "aweb chat history --session-id",
        )
        rows = [
            (m.get("body"), m.get("verification_status"))
            for m in read.get("messages") or []
        ]
        if rows != [(body, "verified")]:
            raise AssertionError(f"the hinted read of {session} answered {rows}")
        (message,) = chat_rows(session)
        history_read(
            member, sender, member, session, message["message_id"], body, encrypted
        )
        opened[session] = message["message_id"]
    return dict(
        pending=listed,
        recovery_command=taught,
        recovery_stdout=recovery.stdout,
        opened=opened,
    )


def body_file(body):
    path = WORK / "aweb" / f"chat-{os.getpid()}-{abs(hash(body))}.md"
    path.write_text(body + "\n")
    return str(path)


def chat_args(member, *args):
    return [
        "--json",
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
        "chat",
        *args,
    ]


def chat_rows(session_id):
    """A chat session's messages as the service stores them, oldest first."""
    row = server_row(
        "SELECT json_agg(json_build_object('message_id', message_id, 'from', from_alias, "
        "'body', body, 'leaving', sender_leaving) ORDER BY created_at) AS messages "
        "FROM aweb.chat_messages WHERE session_id = $1::uuid",
        session_id,
    )
    return json.loads(row["messages"] or "[]")


def bound_message_id(reply, row, command):
    """The command's answered message ID, which must be the stored row's."""
    message_id = reply.get("message_id") if isinstance(reply, dict) else None
    if not message_id:
        raise AssertionError(f"{command} answered no message_id: {reply}")
    if message_id != row["message_id"]:
        raise AssertionError(
            f"{command} answered message {message_id}, but the service stores it as {row['message_id']}"
        )
    return message_id


@contextlib.contextmanager
def launched(args):
    """A process running args; whatever happens while it is in use, it is
    stopped if still running, its pipes are closed, and it is reaped before
    the next case."""
    # Popen's own context closes both pipes and waits for the process.
    with subprocess.Popen(
        args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    ) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.kill()


def printed_lines(process):
    """A queue of the process's stdout lines as it prints them, ended by
    None when its stdout closes."""
    lines = queue.Queue()

    def pump():
        for line in process.stdout:
            lines.put(line)
        lines.put(None)

    threading.Thread(target=pump, daemon=True).start()
    return lines


def next_event(lines, process, what, predicate, seen, timeout=30):
    """The first event the stream prints that matches predicate, within
    timeout seconds; every event read is kept in seen."""
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(
                f"no {what} within {timeout}s; the stream printed {seen}"
            )
        try:
            line = lines.get(timeout=remaining)
        except queue.Empty:
            continue
        if line is None:
            raise AssertionError(
                f"the stream ended before {what}: exit {process.wait()}, "
                f"stderr {process.stderr.read()!r}; it printed {seen}"
            )
        event = json.loads(line)
        seen.append(event)
        if predicate(event):
            return event


def events_stream_wakes_and_the_reply_continues():
    """A teammate uses a live event to find a message, reads it and answers
    in the same conversation, for mail and for chat. The member listens
    with aweb events stream --json; once the stream prints its connected
    event the sender sends one mail and one chat. The mail event is matched
    to the sent message by its ID and conversation, and the chat event, which
    names a session and no message, by its session. The member reads the
    original by those IDs through mail show or chat history, where its sender
    and content are verified, and replies
    with mail reply or chat send --session-id; the sender reads the reply
    verified and reads both messages, oldest first, in the conversation
    (mail show --conversation-id) or the session (chat history). The event
    gives identifiers only: verification is the durable reads'. One
    connected stream makes no exactly-once claim across reconnects."""
    member, sender = correspondents("woken")
    sender = dict(sender, domain=member["domain"])
    args = [
        AWEB,
        "--json",
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
        "events",
        "stream",
        "--timeout",
        "120",
    ]
    seen = []
    with launched(args) as stream:
        lines = printed_lines(stream)
        connected = next_event(
            lines,
            stream,
            "connected event",
            lambda e: e.get("type") == "connected",
            seen,
        )
        # Mail: the event finds the message and its conversation.
        subject = f"woken {secrets.token_hex(4)}"
        body = f"mail {secrets.token_hex(8)}"
        sent = send(sender, "--to", member["alias"], "--subject", subject, body=body)
        mail_event = next_event(
            lines,
            stream,
            f"actionable_mail for {sent['message_id']}",
            lambda e: (
                e.get("type") == "actionable_mail"
                and e.get("message_id") == sent["message_id"]
            ),
            seen,
        )
        conversation = mail_event.get("conversation_id") or sent["conversation_id"]
        if conversation != sent["conversation_id"]:
            raise AssertionError(f"the mail event names {mail_event}, not {sent}")
        exact_read(
            member,
            sender,
            member,
            mail_event["message_id"],
            conversation,
            subject,
            body,
        )
        replied = answer(
            mail(
                member,
                "reply",
                mail_event["message_id"],
                "--body-file",
                body_file(body + "/reply"),
            ),
            "aweb mail reply",
        )
        if replied["conversation_id"] != conversation:
            raise AssertionError(f"the reply went to {replied}")
        exact_read(
            sender,
            member,
            sender,
            replied["message_id"],
            conversation,
            f"Re: {subject}",
            body + "/reply",
        )
        thread = answer(
            mail(sender, "show", "--conversation-id", conversation),
            "aweb mail show --conversation-id",
        )
        read_back = [(m.get("message_id"), m.get("body")) for m in thread["messages"]]
        if read_back != [
            (sent["message_id"], body),
            (replied["message_id"], body + "/reply"),
        ]:
            raise AssertionError(f"the sender read the conversation as {read_back}")
        # Chat: the event finds the message and its session.
        chat_body = f"chat {secrets.token_hex(8)}"
        started = answer(
            aweb(
                *chat_args(
                    sender,
                    "send-and-leave",
                    member["alias"],
                    "--body-file",
                    body_file(chat_body),
                )
            ),
            "aweb chat send-and-leave",
        )
        # A chat event names its session, not a message
        # (server/src/aweb/routes/events.py, _current_actionable_chat): the
        # member finds the message by reading the session it names.
        chat_event = next_event(
            lines,
            stream,
            f"actionable_chat for session {started['session_id']}",
            lambda e: (
                e.get("type") == "actionable_chat"
                and e.get("session_id") == started["session_id"]
            ),
            seen,
        )
        session = chat_event["session_id"]
        found = answer(chat_history(member, session), "aweb chat history")
        (first,) = chat_rows(session)
        listed = [
            (m.get("message_id"), m.get("body"), m.get("verification_status"))
            for m in found.get("messages") or []
        ]
        if listed != [(first["message_id"], chat_body, "verified")]:
            raise AssertionError(f"the member read the event's session as {listed}")
        history_read(member, sender, member, session, first["message_id"], chat_body)
        answered = answer(
            aweb(
                *chat_args(
                    member,
                    "send",
                    "--session-id",
                    session,
                    "--body-file",
                    body_file(chat_body + "/reply"),
                )
            ),
            "aweb chat send --session-id",
        )
        rows = chat_rows(session)
        if [(r["from"], r["body"]) for r in rows] != [
            (sender["alias"], chat_body),
            (member["alias"], chat_body + "/reply"),
        ]:
            raise AssertionError(f"the service stores {rows} for the session")
        reply_id = bound_message_id(answered, rows[1], "aweb chat send --session-id")
        history_read(sender, member, sender, session, reply_id, chat_body + "/reply")
        whole = answer(chat_history(sender, session), "aweb chat history")
        ordered = [(m.get("message_id"), m.get("body")) for m in whole["messages"]]
        if ordered != [
            (first["message_id"], chat_body),
            (reply_id, chat_body + "/reply"),
        ]:
            raise AssertionError(f"the sender read the session as {ordered}")
    return dict(
        connected=connected,
        mail_event=mail_event,
        mail_reply=replied,
        chat_event=chat_event,
        chat_reply=answered,
        events=seen,
    )


def chat_session_of(alias, body):
    """The session of the newest message alias sent with body."""
    return server_row(
        "SELECT session_id FROM aweb.chat_messages WHERE from_alias = $1 AND body = $2 "
        "ORDER BY created_at DESC LIMIT 1",
        alias,
        body,
    )


def chat_send_and_leave():
    """chat send-and-leave reaches the teammate in a new session, and the
    service stores the message as the sender's leaving one."""
    member, sender = correspondents("listener")
    sent = answer(
        aweb(
            *chat_args(
                sender,
                "send-and-leave",
                member["alias"],
                "--body-file",
                body_file("hello"),
            )
        ),
        "aweb chat send-and-leave",
    )
    rows = chat_rows(sent["session_id"])
    if len(rows) != 1 or (rows[0]["from"], rows[0]["body"], rows[0]["leaving"]) != (
        sender["alias"],
        "hello",
        True,
    ):
        raise AssertionError(f"the service stores {rows} for the session")
    return dict(member=member, sent=sent, rows=rows)


def chat_send():
    """chat send --session-id continues an exact session: the member's message
    joins the session the teammate started."""
    member, sender = correspondents("continuer")
    started = answer(
        aweb(
            *chat_args(
                sender,
                "send-and-leave",
                member["alias"],
                "--body-file",
                body_file("start"),
            )
        ),
        "aweb chat send-and-leave",
    )
    continued = answer(
        aweb(
            *chat_args(
                member,
                "send",
                "--session-id",
                started["session_id"],
                "--body-file",
                body_file("continued"),
            )
        ),
        "aweb chat send --session-id",
    )
    rows = chat_rows(started["session_id"])
    if [(row["from"], row["body"]) for row in rows] != [
        (sender["alias"], "start"),
        (member["alias"], "continued"),
    ]:
        raise AssertionError(f"the service stores {rows} for the session")
    bound_message_id(continued, rows[1], "aweb chat send --session-id")
    return dict(member=member, continued=continued, rows=rows)


def chat_send_and_wait():
    """chat send-and-wait waits in its session for the teammate's reply and
    answers with it; the teammate replies with chat send --session-id."""
    member, sender = correspondents("waiter")
    args = [
        AWEB,
        *chat_args(
            member,
            "send-and-wait",
            sender["alias"],
            "--wait",
            "90",
            "--body-file",
            body_file("ping"),
        ),
    ]
    with launched(args) as waiting:
        session = None
        for _ in range(300):
            session = chat_session_of(member["alias"], "ping")
            if session or waiting.poll() is not None:
                break
            time.sleep(0.2)
        if not session:
            raise AssertionError("send-and-wait never sent its message")
        replied = answer(
            aweb(
                *chat_args(
                    sender,
                    "send",
                    "--session-id",
                    session["session_id"],
                    "--body-file",
                    body_file("pong"),
                )
            ),
            "aweb chat send --session-id (the reply)",
        )
        out, err = waiting.communicate(timeout=120)
    waited = answer(
        subprocess.CompletedProcess(args, waiting.returncode, out, err),
        "aweb chat send-and-wait",
    )
    if waited["reply"] != "pong" or waited["session_id"] != session["session_id"]:
        raise AssertionError(f"send-and-wait answered {waited}")
    rows = chat_rows(session["session_id"])
    if [(row["from"], row["body"]) for row in rows] != [
        (member["alias"], "ping"),
        (sender["alias"], "pong"),
    ]:
        raise AssertionError(f"the service stores {rows} for the session")
    bound_message_id(replied, rows[1], "aweb chat send --session-id (the reply)")
    return dict(member=member, waited=waited, rows=rows)


def read_ids(*conversation_ids):
    """The IDs of the conversations' messages the service holds as read."""
    return set(
        server_row(
            "SELECT COALESCE(array_agg(message_id::text ORDER BY message_id), '{}') AS read "
            "FROM aweb.messages WHERE conversation_id = ANY(string_to_array($1, ',')::uuid[]) "
            "AND read_at IS NOT NULL",
            ",".join(conversation_ids),
        )["read"]
    )


def mail_inbox():
    """mail inbox lists the member's unread mail a page at a time, and after
    each page the service holds exactly the presented messages as read; its
    cursor, which its text continuation line carries with the selected home and
    team, continues the same listing without overlap."""
    member, sender = correspondents("inboxer")
    sent = [
        send(sender, "--to", member["alias"], "--subject", subject, body=subject)
        for subject in ("one", "two", "three")
    ]
    ids = [message["conversation_id"] for message in sent]
    if read_ids(*ids):
        raise AssertionError("mail was read before the listing")
    first = answer(mail(member, "inbox", "--limit", "2"), "aweb mail inbox --limit 2")
    presented = {message["message_id"] for message in first["messages"]}
    if (
        len(first["messages"]) != 2
        or len(presented) != 2
        or not first["has_more"]
        or not first["next_cursor"]
    ):
        raise AssertionError(f"a page of two answered {first}")
    if read_ids(*ids) != presented:
        raise AssertionError(
            f"after the first page the service holds {read_ids(*ids)} read, not {presented}"
        )
    rest = answer(
        mail(member, "inbox", "--limit", "2", "--cursor", first["next_cursor"]),
        "aweb mail inbox --cursor",
    )
    presented |= {message["message_id"] for message in rest["messages"]}
    if len(rest["messages"]) != 1 or rest["has_more"]:
        raise AssertionError(f"the continuation answered {rest}")
    if read_ids(*ids) != presented or presented != {m["message_id"] for m in sent}:
        raise AssertionError(
            f"after the listing the service holds {read_ids(*ids)} read, presented {presented}"
        )

    # --show-all keeps every message in the selection, so a cursor that is not
    # followed would repeat a page: follow the text continuation line.
    text = aweb(
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
        "mail",
        "inbox",
        "--show-all",
        "--limit",
        "2",
    )
    if text.returncode != 0:
        raise AssertionError(
            f"the text listing exited {text.returncode}: {text.stderr}"
        )
    lines = [
        line
        for line in text.stdout.splitlines()
        if line.startswith("Continue with: aweb mail inbox")
    ]
    if len(lines) != 1:
        raise AssertionError(
            f"the text listing has no continuation line: {text.stdout}"
        )
    continuation = shlex.split(lines[0].removeprefix("Continue with: aweb "))
    for flag, value in (
        ("--identity-home", member["home"]),
        ("--team", member["team_id"]),
        ("--limit", "2"),
    ):
        if (
            flag not in continuation
            or continuation[continuation.index(flag) + 1] != value
        ):
            raise AssertionError(
                f"the continuation line does not repeat {flag} {value}: {lines[0]}"
            )
    if "--show-all" not in continuation or "--cursor" not in continuation:
        raise AssertionError(
            f"the continuation line lacks --show-all or its cursor: {lines[0]}"
        )
    shown = [
        line.strip().removeprefix("Message ID: ")
        for line in text.stdout.splitlines()
        if line.strip().startswith("Message ID: ")
    ]
    if len(shown) != 2:
        raise AssertionError(f"the text page shows {shown}, not two messages")
    page_two = answer(aweb(*continuation, "--json"), "the text continuation line")
    listed = shown + [m["message_id"] for m in page_two["messages"]]
    if listed != [m["message_id"] for m in reversed(sent)] or page_two["has_more"]:
        raise AssertionError(f"the --show-all pages listed {listed}, sent {sent}")
    return dict(member=member, first=first, rest=rest, listed=listed)


def seat_files(home):
    """A grant seat's files as stored: its grant.yaml and its session key's
    did:key, read independently of aweb."""
    result = subprocess.run(
        [
            SERVER_PYTHON,
            "-c",
            "import base64,json,sys,yaml\n"
            "from pathlib import Path\n"
            "from awid.did import did_key_from_signing_key\n"
            "home=Path(sys.argv[1])\n"
            "pem=(home/'grant-signing.key').read_text().splitlines()\n"
            "assert pem[0]=='-----BEGIN ED25519 PRIVATE KEY-----', pem[0]\n"
            "seed=base64.b64decode(''.join(pem[1:-1]))\n"
            "grant=yaml.safe_load((home/'grant.yaml').read_text())\n"
            "print(json.dumps(dict(grant=grant,session_did=did_key_from_signing_key(seed))))",
            str(home),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return answer(result, "grant seat read-back")


def id_grant_mint():
    """A connected resident mints a grant: the seat holds aw's grant home under
    the standing marker, naming the verified service and team key, and the
    server holds the grant for the seat's own session key."""
    member = seat("resident")
    home = ["--json", "--identity-home", member["home"]]
    answer(
        aweb(
            *home,
            "team",
            "connect",
            "--service",
            SERVICE,
            "--team",
            member["team_id"],
        ),
        "aweb team connect",
    )
    out = WORK / "aweb" / "resident-grant-seat"
    minted = answer(
        aweb(
            *home,
            "--team",
            member["team_id"],
            "id",
            "grant",
            "mint",
            "--scope",
            "mail.read",
            "--ttl",
            "5m",
            "--label",
            "user-paths",
            "--out",
            str(out),
        ),
        "aweb id grant mint",
    )
    if (minted["team_id"], minted["out"], minted["alias"]) != (
        member["team_id"],
        str(out),
        member["alias"],
    ) or (minted["apps"], minted["skipped_apps"]) != ([], []):
        raise AssertionError(f"mint answered {minted}")
    names = sorted(os.listdir(out))
    if names != [
        "grant-registry.json",
        "grant-signing.key",
        "grant.yaml",
        "standing-home.json",
    ]:
        raise AssertionError(f"the grant seat holds {names}")
    files = seat_files(out)
    grant = files["grant"]
    pin = json.loads((out / "grant-registry.json").read_text())
    if pin != {"registry_url": REGISTRY, "identity_registry_url": REGISTRY}:
        raise AssertionError(
            f"the seat pins {pin}, not the resident's registry {REGISTRY}"
        )
    team = server_row(
        "SELECT team_did_key FROM aweb.teams WHERE team_id = $1", member["team_id"]
    )
    expected = dict(
        grant_id=minted["grant_id"],
        team_id=member["team_id"],
        aweb_url=SERVICE,
        team_did_key=team and team["team_did_key"],
    )
    if {key: grant.get(key) for key in expected} != expected:
        raise AssertionError(f"grant.yaml holds {grant}, want {expected}")
    if (grant["subject"]["alias"], grant["subject"]["did_key"]) != (
        member["alias"],
        member["did"],
    ):
        raise AssertionError(f"grant.yaml names subject {grant['subject']}")
    stored = server_row(
        "SELECT team_id, grant_did_key, scopes, label, revoked_at "
        "FROM aweb.identity_session_grants WHERE grant_id = $1::uuid",
        minted["grant_id"],
    )
    if stored != dict(
        team_id=member["team_id"],
        grant_did_key=files["session_did"],
        scopes=["mail.read"],
        label="user-paths",
        revoked_at=None,
    ):
        raise AssertionError(
            f"the server stores {stored} for the grant, not the seat's session key "
            f"{files['session_did']}"
        )
    return dict(seat=member, mint=minted, grant=grant, stored=stored)


def id_grant_list_show_revoke():
    """A resident lists, shows and revokes its own grant: each answer matches
    the server's stored grant, and the revoke's release is confirmed only
    when the server records the revocation."""
    member = seat("revoker")
    home = ["--json", "--identity-home", member["home"]]
    answer(
        aweb(
            *home,
            "team",
            "connect",
            "--service",
            SERVICE,
            "--team",
            member["team_id"],
        ),
        "aweb team connect",
    )
    team = ["--team", member["team_id"], "id", "grant"]
    minted = answer(
        aweb(
            *home,
            *team,
            "mint",
            "--scope",
            "mail.read",
            "--out",
            str(WORK / "aweb" / "revoker-grant-seat"),
        ),
        "aweb id grant mint",
    )
    grant_id = minted["grant_id"]
    listed = answer(aweb(*home, *team, "list"), "aweb id grant list")
    if [grant["grant_id"] for grant in listed["grants"]] != [grant_id]:
        raise AssertionError(f"list answered {listed}, not the one minted grant")
    shown = answer(aweb(*home, *team, "show", grant_id), "aweb id grant show")
    stored = server_row(
        "SELECT grant_did_key, scopes, revoked_at "
        "FROM aweb.identity_session_grants WHERE grant_id = $1::uuid",
        grant_id,
    )
    if (
        shown["grant_id"],
        shown["team_id"],
        shown["status"],
        shown["grant_did_key"],
        shown["scopes"],
    ) != (
        grant_id,
        member["team_id"],
        "active",
        stored and stored["grant_did_key"],
        ["mail.read"],
    ) or stored["revoked_at"] is not None:
        raise AssertionError(f"show answered {shown}; the server stores {stored}")
    revoked = answer(
        aweb(*home, *team, "revoke", grant_id, "--expect-subject", member["alias"]),
        "aweb id grant revoke",
    )
    release = revoked["release"]
    if (
        revoked["status"],
        revoked["grant_id"],
        release["effect"],
        release["team_id"],
        release["subject"]["alias"],
        release["subject"]["did"],
        release["target"],
        release["outcome"],
        release["code"],
        release["next_step"],
    ) != (
        "revoked",
        grant_id,
        "revoke_grant",
        member["team_id"],
        member["alias"],
        member["did"],
        {"grant_id": grant_id},
        "confirmed",
        "",
        "",
    ):
        raise AssertionError(f"revoke answered {revoked}")
    after = server_row(
        "SELECT revoked_at FROM aweb.identity_session_grants WHERE grant_id = $1::uuid",
        grant_id,
    )
    if not after or after["revoked_at"] is None:
        raise AssertionError(f"the server stores {after} after a confirmed revoke")
    repeated = answer(
        aweb(*home, *team, "revoke", grant_id), "aweb id grant revoke (repeat)"
    )
    if (repeated["revoked_at"], repeated["release"]["outcome"]) != (
        revoked["revoked_at"],
        "confirmed",
    ):
        raise AssertionError(
            f"a repeated revoke answered {repeated}, not the original revocation"
        )
    return dict(seat=member, list=listed, show=shown, revoke=revoked, stored=after)


def app_tables():
    """The server's app installation state, as counts and digests only."""
    tables = (
        "aweb.team_app_installs",
        "aweb.app_installation_requests",
        "aweb.app_event_subscriptions",
        "aweb.app_install_admin_audit",
    )
    fields = [
        f"(SELECT jsonb_build_object('rows', count(*), 'digest', "
        f"md5(COALESCE(string_agg(row_to_json(t)::text, '' "
        f"ORDER BY row_to_json(t)::text), ''))) FROM {table} t) AS s{index}"
        for index, table in enumerate(tables)
    ]
    return server_row("SELECT " + ", ".join(fields))


def tree(root):
    """Every entry under root with its mode and, for a file, its bytes."""
    root = Path(root)
    return {
        str(path.relative_to(root)): (
            path.stat().st_mode,
            path.read_bytes() if path.is_file() else None,
        )
        for path in root.rglob("*")
    }


def plugin_install_refusals():
    """A connected resident lists no apps. An executable plugin source is
    refused, and so is any install from the resident's own grant seat. Neither
    refusal changes the resident's home, the seat or the server's app state."""
    member = connected("app-resident")
    resident = [
        "--json",
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
    ]
    listed = answer(aweb(*resident, "plugin", "list"), "aweb plugin list")
    if listed != {"plugins": []}:
        raise AssertionError(f"a fresh resident lists {listed}")
    seat_home = WORK / "aweb" / "app-resident-grant-seat"
    minted = answer(
        aweb(
            *resident,
            "id",
            "grant",
            "mint",
            "--scope",
            "mail.read",
            "--ttl",
            "5m",
            "--out",
            str(seat_home),
        ),
        "aweb id grant mint",
    )
    refusals = (
        (
            "executable source",
            resident,
            "./aw-notes",
            "executable_plugin_refused",
        ),
        (
            "grant seat",
            ["--json", "--identity-home", str(seat_home)],
            "https://folio.example.test",
            "app_management_denied",
        ),
    )
    evidence = []
    for name, selector, source, code in refusals:
        before = (tree(member["home"]), tree(seat_home), app_tables())
        result = aweb(*selector, "plugin", "install", source)
        if result.returncode != 2:
            raise AssertionError(
                f"{name}: exit {result.returncode}, stdout {result.stdout!r}, "
                f"stderr {result.stderr!r}"
            )
        refused = json.loads(result.stdout)["error"]
        if refused["code"] != code:
            raise AssertionError(f"{name}: refused {refused}, want {code}")
        if (tree(member["home"]), tree(seat_home), app_tables()) != before:
            raise AssertionError(f"{name}: a refused install changed state")
        evidence.append(dict(refusal=name, error=refused, unchanged=True))
    for name in ("app-approvals.json", "plugins", "grants"):
        if (Path(member["home"]) / name).exists():
            raise AssertionError(
                f"the resident home holds {name} with no app installed"
            )
    return dict(seat=member, listed=listed, grant=minted["grant_id"], refusals=evidence)


def founder_prepared(label, env=None):
    """`aweb org prepare` for a fresh own domain, offline and without a terminal: the pending answer, its finish
    command as argv with the organisation's name, and the working directory create writes aweb-org.yaml into."""
    domain = f"{label}-{secrets.token_hex(6)}.test"
    home = str(WORK / "aweb" / f"{label}-founder")
    cwd = WORK / "aweb" / f"{label}-cwd"
    cwd.mkdir(mode=0o700, parents=True)
    prepared = answer(
        aweb(
            "--json",
            "org",
            "prepare",
            "--root-domain",
            domain,
            "--registry",
            REGISTRY,
            "--home",
            home,
            cwd=cwd,
            env=env,
        ),
        "aweb org prepare",
    )
    if (
        (prepared["status"], prepared["code"], prepared["registry_url"])
        != ("pending", "dns_pending", REGISTRY)
        or prepared["dns"]["name"] != f"_awid.{domain}"
        or prepared["finish_command"]
        != f"aweb org create --root-domain {domain} NAME --home '{home}'"
        or prepared["proof_requested"]
    ):
        raise AssertionError(f"org prepare answered {prepared}")
    finish = shlex.split(prepared["finish_command"])[1:]
    finish[4] = "founders"
    return domain, cwd, prepared, finish


def org_created(domain, cwd, finish, env=None):
    """The finish command's answer once DNS serves the published record.
    CoreDNS reloads within a second; until it serves the record the same command answers pending, exit 0, with
    nothing registered. Each answer is checked to be exactly that before the command runs again. -> the first other
    answer, and how many were pending."""
    deadline, pending = time.monotonic() + 30, 0
    while True:
        created = answer(
            aweb("--json", *finish, cwd=cwd, timeout=120, env=env), "aweb org create"
        )
        if created["status"] != "pending":
            return created, pending
        if (
            created["code"] != "dns_pending"
            or registry_get(f"/v1/namespaces/{domain}") is not None
        ):
            raise AssertionError(f"org create awaiting DNS answered {created}")
        pending += 1
        if time.monotonic() > deadline:
            raise AssertionError(f"DNS never served the record: {created}")
        time.sleep(0.5)


def org_own_domain_founding():
    """Alice founds her own domain's organisation through the published TXT. Before DNS serves it, the finish
    command answers pending with nothing registered; then it creates the organisation with the prepared founder,
    admin certificate and signed record, writes the starter aweb-org.yaml, and a rerun of the same command verifies
    the same original."""
    domain, cwd, prepared, finish = founder_prepared("found")
    early = answer(aweb("--json", *finish, cwd=cwd), "aweb org create (before DNS)")
    if (early["status"], early["code"]) != ("pending", "dns_pending"):
        raise AssertionError(f"org create before DNS answered {early}")
    if registry_get(f"/v1/namespaces/{domain}") is not None:
        raise AssertionError("a create before DNS registered the namespace")
    publish_txt(prepared["dns"]["name"], prepared["dns"]["value"])
    created, pending = org_created(domain, cwd, finish)
    originals = (
        "founder_id",
        "founder_key",
        "admin_team_id",
        "registry_url",
        "dns",
        "admin_certificate",
        "organisation",
    )
    if (created["status"], created["code"]) != ("created", "organisation_ready") or any(
        created[field] != prepared[field] for field in originals
    ):
        raise AssertionError(
            f"org create answered {created}, not the prepared original"
        )
    controller = re.search(
        r"controller=(did:key:\S+);", prepared["dns"]["value"]
    ).group(1)
    namespace = registry_get(f"/v1/namespaces/{domain}")
    if namespace is None or namespace["controller_did"] != controller:
        raise AssertionError(f"the registry holds the namespace as {namespace}")
    definition = (cwd / "aweb-org.yaml").read_text()
    if (
        f"organization: {domain}\n" not in definition
        or "teams:\n  admin: {}\n" not in definition
    ):
        raise AssertionError(f"the starter definition is {definition!r}")
    again = answer(
        aweb("--json", *finish, cwd=cwd, timeout=120), "aweb org create (rerun)"
    )
    if (again["status"], again["code"]) != ("created", "organisation_ready") or any(
        again[field] != created[field] for field in (*originals, "founder_chain")
    ):
        raise AssertionError(f"the rerun answered {again}, not the same original")
    return dict(
        prepared=prepared,
        before_dns=early,
        answers_awaiting_dns=pending,
        created=created,
        namespace=namespace,
        rerun=again,
    )


def org_proof_requested_refused():
    """With matching DNS, a create asking for creation proof refuses proof_unavailable (no producer exists) and
    registers nothing; the same finish command without the flag keeps that request and refuses the same."""
    domain, cwd, prepared, finish = founder_prepared("proof")
    publish_txt(prepared["dns"]["name"], prepared["dns"]["value"])
    answers = []
    for argv in ([*finish, "--prove-human"], finish):
        # Until DNS serves the record, the command answers the supported pending state, exit 0, keeping the proof
        # request and registering nothing; only that is waited out. Any other answer is judged as it stands.
        deadline = time.monotonic() + 30
        while True:
            result = aweb("--json", *argv, cwd=cwd, timeout=120)
            refused = json.loads(result.stdout)
            if refused.get("code") != "dns_pending":
                break
            pending = (
                refused.get("status"),
                refused.get("proof_requested"),
                refused.get("creation_grade"),
            )
            if result.returncode != 0 or pending != ("pending", True, "unproved"):
                raise AssertionError(
                    f"{' '.join(argv[:2])} awaiting DNS exited {result.returncode} with {refused}"
                )
            if registry_get(f"/v1/namespaces/{domain}") is not None:
                raise AssertionError("a create awaiting DNS registered the namespace")
            if time.monotonic() > deadline:
                raise AssertionError(f"DNS never served the record: {refused}")
            time.sleep(0.5)
        if result.returncode == 0 or (
            refused["status"],
            refused["code"],
            refused["proof_requested"],
            refused["creation_grade"],
        ) != ("pending", "proof_unavailable", True, "unproved"):
            raise AssertionError(
                f"{' '.join(argv[:2])} exited {result.returncode} with {refused}"
            )
        if registry_get(f"/v1/namespaces/{domain}") is not None:
            raise AssertionError("a create refused for proof registered the namespace")
        answers.append(dict(exit=result.returncode, answer=refused))
    return dict(prepared=prepared, refusals=answers)


CASES = {
    "aweb/version/head-build": head_build,
    "aweb/workspace/connect-and-status": workspace_connect_and_status,
    "aweb/id-create/in-a-prepared-namespace": id_create_in_a_prepared_namespace,
    "aweb/id-create/refused-before-the-record": id_create_refused_before_the_record,
    "aweb/id-team-create/in-a-prepared-namespace": id_team_create_in_a_prepared_namespace,
    "aweb/id-team-create/refused-without-the-controller": id_team_create_refused_without_the_controller,
    "aweb/id-team/register-and-set-server": id_team_register_and_set_server,
    "aweb/id-team/add-member": id_team_add_member,
    "aweb/id-team/fetch-cert": id_team_fetch_cert,
    "aweb/id-team/install-cert": id_team_install_cert,
    "aweb/id-exchange/agent-cross-issuer-admission": id_exchange_cross_issuer_admission,
    "aweb/id-team/list": id_team_list,
    "aweb/id-team/members": id_team_members,
    "aweb/who": who,
    "aweb/workspace/status-roster": workspace_status_roster,
    "aweb/id-team/remove-member": id_team_remove_member,
    "aweb/id-create/local": id_create_local,
    "aweb/id-create/no-address": id_create_no_address,
    "aweb/init/unsupported-zero-effects": init_unsupported_zero_effects,
    "aweb/id-human/init-without-a-terminal": id_human_init_without_a_terminal,
    "aweb/id-parent/request-as-a-person-without-a-terminal": id_parent_request_as_a_person_without_a_terminal,
    "aweb/encryption-key/setup": encryption_key_setup,
    "aweb/encryption-key/rotate": encryption_key_rotate,
    "aweb/encryption-key/show": encryption_key_show,
    "aweb/mail/show-conversation": mail_show_conversation,
    "aweb/mail/threads": mail_threads,
    "aweb/mail/unread-count": mail_unread_count,
    "aweb/mail/inbox": mail_inbox,
    "aweb/mail/send-reply-show": mail_send_reply_show,
    "aweb/mail/encrypted-send-reply-show": mail_encrypted_send_reply_show,
    "aweb/mail/global-send-by-address": mail_global_send_by_address,
    "aweb/mail/ack": mail_ack,
    "aweb/chat/history-plain-and-encrypted": chat_history_plain_and_encrypted,
    "aweb/chat/read-and-extend-wait": chat_read_and_extend_wait,
    "aweb/inbound-mode/team-and-contacts-admits-a-teammate": inbound_mode_team_and_contacts_admits_a_teammate,
    "aweb/inbound-mode/contacts-only-refuses-a-non-contact": inbound_mode_contacts_only_refuses_a_non_contact,
    "aweb/contacts/admit-under-contacts-only-until-removed": contacts_admit_under_contacts_only_until_removed,
    "aweb/mail/nonresident-refused": mail_and_chat_to_a_nonresident_refused,
    "aweb/chat/pending-and-held-recovery": chat_pending_and_held_recovery,
    "aweb/events/stream-wakes-and-the-reply-continues": events_stream_wakes_and_the_reply_continues,
    "aweb/chat/send-and-leave": chat_send_and_leave,
    "aweb/chat/send-and-wait": chat_send_and_wait,
    "aweb/chat/send": chat_send,
    "aweb/id-grant/mint": id_grant_mint,
    "aweb/id-grant/list-show-revoke": id_grant_list_show_revoke,
    "aweb/plugin/install-refusals": plugin_install_refusals,
    "aweb/org/own-domain-founding": org_own_domain_founding,
    "aweb/org/proof-requested-refused": org_proof_requested_refused,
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
