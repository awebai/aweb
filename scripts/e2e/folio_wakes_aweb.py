#!/usr/bin/env python3
"""The native aweb client on the folio-wakes stack, with real Folio and Tasks.

Members and their teams are made by aweb's own identity commands, and
install-admin is granted through the server's own CLI. All app state is made by
aweb's own commands: install with resident approval, refusals and grant mint
binding. The runner reads that state back, from the home and from the server,
and never writes it.
"""

import fcntl
import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from folio_wakes_barrier import holding, release
from folio_wakes_profile import REGISTRY, checked_profile

ROOT = Path(__file__).resolve().parents[2]
PROJECT = os.environ.get("FOLIO_WAKES_PROJECT", "abrm-folio")
SERVER = "https://folio-wakes.test:38000"
# The released apps, each at its own origin on the team server's address.
# Each is a deployment of its own at the lane's origin: it serves its manifest
# under its own app id (naapp-lib runtime/app.py
# _refuse_the_hosted_app_id_elsewhere).
TASKS = "https://folio-wakes.test:8766"
TASKS_APP_ID = "lane-tasks"
FOLIO = "https://folio-wakes.test:8767"
FOLIO_APP_ID = "lane-folio"
# The released apps this run installs and exercises: Tasks always, Folio
# unless the selection is Tasks alone.
SELECTED = os.environ.get("FOLIO_WAKES_NATIVE_APPS", "tasks,folio").split(",")
assert SELECTED in (["tasks"], ["tasks", "folio"]), SELECTED
WITH_FOLIO = "folio" in SELECTED
# The app the cross-app cases install a second time: Folio when it runs.
LAST = (FOLIO_APP_ID, FOLIO) if WITH_FOLIO else (TASKS_APP_ID, TASKS)
# Where the runner puts the apps' secret files and TLS, which their services
# mount read-only (folio-wakes-apps.compose.yml).
TASKS_SECRETS = Path("/tasks-secrets")
FOLIO_SECRETS = Path("/folio-secrets")
APPS_TLS = Path("/apps-tls")
ZONE = Path("/zones/test.zone")
WORK = Path(tempfile.mkdtemp(prefix="awfn-", dir="/tmp"))
COMPOSE = [
    "docker",
    "compose",
    "-p",
    PROJECT,
    "--project-directory",
    str(ROOT),
    "-f",
    str(ROOT / "scripts/e2e/folio-wakes.compose.yml"),
    "-f",
    str(ROOT / "scripts/e2e/folio-wakes-native.compose.yml"),
]
# The compose file's own inputs, as the wakes runner sets them, for the frozen
# client's Folio fixture, which this runner neither starts nor uses.
os.environ.setdefault("FOLIO_WAKES_ORIGIN", "https://folio-wakes.test:8765")
os.environ.setdefault("FOLIO_WAKES_APP_KEY_FILES", "{}")


# The released apps' services (folio-wakes-apps.compose.yml) name deployment
# values that exist only once the runner has made the resident's team, so only
# the runner's own commands for them load that file.
APPS_COMPOSE = COMPOSE + [
    "-f",
    str(ROOT / "scripts/e2e/folio-wakes-apps.compose.yml"),
]


def run(args, **kw):
    result = subprocess.run(args, text=True, capture_output=True, **kw)
    if result.returncode:
        raise AssertionError(f"{args[:4]} failed: {result.stderr}\n{result.stdout}")
    return result.stdout


def compose(*args):
    return run(COMPOSE + list(args))


def psql(sql):
    return compose(
        "exec", "-T", "postgres", "psql", "-U", "aweb", "-d", "aweb", "-Atc", sql
    ).strip()


# The members' homes belong to an ordinary user, as a resident's do, so a
# directory the resident cannot write is one aweb cannot write either.
MEMBER_UID = 10001


def aweb(*args):
    return subprocess.run(
        ["aweb", *args],
        capture_output=True,
        text=True,
        timeout=180,
        user=MEMBER_UID,
        group=MEMBER_UID,
        extra_groups=[],
        env=dict(os.environ, HOME=str(WORK)),
    )


def answer(result, command):
    if result.returncode != 0:
        raise AssertionError(
            f"{command} exited {result.returncode}: {result.stderr}\n{result.stdout}"
        )
    return json.loads(result.stdout)


def refusal(result, name):
    """The structured refusal of a command that must exit 2."""
    if result.returncode != 2:
        raise AssertionError(
            f"{name}: exit {result.returncode}, stdout {result.stdout!r}, stderr {result.stderr!r}"
        )
    return json.loads(result.stdout)["error"]


def tree(root):
    """Every entry under root with its mode and, for a file, its bytes."""
    root = Path(root)
    return {
        str(path.relative_to(root)): (
            path.stat().st_mode,
            path.read_bytes() if path.is_file() else None,
        )
        for path in sorted(root.rglob("*"))
    }


APP_TABLES = (
    "aweb.team_app_installs",
    "aweb.app_installation_requests",
    "aweb.app_event_subscriptions",
    "aweb.app_install_admin_audit",
)


def app_tables():
    """The server's app installation state, as each table's count and digest
    only."""
    values = psql(
        "SELECT "
        + ", ".join(
            f"(SELECT count(*) || ':' || md5(COALESCE(string_agg(row_to_json(t)::text, '' "
            f"ORDER BY row_to_json(t)::text), '')) FROM {table} t)"
            for table in APP_TABLES
        )
    ).split("|")
    assert len(values) == len(APP_TABLES), values
    return dict(zip(APP_TABLES, values))


def changed(before, after):
    """The names whose entries differ between two readings of a home (tree)
    or of the app tables, never their contents."""
    return sorted(
        name for name in set(before) | set(after) if before.get(name) != after.get(name)
    )


def state(home):
    """A home's every entry and the app tables, to compare with unchanged."""
    return tree(home), app_tables()


def unchanged(before, home, what):
    """Refuse, naming only the changed home paths and tables, unless home and
    the app tables read as they did in before."""
    paths, tables = changed(before[0], tree(home)), changed(before[1], app_tables())
    assert not paths and not tables, (
        f"{what} changed state: home paths {paths}, app tables {tables}"
    )


def publish_record(record):
    """Append record to the lane's zone and advance its SOA serial; CoreDNS
    reloads it."""
    text = ZONE.read_text()
    head, _, rest = text.partition("(")
    serial, _, tail = rest.partition(" ")
    ZONE.write_text(f"{head}({int(serial) + 1} {tail}{record}\n")


def registry_standing():
    """The registry's public standing answers over the lane's TLS, the
    readback awid/README.md (Deploy the standing feed) gives an operator: its
    current key, and its signed feed read to the committed head, whose
    observation is fresh. This checks availability, shape, issuer and
    freshness, not signatures. The key's consumer here is the native client,
    which reads it and verifies the registry's member-standing statements
    with it (cli/go/aweb/awid/member_standing.go); the lane's server does not
    consume the feed (AWEB_MEMBER_STANDING is not set)."""

    def read(path):
        with urllib.request.urlopen(REGISTRY + path) as response:
            assert response.headers["Cache-Control"] == "no-store", path
            return json.loads(response.read())

    key = read("/v1/registry/signing-key")
    assert set(key) == {"did_key"} and key["did_key"].startswith("did:key:z"), key
    print(f"--- registry signing key ---\n{json.dumps(key)}", flush=True)
    after = "0"
    while True:
        feed = read(f"/v1/revocation-feed?after={after}")
        print(f"--- registry feed after {after} ---\n{json.dumps(feed)}", flush=True)
        assert set(feed) == {
            "issuer",
            "after",
            "cut",
            "handles",
            "observed_at",
            "signature",
        }, feed
        assert feed["issuer"] == REGISTRY and feed["after"] == after, feed
        assert int(feed["cut"]) - int(after) == len(feed["handles"]), feed
        assert feed["signature"], feed
        if feed["observed_at"] is not None:
            break
        after = feed["cut"]
    observed = datetime.strptime(feed["observed_at"], "%Y-%m-%dT%H:%M:%SZ")
    age = datetime.now(timezone.utc) - observed.replace(tzinfo=timezone.utc)
    assert abs(age.total_seconds()) < 60, (feed, age)
    print(
        f"PASS the registry serves its standing key {key['did_key']} at {REGISTRY}"
        f" and a feed range carrying a signature, fresh at its head {feed['cut']}",
        flush=True,
    )
    return key["did_key"]


def lane_address():
    """aweb's address, which folio-wakes.test names through the lane's
    CoreDNS (the network's own name, which it forwards to Docker's
    resolver)."""
    container = compose("ps", "-q", "aweb").strip()
    address = run(
        [
            "docker",
            "inspect",
            "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            container,
        ]
    ).strip()
    deadline = time.monotonic() + 30
    while True:
        try:
            if socket.gethostbyname("folio-wakes.test") == address:
                return address
        except OSError:
            pass
        if time.monotonic() > deadline:
            raise AssertionError(
                "the lane's resolver never answered for folio-wakes.test"
            )
        time.sleep(0.2)


def served_manifest(origin):
    try:
        with urllib.request.urlopen(
            origin + "/.well-known/aweb-app-versions.json"
        ) as response:
            catalog = json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        return urllib.request.urlopen(origin + "/.well-known/aweb-app.json").read()
    variant = max(catalog["variants"], key=lambda item: item["manifest_version"])
    return urllib.request.urlopen(origin + variant["url"]).read()


def released_apps(work, resident, aweb_address):
    """The released Tasks and Folio for the resident's team, configured as
    their releases define them: each an ordinary member of that team, admitted
    through the same native commands as every member, whose own key and
    certificate files are its AWID credential, beside its own app keys. Tasks
    starts here; Folio, when it runs, starts in folio_cases."""
    tasks_keys = {
        "emit": Path("/fixture/tls/tasks-emit.key").read_bytes(),
        "grant-read": Path("/fixture/tls/grant-read.key").read_bytes(),
        "database-url": b"postgresql://aweb:aweb@postgres:5432/tasks",
    }
    # Fresh key seeds for the kids Folio's template declares.
    folio_keys = {
        "emit": (secrets.token_hex(32) + "\n").encode(),
        "grant-read": (secrets.token_hex(32) + "\n").encode(),
    }
    members = [("tasks", TASKS_SECRETS, tasks_keys)]
    if WITH_FOLIO:
        members.append(("folio", FOLIO_SECRETS, folio_keys))
    for alias, directory, files in members:
        member = admitted(resident["team"], alias, work / f"resident-{alias}")
        home = Path(member["home"])
        files = dict(
            files,
            **{
                "awid-member-key": (home / "signing.key").read_bytes(),
                "awid-member-certificate": (home / member["cert_path"]).read_bytes(),
            },
        )
        for name, content in files.items():
            (directory / name).write_bytes(content)
    for name in ("ca.pem", "server.pem", "server.key"):
        (APPS_TLS / name).write_bytes((Path("/fixture/tls") / name).read_bytes())
    for directory in (TASKS_SECRETS, FOLIO_SECRETS, APPS_TLS):
        for path in directory.iterdir():
            os.chown(path, MEMBER_UID, MEMBER_UID)
            path.chmod(0o400)
        os.chown(directory, MEMBER_UID, MEMBER_UID)
        directory.chmod(0o500)
    os.environ.update(
        TEAM_ID=resident["team_id"],
        AWID_REGISTRY_URL=REGISTRY,
        TASKS_APP_ID=TASKS_APP_ID,
        TASKS_PUBLIC_ORIGIN=TASKS,
        TASKS_APP_EVENTS_ORIGIN=SERVER,
        FOLIO_APP_ID=FOLIO_APP_ID,
        FOLIO_PUBLIC_ORIGIN=FOLIO,
        FOLIO_APP_EVENTS_ORIGIN=SERVER,
        # Each app reads each team's grant from its team server, which here is
        # inside the lane's network: the operator names that origin and the
        # one network it is reached in (naapp-lib runtime/operator_egress.py
        # OperatorNetworkSettings), as compose.tasks.yaml leaves to the
        # deployment.
        TASKS_TEAM_SERVER_INTERNAL_ORIGINS=json.dumps([SERVER]),
        TASKS_HOOK_INTERNAL_DESTINATIONS="allowed",
        TASKS_HOOK_INTERNAL_CIDR=aweb_address + "/32",
        TASKS_HOOK_CA_FILE="/runtime/tls/ca.pem",
        FOLIO_TEAM_SERVER_INTERNAL_ORIGINS=json.dumps([SERVER]),
        FOLIO_HOOK_INTERNAL_CIDR=aweb_address + "/32",
    )
    # The apps' effective configuration, on the lane's registry profile.
    profile = checked_profile(
        json.loads(run(APPS_COMPOSE + ["config", "--format", "json"])), ""
    )
    for service in ("tasks", "released-folio")[: len(SELECTED)]:
        print(
            f"--- {service} effective configuration ---\n"
            + json.dumps(profile["services"][service], indent=2, sort_keys=True),
            flush=True,
        )
    return started("tasks", TASKS, TASKS_APP_ID, TASKS)


def start_app(app_id, claimed=None):
    """The released app app_id started at its origin, configured to claim the
    public origin claimed: its own unless a case misconfigures it."""
    service, origin, setting = {
        TASKS_APP_ID: ("tasks", TASKS, "TASKS_PUBLIC_ORIGIN"),
        FOLIO_APP_ID: ("released-folio", FOLIO, "FOLIO_PUBLIC_ORIGIN"),
    }[app_id]
    os.environ[setting] = claimed or origin
    return started(service, origin, app_id, claimed or origin)


def folio_cases(resident, as_resident):
    """The released Folio started, installed for the resident with the scopes
    it requests, read back and exercised through dispatch. Returns its
    manifest and its installation."""
    folio_manifest = start_app(FOLIO_APP_ID)
    print(
        f"PASS the released Folio serves its own manifest as {FOLIO_APP_ID} at {FOLIO},"
        " an ordinary member of the resident's team",
        flush=True,
    )
    installed = answer(
        aweb(*as_resident, "plugin", "install", FOLIO), "aweb plugin install Folio"
    )
    assert json.loads(folio_manifest)["app"]["id"] == FOLIO_APP_ID, folio_manifest
    folio = check_install(
        resident,
        installed,
        folio_manifest,
        FOLIO_APP_ID,
        FOLIO,
        requested_scopes(folio_manifest),
    )
    print(
        "PASS Folio installs, is approved for the resident, and reads back as one installation",
        flush=True,
    )
    folio_dispatch(as_resident)
    return folio_manifest, folio


def started(service, origin, app_id, claimed):
    """Start service and return the manifest it serves at origin once it
    serves app_id's, claiming claimed as its origin."""
    run(
        APPS_COMPOSE
        + ["up", "--no-build", "--no-deps", "-d", "--force-recreate", service]
    )
    deadline = time.monotonic() + 90
    while True:
        try:
            served = served_manifest(origin)
            app = json.loads(served)["app"]
            if (app["id"], app["origin"]) == (app_id, claimed):
                return served
        except (
            urllib.error.URLError,
            ConnectionError,
            TimeoutError,
        ):
            pass
        if time.monotonic() > deadline:
            logs = run(APPS_COMPOSE + ["logs", "--no-color", "--tail", "80", service])
            raise AssertionError(f"{service} did not serve {app_id}'s manifest\n{logs}")
        time.sleep(0.5)


def seat(work, name):
    """A member's standing home on this stack, made through the built aweb,
    as the user-path lane makes one (user_paths_aweb.py seat()): its own team,
    which a team owner's home makes, and the member admitted to it."""
    team = owned_team(work, name)
    return dict(admitted(team, name, work / name), team=team)


def owned_team(work, name):
    """Team crew of a fresh namespace, owned by its own home under work.

    The owner's home prepares the namespace's controller, whose _awid record
    the lane's zone then publishes, creates team crew, registers it with the
    server and publishes the server as the team's."""
    domain = f"seat-{secrets.token_hex(6)}.test"
    owner = ["--json", "--identity-home", str(work / f"{name}-team-owner")]
    team_id = team_created(owner, domain)["team_id"]
    answer(
        aweb(*owner, "id", "team", "register", "--service", SERVER, "--team", team_id),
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
            SERVER,
        ),
        "aweb id team set-server",
    )
    return dict(owner=owner, domain=domain, team_id=team_id)


def admitted(team, name, home):
    """A member admitted to team under alias name, with its standing home at
    home. The member creates its own local did:key, asks the namespace root
    for its certificate against the root's agent invitation and imports the
    response, which pins its registry; the team key's owner then admits that
    exact key, and the member fetches its team certificate. Every home
    belongs to the member's user."""
    owner, domain, team_id = team["owner"], team["domain"], team["team_id"]
    root = [*owner, "id", "child", "--as-root", "--domain", domain]
    home = str(home)
    flags = ["--json", "--identity-home", home]
    did = answer(aweb(*flags, "id", "create", "--local"), "aweb id create --local")[
        "did_key"
    ]
    invitation = answer(
        aweb(*root, "invite", "--kind", "agent", "--recipient", name),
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
    added = answer(
        aweb(
            *owner,
            "id",
            "team",
            "add-member",
            "--team",
            "crew",
            "--namespace",
            domain,
            "--did",
            did,
            "--name",
            name,
            "--local",
            "--registry",
            REGISTRY,
        ),
        "aweb id team add-member",
    )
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
    return dict(
        home=home,
        alias=name,
        did=did,
        domain=domain,
        team_id=team_id,
        cert_path=fetched["cert_path"],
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
    publish_record(
        f"{prepared['dns_name']}. 1 IN TXT {json.dumps(prepared['dns_value'])}"
    )
    deadline = time.monotonic() + 30
    command = ["id", "team", "create", "--name", "crew", "--namespace", domain]
    while True:
        result = aweb(*flags, *command)
        if result.returncode == 0:
            return answer(result, "aweb id team create")
        refused = refusal(result, "aweb id team create")
        if prepared["dns_value"] not in refused["message"]:
            raise AssertionError(
                f"id team create failed, not awaiting the record: {refused}"
            )
        if time.monotonic() > deadline:
            raise AssertionError(f"DNS never served the record: {refused}")
        time.sleep(0.5)


def connect(home, team_id):
    answer(
        aweb(
            "--json",
            "--identity-home",
            home,
            "team",
            "connect",
            "--service",
            SERVER,
            "--team",
            team_id,
        ),
        "aweb team connect",
    )


def grant_install_admin(team_id, did, aweb_address):
    """The server's own operator CLI grants install-admin, loading the server's
    configuration: it runs through the script the server starts through
    (folio_wakes_internal_network.sh), so it holds the server's app internal
    origins and network, which must be the server's own address."""
    granted = subprocess.run(
        COMPOSE
        + [
            "exec",
            "-T",
            "aweb",
            "sh",
            "/fixture/e2e/folio_wakes_internal_network.sh",
            "aweb",
            "install-admin",
            "grant",
            "--team-id",
            team_id,
            "--principal-did",
            did,
            "--role",
            "owner",
        ],
        text=True,
        capture_output=True,
    )
    if granted.returncode:
        raise AssertionError(
            f"aweb install-admin grant failed: {granted.stderr}\n{granted.stdout}"
        )
    network = next(
        line
        for line in granted.stderr.splitlines()
        if line.startswith("app internal network: ")
    )
    assert network.endswith(f" AWEB_APP_INTERNAL_CIDR={aweb_address}/32"), network
    print(f"--- operator {network} ---", flush=True)


def installation(team_id, app_id):
    row = psql(
        "SELECT row_to_json(t) FROM (SELECT installation_id, generation, origin, digest, state, "
        "granted_scopes FROM aweb.team_app_installs "
        f"WHERE team_id = '{team_id}' AND app_id = '{app_id}') t"
    )
    return json.loads(row) if row else None


def requested_scopes(manifest_bytes):
    manifest = json.loads(manifest_bytes)
    return sorted(
        {scope for tool in manifest["tools"] for scope in tool.get("scopes", [])}
    )


def check_install(member, installed, served, app_id, origin, granted):
    """The install's answer, the resident's home and the server agree on one
    exact installation, its approval for the resident, and its scopes."""
    home = Path(member["home"])
    provenance = installed["provenance"]
    digest = "sha256:" + hashlib.sha256(served).hexdigest()
    assert installed["approved"] is True, installed
    assert installed["identity_home"] == str(home), installed
    assert provenance["registered_team"] == member["team_id"], provenance
    assert provenance["registered_server"] == SERVER, provenance
    assert provenance["registered_digest"] == digest == provenance["digest"], provenance
    assert provenance["origin"] == origin and provenance["app_id"] == app_id, provenance
    server = installation(member["team_id"], app_id)
    assert server is not None, f"the server holds no {app_id} installation"
    assert server["state"] == "active" and server["origin"] == origin, server
    assert server["digest"] == digest, (server, digest)
    assert server["installation_id"] == provenance["registered_installation_id"], (
        server,
        provenance,
    )
    assert server["generation"] == provenance["registered_generation"], (
        server,
        provenance,
    )
    assert sorted(server["granted_scopes"]) == sorted(granted), (server, granted)
    approvals = json.loads((home / "app-approvals.json").read_text())
    approval = approvals["installations"][member["team_id"]][installed["name"]]
    assert approval == {
        "origin": origin,
        "installation_id": server["installation_id"],
    }, approval
    assert (
        home / "plugins" / installed["name"] / "manifest.json"
    ).read_bytes() == served
    stored = json.loads(
        (home / "plugins" / installed["name"] / "provenance.json").read_text()
    )
    assert stored == provenance, (stored, provenance)
    return server


def main():
    registry_key = registry_standing()
    aweb_address = lane_address()
    work = WORK
    work.chmod(0o755)
    os.chown(work, MEMBER_UID, MEMBER_UID)
    resident = seat(work, "resident")
    outsider = seat(work, "outsider")
    for member in (resident, outsider):
        connect(member["home"], member["team_id"])
    try:
        app_cases(work, resident, outsider, aweb_address, registry_key)
    finally:
        # The apps' services are outside the stack's own compose file, whose
        # logs the lane keeps: their logs go into this run's output.
        for service in ("tasks", "released-folio")[: len(SELECTED)]:
            print(f"--- {service} service log ---", flush=True)
            print(
                subprocess.run(
                    APPS_COMPOSE + ["logs", "--no-color", service],
                    text=True,
                    capture_output=True,
                ).stdout,
                flush=True,
            )


def app_cases(work, resident, outsider, aweb_address, registry_key):
    """The released Tasks, and Folio unless the selection is Tasks alone, for
    the resident's team: install refused without install-admin; each
    installed, read back and exercised through dispatch; then list, refusals,
    mint, dispatch and rebind with the selected apps."""
    tasks_manifest = released_apps(work, resident, aweb_address)
    print(
        f"PASS the released Tasks serves its own manifest as {TASKS_APP_ID} at {TASKS},"
        " an ordinary member of the resident's team",
        flush=True,
    )
    as_resident = [
        "--json",
        "--identity-home",
        resident["home"],
        "--team",
        resident["team_id"],
    ]

    # The resident's first ordinary team request, from its cold connected
    # home: aweb acquires the member's registry statement, verifies it with
    # the registry's key and keeps it on the membership in teams.yaml
    # (cmd/aweb/member_standing.go, internal/standinghome StoreMemberStanding).
    # That evidence is the one change, and no app table moves.
    teams = Path(resident["home"]) / "teams.yaml"
    cold = state(resident["home"])
    assert f"registry_key: {registry_key}" not in teams.read_text(), (
        "the connected home already holds the registry's standing evidence"
    )
    status = answer(aweb(*as_resident, "workspace", "status"), "aweb workspace status")
    assert status["selected_team"] == resident["team_id"], status["selected_team"]
    paths = changed(cold[0], tree(resident["home"]))
    tables = changed(cold[1], app_tables())
    assert (paths, tables) == (["teams.yaml"], []), (
        f"the first ordinary read changed home paths {paths}, app tables {tables}"
    )
    assert f"registry_key: {registry_key}" in teams.read_text(), (
        "teams.yaml changed without the registry's standing evidence"
    )
    print(
        "PASS the resident's first ordinary read (aweb workspace status) keeps its"
        " registry standing in teams.yaml alone and changes no app table",
        flush=True,
    )

    # Not an install-admin of the team: the server's install authority refuses
    # (server/src/aweb/install_authority.py:80-86, 403 admin_required), aweb
    # reports it in its error envelope (cmd/aweb/errors.go; awid DescribeError:
    # http_error with the server's code as reason), and nothing changes. The
    # same install succeeds once the resident is an install-admin, below.
    before = state(resident["home"])
    refused = refusal(
        aweb(*as_resident, "plugin", "install", TASKS), "install without install-admin"
    )
    assert (refused["code"], refused.get("http_status"), refused.get("reason")) == (
        "http_error",
        403,
        "admin_required",
    ), refused
    unchanged(before, resident["home"], "a refused install")
    print(
        "PASS install without install-admin is refused (http_error, 403, admin_required) and changes nothing",
        flush=True,
    )

    grant_install_admin(resident["team_id"], resident["did"], aweb_address)
    tasks_scopes = requested_scopes(tasks_manifest)
    narrowed = [scope for scope in tasks_scopes if scope.endswith(".read")]
    assert narrowed and narrowed != tasks_scopes, tasks_scopes
    installed = answer(
        aweb(
            *as_resident,
            "plugin",
            "install",
            TASKS,
            "--grant-scope",
            ",".join(narrowed),
        ),
        "aweb plugin install Tasks",
    )
    assert json.loads(tasks_manifest)["app"]["id"] == TASKS_APP_ID, tasks_manifest
    tasks = check_install(
        resident, installed, tasks_manifest, TASKS_APP_ID, TASKS, narrowed
    )
    print(f"PASS Tasks installs with only the selected scopes {narrowed}", flush=True)

    tasks_dispatch(as_resident)

    installs = [(TASKS_APP_ID, TASKS, tasks)]
    if WITH_FOLIO:
        folio_manifest, folio = folio_cases(resident, as_resident)
        installs.insert(0, (FOLIO_APP_ID, FOLIO, folio))
    names = " and ".join(
        {"tasks": "Tasks", "folio": "Folio"}[app] for app in reversed(SELECTED)
    )

    # The signed list approves an app only when the resident's binding names the
    # team's current active installation at the installed origin
    # (cmd/aweb/app_installation.go annotateInstallationApprovals).
    listed = answer(aweb(*as_resident, "plugin", "list"), "aweb plugin list")
    by_name = {item["name"]: item for item in listed["plugins"]}
    assert set(by_name) == {app_id for app_id, _, _ in installs}, listed
    for name, origin, server in installs:
        item = by_name[name]
        assert item["approval_status"] == "approved", item
        assert "approval_code" not in item, item
        provenance = item["provenance"]
        assert provenance["registered_team"] == resident["team_id"], item
        assert provenance["registered_installation_id"] == server["installation_id"], (
            item,
            server,
        )
        assert provenance["origin"] == origin, item
    print(
        f"PASS the resident's list approves {names} for the team's current installations",
        flush=True,
    )

    # Refusals through install's own entry point: none changes the home or the server.
    last_id, last_origin = LAST
    last_server = dict((app_id, server) for app_id, _, server in installs)[last_id]
    last_manifest = folio_manifest if WITH_FOLIO else tasks_manifest
    refusals = []
    before = state(resident["home"])
    refused = refusal(
        aweb(
            "--json",
            "--identity-home",
            resident["home"],
            "--team",
            outsider["team_id"],
            "plugin",
            "install",
            last_origin,
        ),
        "install for a team the home is not in",
    )
    refusals.append(("another team", refused["code"]))
    # A deployment misconfigured to claim another origin: the app serves the
    # manifest its runtime fills for that origin.
    start_app(last_id, claimed=FOLIO if last_id == TASKS_APP_ID else TASKS)
    refused = refusal(
        aweb(*as_resident, "plugin", "install", last_origin),
        "install of a manifest claiming another origin",
    )
    assert refused["code"] == "origin_verification_required", refused
    refusals.append(("manifest claiming another origin", refused["code"]))
    assert start_app(last_id) == last_manifest
    unchanged(before, resident["home"], "a refused install")
    assert installation(resident["team_id"], last_id) == last_server
    print(f"PASS install refusals change nothing: {refusals}", flush=True)

    # Mint binds every approved app's signed agent tools, and the resident's
    # home keeps the exact snapshot the grant holds.
    seat_home = work / "resident-grant-seat"
    minted = answer(
        aweb(
            *as_resident,
            "id",
            "grant",
            "mint",
            "--scope",
            "mail.read",
            "--ttl",
            "10m",
            "--out",
            str(seat_home),
        ),
        "aweb id grant mint",
    )
    assert minted["skipped_apps"] == [], minted
    bound = {item["app_id"]: item for item in minted["apps"]}
    assert set(bound) == {app_id for app_id, _, _ in installs}, minted
    for app_id, origin, server in installs:
        assert bound[app_id]["origin"] == origin, bound[app_id]
        assert bound[app_id]["manifest_sha256"] == server["digest"], (
            bound[app_id],
            server,
        )
        assert bound[app_id]["tools"], bound[app_id]
    snapshot = Path(resident["home"]) / "grants" / minted["grant_id"] / "app-tools.json"
    assert snapshot.is_file(), f"no snapshot at {snapshot}"
    assert seat_home.is_dir(), "no grant seat"
    print(
        f"PASS mint binds {names} tools into grant {minted['grant_id']} and its snapshot",
        flush=True,
    )

    # A snapshot that cannot be written revokes the grant it was for, and no
    # seat is left behind.
    grants = Path(resident["home"]) / "grants"
    grants.chmod(0o500)
    try:
        failed_seat = work / "resident-failed-seat"
        result = aweb(
            *as_resident,
            "id",
            "grant",
            "mint",
            "--scope",
            "mail.read",
            "--ttl",
            "10m",
            "--out",
            str(failed_seat),
        )
    finally:
        grants.chmod(0o700)
    assert result.returncode != 0, result.stdout
    marker = "record app tool policy for grant "
    assert marker in result.stderr and "(grant revoked)" in result.stderr, result.stderr
    revoked, rest = result.stderr.split(marker, 1)[1].split(" on team ", 1)
    assert rest.startswith(resident["team_id"] + ": "), result.stderr
    assert (
        psql(
            f"SELECT revoked_at IS NOT NULL FROM aweb.identity_session_grants WHERE grant_id = '{revoked}'"
        )
        == "t"
    ), f"grant {revoked} is not revoked on the server"
    assert not failed_seat.exists(), "a failed snapshot left a grant seat"
    assert not (grants / revoked).exists(), "a failed snapshot left its directory"
    assert (
        psql(
            f"SELECT revoked_at IS NULL FROM aweb.identity_session_grants WHERE grant_id = '{minted['grant_id']}'"
        )
        == "t"
    ), "the earlier grant was revoked too"
    print(
        f"PASS a snapshot-write failure revokes grant {revoked} on the server and leaves no seat",
        flush=True,
    )

    dispatch_cases(resident, as_resident, seat_home)
    rebind_cases(work, resident, as_resident, minted["grant_id"], aweb_address)


def tasks_dispatch(as_resident):
    """Installed app dispatch (cmd/aweb/app_dispatch.go) of a signed tool from
    the resident's home: the resident's team-auth request, answered by the
    released Tasks for the team's installation (its granted tasks.read
    scope). Tasks declares no unsigned tool, so no unsigned call is made.

    Tasks declares list as GET /v1/tasks, answering a JSON array of task
    objects (naapp tasks aweb-app.json, app.py list_tasks); a fresh
    installation may hold none. The released Tasks container's own access log
    records exactly one GET /v1/tasks answered 200 for this command."""

    def answered():
        return len(
            re.findall(
                r'"GET /v1/tasks(?:\?[^ "]*)? HTTP/1\.1" 200',
                run(APPS_COMPOSE + ["logs", "--no-color", "tasks"]),
            )
        )

    seen = answered()
    listed = answer(
        aweb(*as_resident, TASKS_APP_ID, "list"), f"aweb {TASKS_APP_ID} list"
    )
    assert isinstance(listed, list) and all(
        isinstance(task, dict) for task in listed
    ), (
        f"aweb {TASKS_APP_ID} list answered {type(listed).__name__}, not an array of tasks"
    )
    # The container's log reaches Docker's collector just after the answer.
    deadline = time.monotonic() + 10
    while answered() < seen + 1 and time.monotonic() < deadline:
        time.sleep(0.5)
    logged = answered() - seen
    assert logged == 1, (
        f"the Tasks container logged {logged} GET /v1/tasks 200 for the command"
    )
    digest = hashlib.sha256(
        json.dumps(listed, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    print(
        f"PASS aweb {TASKS_APP_ID} list is answered by Tasks as the resident's signed request:"
        f" an array of {len(listed)} task(s), sha256 {digest}, and Tasks logged its"
        " GET /v1/tasks 200",
        flush=True,
    )


def folio_dispatch(as_resident):
    """The released Folio exercised through installed app dispatch: a signed
    write creates a document for the resident's team, and a signed read lists
    it back."""
    slug = f"lane-{secrets.token_hex(4)}"
    created = answer(
        aweb(
            *as_resident,
            FOLIO_APP_ID,
            "create",
            "--slug",
            slug,
            "--title",
            "Lane document",
            "--body",
            "Written through the native aweb.",
        ),
        f"aweb {FOLIO_APP_ID} create",
    )
    listed = answer(
        aweb(*as_resident, FOLIO_APP_ID, "list"), f"aweb {FOLIO_APP_ID} list"
    )
    assert slug in json.dumps(listed), (created, listed)
    print(
        f"PASS aweb {FOLIO_APP_ID} create and list are answered by Folio as the resident's signed requests",
        flush=True,
    )


def dispatch_cases(resident, as_resident, seat_home):
    """Installed app dispatch (cmd/aweb/app_dispatch.go) beyond the signed
    read: a root command that wins over an app of its name, and a grant seat
    refused."""

    # With an app manifest cached under the name mail, `aweb mail --help`
    # still lists built-in subcommands without looking up a team app.
    mail_lookup = "GET /v1/apps/mail/installation?"
    logs = COMPOSE + ["logs", "--no-color", "aweb"]
    access_log = run(logs, timeout=10)
    assert f"GET /v1/apps/{TASKS_APP_ID}/installation?" in access_log, (
        "The server access log did not record the earlier Tasks installation reads"
    )
    before = access_log.count(mail_lookup)
    plugins = Path(resident["home"]) / "plugins"
    shadow = plugins / "mail"
    shadow.mkdir(mode=0o700)
    try:
        (shadow / "manifest.json").write_bytes(
            (plugins / TASKS_APP_ID / "manifest.json").read_bytes()
        )
        os.chown(shadow, MEMBER_UID, MEMBER_UID)
        os.chown(shadow / "manifest.json", MEMBER_UID, MEMBER_UID)
        result = aweb(
            "--identity-home",
            resident["home"],
            "--team",
            resident["team_id"],
            "mail",
            "--help",
        )
        assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
        subcommands = set(
            re.findall(r"^  ([a-z][a-z-]*)[ \t]", result.stdout, re.MULTILINE)
        )
        assert {"inbox", "reply", "send", "threads"} <= subcommands, result.stdout
        # Wait for the collector to reach a request made after mail exited.
        marker = f"/ready?mail_shadow={secrets.token_hex(8)}"
        with urllib.request.urlopen(SERVER + marker, timeout=10) as response:
            assert response.status == 200, response.status
        deadline = time.monotonic() + 10
        while (remaining := deadline - time.monotonic()) > 0:
            access_log = run(logs, timeout=remaining)
            if f"GET {marker} " in access_log:
                break
            time.sleep(0.1)
        else:
            raise AssertionError(
                "The post-mail readiness request did not reach the server access log"
            )
        after = access_log.count(mail_lookup)
        assert after == before, (
            f"Built-in mail queried its team app installation {after - before} times"
        )
    finally:
        (shadow / "manifest.json").unlink(missing_ok=True)
        shadow.rmdir()
    print("PASS a root command wins over an installed app of its name", flush=True)

    # A grant seat dispatches nothing: it is refused as every resident command
    # refuses a seat, while the seat's custody service does not exist.
    refused = refusal(
        aweb("--json", "--identity-home", str(seat_home), TASKS_APP_ID, "list"),
        "app dispatch from a grant seat",
    )
    assert refused["code"] == "error", refused
    assert (
        "this is a grant seat; run from the resident's own standing home"
        in refused["message"]
    ), refused
    print("PASS a grant seat is refused an app dispatch", flush=True)


BARRIER = Path("/barrier")


def aweb_held(request, argv):
    """aweb, run as a member, with request's answer held (folio_wakes_barrier.py)."""
    return holding(
        request,
        ["aweb", *argv],
        BARRIER,
        user=MEMBER_UID,
        group=MEMBER_UID,
        extra_groups=[],
        env=dict(os.environ, HOME=str(WORK)),
    )


def rebind(home, other):
    """Make home another member's, as a supported local writer would while a
    command waits on the server: under the home's own lock (flock, exclusive,
    on standing-home.json, as awconfig.TryLockExistingExclusive takes it), its
    identity record and signing key become other's. Returns the replacement's
    bytes, which must survive."""
    replaced = {}
    marker = os.open(Path(home) / "standing-home.json", os.O_RDWR)
    try:
        fcntl.flock(marker, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for name in ("identity.yaml", "signing.key"):
            data = (Path(other) / name).read_bytes()
            target = Path(home) / name
            target.write_bytes(data)
            os.chown(target, MEMBER_UID, MEMBER_UID)
            target.chmod(0o600)
            replaced[name] = data
    finally:
        os.close(marker)
    return replaced


def grants_state():
    """Every grant on the server and whether it is revoked."""
    rows = psql(
        "SELECT grant_id || ' ' || (revoked_at IS NOT NULL) FROM aweb.identity_session_grants"
    )
    return dict(line.split(" ") for line in rows.splitlines() if line)


def kept(home, replaced):
    for name, data in replaced.items():
        assert (Path(home) / name).read_bytes() == data, (
            f"the replacement's {name} changed"
        )


def rebind_cases(work, resident, as_resident, earlier_grant, aweb_address):
    """The install and the mint each carry the resident they started with
    through the server's answer: a home rebound while that answer is held gets
    nothing, and the command reports what the server holds."""
    stranger = seat(work, "stranger")
    installer = seat(work, "installer")
    connect(installer["home"], installer["team_id"])
    grant_install_admin(installer["team_id"], installer["did"], aweb_address)
    last_id, last_origin = LAST

    install = [
        "--json",
        "--identity-home",
        installer["home"],
        "--team",
        installer["team_id"],
        "plugin",
        "install",
        last_origin,
    ]
    with aweb_held("POST /v1/apps/install", install) as process:
        committed = installation(installer["team_id"], last_id)
        assert committed is not None and committed["state"] == "active", committed
        replaced = rebind(installer["home"], stranger["home"])
        out, err = release(process, BARRIER)
    assert process.returncode == 2, (process.returncode, out, err)
    refused = json.loads(out)["error"]
    assert refused["code"] == "identity_changed", refused
    assert (
        f"this command registered installation {committed['installation_id']} of {last_id} for team {installer['team_id']} "
        f"(generation {committed['generation']})" in refused["message"]
    ), refused
    for name in ("app-approvals.json", "plugins"):
        assert not (Path(installer["home"]) / name).exists(), (
            f"{name} was written into the rebound home"
        )
    kept(installer["home"], replaced)
    assert installation(installer["team_id"], last_id) == committed
    print(
        "PASS an install whose home is rebound while the server answers names the committed installation and writes nothing",
        flush=True,
    )

    failed_seat = work / "resident-rebound-seat"
    before = grants_state()
    assert before[earlier_grant] == "false", before
    mint = [
        *as_resident,
        "id",
        "grant",
        "mint",
        "--scope",
        "mail.read",
        "--ttl",
        "10m",
        "--out",
        str(failed_seat),
    ]
    with aweb_held("POST /v1/identity-grants", mint) as process:
        # The grant the server created for this mint, read while its answer is held.
        during = grants_state()
        created = set(during) - set(before)
        assert len(created) == 1, (before, during)
        grant = created.pop()
        assert during[grant] == "false", during
        assert {g: during[g] for g in before} == before, during
        replaced = rebind(resident["home"], stranger["home"])
        out, err = release(process, BARRIER)
    assert process.returncode == 2, (process.returncode, out, err)
    refused = json.loads(out)["error"]
    assert refused["code"] == "identity_changed", refused
    assert (
        f"record app tool policy for grant {grant} on team {resident['team_id']}: "
        in refused["message"]
    ), refused
    assert "(grant revoked)" in refused["message"], refused
    # Only that grant was revoked: every earlier grant, the live one included,
    # is as it was.
    after = grants_state()
    assert after == {**before, grant: "true"}, (before, after)
    assert not failed_seat.exists(), "a refused mint left a grant seat"
    assert not (Path(resident["home"]) / "grants" / grant).exists(), (
        "a refused mint left its snapshot"
    )
    kept(resident["home"], replaced)
    print(
        f"PASS a mint whose home is rebound while the server answers revokes only grant {grant} and writes nothing",
        flush=True,
    )


if __name__ == "__main__":
    main()
