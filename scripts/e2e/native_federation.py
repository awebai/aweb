#!/usr/bin/env python3
"""Native aweb on two federating servers: provisioning and the absent route.

One disposable Compose project holds a standing AWID, two aweb servers with
separate stores (alpha and beta), the CoreDNS zone that publishes each
namespace's _awid record, and a client container running aweb built from this
exact checkout. Every product act is an aweb command; each effect is read
back independently, from the registry or from the server's own Postgres.

The journey proves, in order: the build is this source; each namespace's team
exists under its controller's key act; each side's addressed member and local
teammate hold their team certificates, the addressed member signed for by a
person; each team is registered with, and
publishes, its own server; each member's workspace is bound to its own server
and to no other; plaintext mail and its reply are stored on the members' own
server only. Then the cross-server control: native aweb has no command that
sets a namespace's delivery origin, so alpha's send to beta's address is
refused as having no federated delivery origin, nothing is stored on either
server, and the registry shows the address without one.

Evidence (commands, results, service logs and the cleanup receipt) goes to
NATIVE_FEDERATION_EVIDENCE. The probe exits 0 only when every case passed and
the project left nothing behind.
"""

from dataclasses import dataclass
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
REGISTRY = "http://awid:8010"
SIDES = ("alpha", "beta")
ORIGINS = {side: f"http://{side}.localhost:8000" for side in SIDES}
DOMAINS = {side: f"{side}.test.local" for side in SIDES}
MEMBERS = {"alpha": "alice", "beta": "bob"}
TEAMMATES = {"alpha": "ann", "beta": "bea"}
PERSON_DOMAIN = "people.test.local"
SERVICE_TOKEN = "native-federation-probe-service-token-32-bytes"
# With a federation authority, the sending server resolves the recipient's
# address through it, and refuses an address with no delivery origin as the
# recipient's route (docs/federation-error-reference.md, aweb-aeeo).
ABSENT_ROUTE_REASON = "recipient_route_missing"
# A server reuses an answer for at most 60 seconds; the rest is for the reads.
STORED_ANSWER_LIMIT = 75
# While only alpha's namespace has its origin: alpha refuses a send to beta's
# unrouted member itself; alpha, receiving from beta's unrouted member,
# refuses the sender, and beta relays that typed reason in its answer.
RECIPIENT_UNROUTED = dict(
    status=424, reason="recipient_route_missing", detail="recipient_route_missing"
)
SENDER_UNROUTED = dict(
    status=424,
    reason=None,
    detail="Federated mail delivery to http://alpha.localhost:8000 failed: sender_route_missing",
)
UNKNOWN_NAME = "nobody"
ZONE_HEAD = (
    "$ORIGIN test.local.\n$TTL 1\n"
    "@ IN SOA ns.test.local. hostmaster.test.local. ({serial} 1 1 1 1)\n"
    "@ IN NS ns.test.local.\nns IN A 127.0.0.1\n"
)
COREFILE = ".:53 {\n  errors\n  file /zones/test.local.zone test.local {\n    reload 1s\n  }\n  forward . 127.0.0.11\n}\n"
HOMES = "/work/homes"
PERSON_USER = f"{HOMES}/person-user"


@dataclass
class Result:
    code: int
    stdout: str
    stderr: str


def zone_text(serial, records):
    """The test.local zone serving each published TXT record."""
    lines = [
        f"{name}. 1 IN TXT {json.dumps(value)}\n" for name, value in records.items()
    ]
    return ZONE_HEAD.format(serial=serial) + "".join(lines)


def configuration(work, source_sha, dns):
    """The probe's Compose project. dns, once known, is CoreDNS's address,
    the resolver of every service that reads a namespace's _awid record."""

    def store(side, user):
        return {
            f"postgres-{side}": dict(
                image="postgres:16-alpine",
                environment=dict(
                    POSTGRES_USER=user, POSTGRES_PASSWORD="disposable", POSTGRES_DB=user
                ),
                tmpfs=["/var/lib/postgresql/data"],
                healthcheck=dict(
                    test=["CMD-SHELL", f"pg_isready -U {user} -d {user}"],
                    interval="1s",
                    timeout="2s",
                    retries=60,
                ),
            ),
            f"redis-{side}": dict(image="redis:7-alpine"),
        }

    services = dict(
        dns=dict(
            image="coredns/coredns:1.11.3",
            command=["-conf", "/zones/Corefile"],
            volumes=[f"{work}/dns:/zones:ro"],
        ),
        **store("awid", "awid"),
        **store("alpha", "aweb"),
        **store("beta", "aweb"),
        awid=dict(
            build=dict(context=str(REPO), dockerfile="awid/Dockerfile"),
            entrypoint=["python", "/launch/native_federation_registry.py"],
            environment=dict(
                AWID_DATABASE_URL="postgresql://awid:disposable@postgres-awid:5432/awid",
                AWID_REDIS_URL="redis://redis-awid:6379/0",
                AWID_DB_SCHEMA="awid",
                AWID_HOST="0.0.0.0",
                AWID_PORT="8010",
                AWID_SERVICE_TOKEN=SERVICE_TOKEN,
                AWID_PUBLIC_ORIGINS=REGISTRY,
                APP_ENV="development",
            ),
            volumes=[f"{work}/launch:/launch:ro"],
        ),
        cli=dict(
            build=dict(
                context=str(REPO),
                dockerfile="scripts/e2e/native-federation.Dockerfile",
                args=dict(SOURCE_SHA=source_sha),
            ),
            user=f"{os.getuid()}:{os.getgid()}",
            # A namespace's _awid record names the registry by plain http
            # inside this isolated stack; aweb accepts an http registry only
            # in explicit development mode (awid/registry_dns.go).
            environment=dict(HOME=f"{HOMES}/user", APP_ENV="development"),
            volumes=[f"{work}:/work"],
        ),
    )
    for side in SIDES:
        services[f"aweb-{side}"] = dict(
            build=dict(context=str(REPO), dockerfile="server/Dockerfile"),
            environment=dict(
                AWEB_DATABASE_URL=f"postgresql://aweb:disposable@postgres-{side}:5432/aweb",
                AWEB_REDIS_URL=f"redis://redis-{side}:6379/0",
                AWID_REGISTRY_URL=REGISTRY,
                AWID_SERVICE_TOKEN=SERVICE_TOKEN,
                AWEB_PUBLIC_ORIGIN=ORIGINS[side],
                AWEB_HOST="0.0.0.0",
                AWEB_PORT="8000",
                AWEB_FEDERATION_TEST="1",
                APP_ENV="development",
            ),
            # A team server record names plain http only on a loopback host,
            # and every name under .localhost is one; the alias resolves on
            # the project's network like any service name.
            networks={"default": {"aliases": [f"{side}.localhost"]}},
        )
    if dns:
        for name in ("awid", "aweb-alpha", "aweb-beta", "cli"):
            services[name]["dns"] = [dns]
    return dict(services=services, networks={"default": {"internal": True}})


def absent_delivery_origin_refusal(result):
    """The send's typed refusal for a recipient with no delivery origin: exit
    2, error code http_error, the integer HTTP status 424, and reason and
    detail recipient_route_missing."""
    return typed_refusal(
        result,
        status=424,
        reason=ABSENT_ROUTE_REASON,
        detail=ABSENT_ROUTE_REASON,
    )


def typed_refusal(result, *, status, reason, detail):
    """A send's typed refusal: exit 2, error code http_error, exactly this
    integer HTTP status, reason (None when the answer names none) and
    detail. The message is not judged; the command receipt keeps it."""
    if result.code != 2:
        raise AssertionError(
            f"the cross-server send exited {result.code}, not refused: {result.stdout} {result.stderr}"
        )
    try:
        envelope = json.loads(result.stdout)
    except ValueError:
        envelope = None
    error = envelope.get("error") if isinstance(envelope, dict) else None
    if not isinstance(error, dict):
        raise AssertionError(
            f"the refusal is not a CLI error envelope: {result.stdout!r}"
        )
    answered = error.get("http_status")
    # An integer exactly: 424.0 or True would compare equal to a number.
    if (
        error.get("code") != "http_error"
        or type(answered) is not int
        or answered != status
        or error.get("reason") != reason
        or error.get("detail") != detail
    ):
        raise AssertionError(f"the send was refused for another reason: {error}")
    return error


def read_each(act):
    """Each read stands on its own, so a failed one is a finding, not the end."""
    try:
        return act()
    except Exception as error:
        return f"unread: {error!r}"


def one_side_routed_verdict(result, reads, *, refusal):
    """Every finding of a send made while only alpha's namespace has its
    origin: the typed refusal, both stores without it, and the registry
    stating alpha's origin and none for beta."""
    errors = []
    error = None
    try:
        error = typed_refusal(result, **refusal)
    except AssertionError as refused:
        errors.append(f"refusal: {refused}")
    for side in SIDES:
        if reads["stored"][side] != []:
            errors.append(
                f"{side} store: holds the refused send: {reads['stored'][side]}"
            )
    for side, origin in (("alpha", ORIGINS["alpha"]), ("beta", None)):
        if reads["origins"][side] != origin:
            errors.append(
                f"{side} namespace: origin {reads['origins'][side]!r}, not {origin!r}"
            )
    return errors, dict(refused=error, reads=reads)


def unknown_recipient_verdict(result, reads, *, address):
    """Every finding of a send to a name the registry does not have: 404
    recipient_identity_not_found with the address in its detail, neither
    store holding it, and no such address in the registry."""
    errors = []
    error = None
    try:
        error = typed_refusal(
            result,
            status=404,
            reason="recipient_identity_not_found",
            detail=f"Recipient address not found: {address}. Check the address and try again.",
        )
    except AssertionError as refused:
        errors.append(f"refusal: {refused}")
    for side in SIDES:
        if reads["stored"][side] != []:
            errors.append(
                f"{side} store: holds the refused send: {reads['stored'][side]}"
            )
    if reads["address"] is not None:
        errors.append(f"registry address: {address} is {reads['address']}")
    return errors, dict(refused=error, reads=reads)


def absent_route_verdict(result, reads, *, recipient_did_aw, controller_did):
    """Every finding of the absent-route control, from the refusal and from
    the reads taken independently of it, with the evidence they rest on."""
    errors = []
    error = None
    try:
        error = absent_delivery_origin_refusal(result)
    except AssertionError as refusal:
        errors.append(f"refusal: {refusal}")
    for side in SIDES:
        if reads["stored"][side] != []:
            errors.append(
                f"{side} store: holds the refused send: {reads['stored'][side]}"
            )
    address = reads["address"]
    if not (
        isinstance(address, dict)
        and address.get("did_aw") == recipient_did_aw
        and address.get("delivery") == {"origin": None, "source": "namespace"}
    ):
        errors.append(
            f"registry address: {address}, not {recipient_did_aw} without an origin"
        )
    namespace = reads["namespace"]
    if not (
        isinstance(namespace, dict)
        and namespace.get("controller_did") == controller_did
        and "default_delivery_origin" in namespace
        and namespace["default_delivery_origin"] is None
    ):
        errors.append(
            f"registry namespace: {namespace}, not {controller_did}'s without an origin"
        )
    return errors, dict(refused=error, reads=reads)


def answer(result, command):
    if result.code != 0:
        raise AssertionError(
            f"{command} exited {result.code}: {result.stdout} {result.stderr}"
        )
    return json.loads(result.stdout)


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


def run_command(args, input=None, timeout=None):
    completed = subprocess.run(
        args,
        input=input,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=REPO,
    )
    return Result(completed.returncode, completed.stdout, completed.stderr)


def claim_evidence(path):
    """This run's own evidence directory: created new, never one that exists,
    so no earlier receipt or unrelated content is replaced or removed. The
    final entry is created as named, never followed: an existing entry of any
    kind, a dangling link included, is refused (mkdir does not follow it)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.mkdir()


# The gate's daemon sees only its bind root (candidate-docker-gate.sh:
# AWEB_DOCKER_BIND_ROOT), not the lane's /tmp or its checkout volume, so
# every bind source lives in the work dir made under it.
LAUNCHER = REPO / "scripts/e2e/native_federation_registry.py"


def work_dir():
    """The probe's work dir, under the gate's bind root when it names one.
    Services that run as another user (CoreDNS, the registry) reach their
    mounted subdirectories by name; the dir itself is not listable."""
    work = Path(
        tempfile.mkdtemp(
            prefix="aweb-native-fed-",
            dir=os.environ.get("AWEB_DOCKER_BIND_ROOT") or None,
        )
    )
    work.chmod(0o711)
    return work


def stage_launcher(work):
    """Copy the registry launcher into the work dir, readable by the image."""
    launch = Path(work) / "launch"
    launch.mkdir()
    launch.chmod(0o755)
    copied = launch / LAUNCHER.name
    shutil.copyfile(LAUNCHER, copied)
    copied.chmod(0o644)


def person_terminal():
    """The reviewed E5 adapter's terminal, whose file name is no module name."""
    spec = importlib.util.spec_from_file_location(
        "e5_person_pty", REPO / "scripts/e2e/installed/e5-person-pty.py"
    )
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    return adapter.terminal


class Probe:
    def __init__(self, evidence, work, source_sha, runner=None):
        self.runner = runner or run_command
        self.evidence = evidence
        self.work = work
        self.source_sha = source_sha
        self.project = "aweb-native-fed-" + secrets.token_hex(6)
        self.compose_file = work / "compose.json"
        self.records = {}
        self.serial = 1
        self.facts = {side: {} for side in SIDES}
        self.person = None

    # --- the project ---

    def run(self, *args, input=None, timeout=600):
        return self.runner(args, input=input, timeout=timeout)

    def compose_argv(self, *args):
        return [
            "docker",
            "compose",
            "-p",
            self.project,
            "-f",
            str(self.compose_file),
            *args,
        ]

    def compose(self, *args, input=None, timeout=600):
        return self.run(*self.compose_argv(*args), input=input, timeout=timeout)

    def require(self, result, what):
        if result.code != 0:
            raise RuntimeError(f"{what} exited {result.code}: {result.stderr[-2000:]}")
        return result.stdout

    def write_configuration(self, dns):
        self.compose_file.write_text(
            json.dumps(configuration(self.work, self.source_sha, dns), indent=2)
        )

    def publish(self, name, value):
        """Publish a TXT record: the zone is replaced whole under a new
        serial, and CoreDNS reloads it."""
        self.records[name.rstrip(".")] = value
        self.serial += 1
        zone = self.work / "dns/test.local.zone"
        staged = zone.with_suffix(".next")
        staged.write_text(zone_text(self.serial, self.records))
        staged.chmod(0o644)
        staged.replace(zone)

    def await_record(self, name, value):
        """Wait until the project's resolver serves the record, so the
        registry is asked once, after DNS names the controller."""
        deadline = time.monotonic() + 60
        while True:
            looked = self.compose("exec", "-T", "cli", "nslookup", "-type=TXT", name)
            if value in looked.stdout:
                return
            expect(
                time.monotonic() < deadline, f"DNS never served {name}: {looked.stdout}"
            )
            time.sleep(0.5)

    def start(self):
        dns = self.work / "dns"
        dns.mkdir()
        dns.chmod(0o755)
        (dns / "Corefile").write_text(COREFILE)
        (dns / "test.local.zone").write_text(zone_text(self.serial, {}))
        for path in (dns / "Corefile", dns / "test.local.zone"):
            path.chmod(0o644)
        (self.work / "homes/user").mkdir(parents=True)
        stage_launcher(self.work)
        self.write_configuration(None)
        self.require(self.compose("build"), "compose build")
        self.require(
            self.compose(
                "up",
                "-d",
                "--wait",
                "dns",
                "postgres-awid",
                "postgres-alpha",
                "postgres-beta",
                "redis-awid",
                "redis-alpha",
                "redis-beta",
            ),
            "compose up (stores)",
        )
        container = self.require(self.compose("ps", "-q", "dns"), "compose ps").strip()
        address = self.require(
            self.run(
                "docker",
                "inspect",
                "-f",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                container,
            ),
            "docker inspect",
        ).strip()
        expect(address, "CoreDNS has no address on the project's network")
        self.write_configuration(address)
        self.require(
            self.compose("up", "-d", "awid", "aweb-alpha", "aweb-beta", "cli"),
            "compose up (services)",
        )
        self.require(
            self.compose(
                "exec",
                "-T",
                "awid",
                "python",
                "-c",
                "import time,urllib.request\n"
                "for origin in ['http://awid:8010','http://aweb-alpha:8000','http://aweb-beta:8000']:\n"
                " end=time.monotonic()+180\n"
                " while True:\n"
                "  try:\n"
                "   with urllib.request.urlopen(origin+'/health',timeout=2) as r:\n"
                "    if r.status==200:break\n"
                "  except OSError:pass\n"
                "  assert time.monotonic()<end,origin\n"
                "  time.sleep(0.5)\n",
                timeout=240,
            ),
            "services ready",
        )
        images = json.loads(
            self.require(self.compose("images", "--format", "json"), "compose images")
        )
        return dict(dns=address, images=images)

    def teardown(self):
        """Tear the project down, remove the homes, and record what happened.

        Diagnostics come first and are best effort: a failure to keep the
        Compose receipt or read the logs is recorded, never allowed to skip
        the teardown. Down is always attempted, what the project left is
        always looked for, and the work directory, whose homes hold private
        keys, is always removed. The receipt is clean only when every step
        was observed to succeed and nothing is left."""
        receipt = dict(project=self.project, errors=[])

        def attempt(step, act):
            try:
                return act()
            except Exception as error:
                receipt["errors"].append(dict(step=step, error=repr(error)))
                return None

        attempt(
            "compose receipt",
            lambda: shutil.copy2(self.compose_file, self.evidence / "compose.json"),
        )

        def logs():
            read = self.compose("logs", "--no-color", "--timestamps", timeout=120)
            (self.evidence / "services.log").write_text(read.stdout + read.stderr)
            if read.code != 0:
                raise RuntimeError(f"logs exited {read.code}")

        attempt("logs", logs)
        down = attempt(
            "down",
            lambda: self.compose(
                "down", "-v", "--rmi", "local", "--remove-orphans", timeout=300
            ),
        )
        receipt["down"] = (
            None if down is None else dict(code=down.code, stderr=down.stderr[-2000:])
        )
        if down is not None and down.code != 0:
            receipt["errors"].append(dict(step="down", error=f"exited {down.code}"))
        label = f"label=com.docker.compose.project={self.project}"
        for kind, command in (
            ("containers", ("docker", "ps", "-aq", "--filter", label)),
            ("volumes", ("docker", "volume", "ls", "-q", "--filter", label)),
            ("networks", ("docker", "network", "ls", "-q", "--filter", label)),
            ("images", ("docker", "images", "-q", "--filter", label)),
        ):
            left = attempt(
                kind, lambda command=command: self.run(*command, timeout=120)
            )
            if left is not None and left.code != 0:
                receipt["errors"].append(dict(step=kind, error=left.stderr[-2000:]))
                left = None
            receipt[kind] = None if left is None else left.stdout.split()
        attempt("work removal", lambda: shutil.rmtree(self.work))
        receipt["work_removed"] = not self.work.exists()
        clean = (
            not receipt["errors"]
            and receipt["work_removed"]
            and all(
                receipt[kind] == []
                for kind in ("containers", "volumes", "networks", "images")
            )
        )
        # The receipt states clean only once it is written: if the write fails,
        # the run has no cleanup receipt, and is not clean.
        receipt["clean"] = clean
        written = attempt(
            "cleanup receipt",
            lambda: (self.evidence / "cleanup.json").write_text(
                json.dumps(receipt, indent=2) + "\n"
            ),
        )
        if written is None:
            receipt["clean"] = False
        return receipt

    # --- reading and acting ---

    def aweb(self, home, *args):
        """One aweb command in the client container, as home when one is
        named; every invocation is kept in the evidence."""
        selected = ["--identity-home", f"{HOMES}/{home}"] if home else []
        return self.client("aweb", "--json", *selected, *args)

    def as_person(self, *args, workdir=None):
        """One aweb command in the client container by the person who answers
        for the agents: another user of it, with a HOME of their own."""
        return self.client("aweb", "--json", *args, workdir=workdir, home=PERSON_USER)

    def person_types(self, *args, question, reply):
        """One aweb command by that person at a terminal of their own, who
        types reply when it asks exactly question."""
        argv = ["aweb", "--json", *args]
        shown = person_terminal()(
            self.compose_argv("exec", "-e", f"HOME={PERSON_USER}", "cli", *argv),
            [("question", re.escape(question), reply)],
        )
        result = Result(shown["exit"], shown["stdout"], shown["error"] or "")
        self.record(argv, result, home=PERSON_USER)
        expect(shown["error"] is None, f"{argv} at the terminal: {shown}")
        return result

    def client(self, *argv, workdir=None, home=None):
        """One command in the client container, from workdir and with HOME
        home when they are named; every invocation, with both, is kept in the
        evidence."""
        argv = list(argv)
        where = ["-w", workdir] if workdir else []
        where += ["-e", f"HOME={home}"] if home else []
        result = self.compose("exec", "-T", *where, "cli", *argv, timeout=120)
        self.record(argv, result, workdir=workdir, home=home)
        return result

    def record(self, argv, result, **where):
        with (self.evidence / "commands.jsonl").open("a") as log:
            log.write(
                json.dumps(
                    dict(
                        argv=argv,
                        **{name: value for name, value in where.items() if value},
                        code=result.code,
                        stdout=result.stdout,
                        stderr=result.stderr,
                    )
                )
                + "\n"
            )

    def registry_get(self, path):
        """One record as the registry serves it, or None when it has none."""
        result = self.compose(
            "exec",
            "-T",
            "awid",
            "python",
            "-c",
            "import sys,urllib.request,urllib.error\n"
            "try:\n"
            " with urllib.request.urlopen(sys.argv[1],timeout=30) as r:print(r.read().decode())\n"
            "except urllib.error.HTTPError as e:\n"
            " if e.code!=404:raise\n"
            " print('null')\n",
            REGISTRY + path,
        )
        return json.loads(self.require(result, f"registry read {path}"))

    def rows(self, side, sql, *values):
        """Rows read from a server's own Postgres; values bind as :'v1'..."""
        bindings = []
        for index, value in enumerate(values, 1):
            bindings += ["-v", f"v{index}={value}"]
        result = self.compose(
            "exec",
            "-T",
            f"postgres-{side}",
            "psql",
            "-X",
            "-At",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "aweb",
            "-d",
            "aweb",
            *bindings,
            "-f",
            "-",
            input=f"SELECT coalesce(json_agg(row_to_json(q)), '[]') FROM ({sql}) q;\n",
        )
        return json.loads(self.require(result, f"{side} read-back"))


# --- the journey ---


def head_build(probe):
    """The client is this source's build, in the environment it is given."""
    mode = probe.compose("exec", "-T", "cli", "printenv", "APP_ENV")
    expect(
        (mode.code, mode.stdout.strip()) == (0, "development"),
        f"the client's APP_ENV is {mode.stdout!r} (exit {mode.code})",
    )
    built = answer(probe.aweb(None, "version"), "aweb version")
    expect(
        (built["commit"], built["commit_repo"])
        == (probe.source_sha, "github.com/awebai/aweb"),
        f"the client was built from {built}, not {probe.source_sha}",
    )
    return dict(built, app_env=mode.stdout.strip())


def namespace_team(probe, side):
    """The side's owner prepares its namespace's controller, DNS publishes it,
    and the owner creates the side's team: the registry pins the team key
    under the controller's act."""
    facts = probe.facts[side]
    owner, domain = f"{side}-owner", DOMAINS[side]
    prepared = answer(
        probe.aweb(
            owner,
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
    expect(
        (prepared["status"], prepared["registry_url"]) == ("prepared", REGISTRY),
        f"prepare-controller answered {prepared}",
    )
    probe.publish(prepared["dns_name"], prepared["dns_value"])
    probe.await_record(prepared["dns_name"], prepared["dns_value"])
    created = answer(
        probe.aweb(
            owner, "id", "team", "create", "--name", side, "--namespace", domain
        ),
        "aweb id team create",
    )
    team_id = f"{side}:{domain}"
    expect(
        (created["status"], created["team_id"], created["registry_url"])
        == ("created", team_id, REGISTRY)
        and str(created["team_did_key"]).startswith("did:key:"),
        f"id team create answered {created}",
    )
    act = probe.registry_get(f"/v1/namespaces/{domain}/teams/{side}/key-act")
    expect(
        act is not None
        and (act["team_did_key"], act["signer_did_key"])
        == (created["team_did_key"], prepared["controller_did"]),
        f"the registry's team key act is {act}",
    )
    facts.update(
        owner=owner,
        domain=domain,
        team_id=team_id,
        team_did_key=created["team_did_key"],
        controller_did=prepared["controller_did"],
    )
    return dict(prepared=prepared, created=created, key_act=act)


def answering_person(probe):
    """The person who answers for both sides' addressed agents: they found an
    organisation at a domain of their own, which makes their ID."""
    organisation = f"{HOMES}/person-organisation"
    for path in (PERSON_USER, organisation):
        (probe.work / "homes" / Path(path).name).mkdir(mode=0o700)
    prepared = answer(
        probe.as_person(
            "org",
            "prepare",
            "--root-domain",
            PERSON_DOMAIN,
            "--registry",
            REGISTRY,
            "--home",
            f"{HOMES}/person-founder",
            workdir=organisation,
        ),
        "aweb org prepare",
    )
    probe.publish(prepared["dns"]["name"], prepared["dns"]["value"])
    probe.await_record(prepared["dns"]["name"], prepared["dns"]["value"])
    finish = shlex.split(prepared["finish_command"])[1:]
    created = answer(
        probe.as_person(
            *("people" if word == "NAME" else word for word in finish),
            workdir=organisation,
        ),
        "aweb org create",
    )
    expect(
        (created["status"], created["code"], created["founder_id"])
        == ("created", "organisation_ready", prepared["founder_id"]),
        f"org create answered {created}",
    )
    probe.person = created["founder_id"]
    return dict(prepared=prepared, created=created)


def signed_for(probe, home, name, did_aw):
    """The person signs for the registered agent did_aw of home, as aweb tells
    the owner of an agent nobody signed for: they invite it, it asks for its
    certificate, they approve it at their terminal by its key's fingerprint,
    and it imports and registers the certificate."""
    child = ["id", "child", "--human", probe.person, "--human-domain", PERSON_DOMAIN]
    request, response = f"{HOMES}/{home}.request.json", f"{HOMES}/{home}.response.json"
    invitation = answer(
        probe.as_person(
            *child,
            "invite",
            "--kind",
            "agent",
            "--subject-id",
            did_aw,
            "--recipient",
            name,
        ),
        "aweb id child --human invite",
    )
    requested = answer(
        probe.aweb(
            home,
            "id",
            "parent",
            "request",
            "--invitation-id",
            invitation["invitation_id"],
            "--parent",
            probe.person,
            "--domain",
            PERSON_DOMAIN,
            "--out",
            request,
        ),
        "aweb id parent request --parent",
    )
    received = answer(
        probe.as_person(*child, "receive", request), "aweb id child --human receive"
    )
    expect(
        (received["id"], received["request_id"]) == (did_aw, requested["request_id"]),
        f"the person received {received}, not {requested}",
    )
    approved = probe.person_types(
        *child,
        "approve",
        requested["request_id"],
        "--out",
        response,
        question=f"Fingerprint {requested['fingerprint']}. "
        f"Does it match what {name} told you? [y/N] ",
        reply="y",
    )
    expect(approved.code == 0, f"approve exited {approved.code}: {approved.stdout}")
    imported = answer(
        probe.aweb(home, "id", "parent", "import", response, "--domain", PERSON_DOMAIN),
        "aweb id parent import",
    )
    expect(
        (imported["id"], imported["registration"]) == (did_aw, "registered"),
        f"import answered {imported}, not {did_aw} registered",
    )
    return imported


def addressed_member(probe, side):
    """The owner's home creates the side's addressed identity, which the
    person signs for and the team key's owner then admits as a global member;
    it fetches its certificate."""
    facts = probe.facts[side]
    person, domain = MEMBERS[side], facts["domain"]
    created = answer(
        probe.aweb(
            facts["owner"], "id", "create", "--name", person, "--domain", domain
        ),
        "aweb id create",
    )
    address = f"{domain}/{person}"
    expect(
        (
            created["status"],
            created["address"],
            created["controller_did"],
            created["registry_url"],
        )
        == ("created", address, facts["controller_did"], REGISTRY),
        f"id create answered {created}",
    )
    registered = probe.registry_get(f"/v1/namespaces/{domain}/addresses/{person}")
    expect(
        registered is not None
        and (registered["did_aw"], registered["current_did_key"])
        == (created["did_aw"], created["did_key"]),
        f"the registry holds the address as {registered}",
    )
    signed = signed_for(probe, facts["owner"], person, created["did_aw"])
    added = answer(
        probe.aweb(
            facts["owner"],
            "id",
            "team",
            "add-member",
            "--team",
            side,
            "--namespace",
            domain,
            "--did",
            created["did_key"],
            "--did-aw",
            created["did_aw"],
            "--address",
            address,
            "--global",
            "--name",
            person,
        ),
        "aweb id team add-member --global",
    )
    fetched = fetch_certificate(probe, side, facts["owner"], added, person)
    facts.update(
        member=dict(
            home=facts["owner"], alias=person, address=address, did_aw=created["did_aw"]
        )
    )
    return dict(
        created=created,
        registered=registered,
        signed=signed,
        added=added,
        fetched=fetched,
    )


def fetch_certificate(probe, side, home, added, alias):
    facts = probe.facts[side]
    fetched = answer(
        probe.aweb(
            home,
            "id",
            "team",
            "fetch-cert",
            "--namespace",
            facts["domain"],
            "--team",
            side,
            "--cert-id",
            added["certificate_id"],
        ),
        "aweb id team fetch-cert",
    )
    expect(
        (fetched["status"], fetched["team_id"], fetched["alias"])
        == ("installed", facts["team_id"], alias),
        f"fetch-cert answered {fetched}",
    )
    return fetched


def local_teammate(probe, side):
    """A teammate's own local did:key, certified by the namespace root against
    the root's agent invitation, admitted to the team by its key's owner."""
    facts = probe.facts[side]
    mate, domain, owner = TEAMMATES[side], facts["domain"], facts["owner"]
    home = f"{side}-{mate}"
    root = ["id", "child", "--as-root", "--domain", domain]
    did = answer(probe.aweb(home, "id", "create", "--local"), "aweb id create --local")[
        "did_key"
    ]
    invitation = answer(
        probe.aweb(owner, *root, "invite", "--kind", "agent", "--recipient", mate),
        "aweb id child --as-root invite",
    )
    request, response = f"{HOMES}/{home}.request.json", f"{HOMES}/{home}.response.json"
    answer(
        probe.aweb(
            home,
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
        probe.aweb(owner, *root, "receive", request), "aweb id child --as-root receive"
    )
    expect(received["id"] == did, f"the root received {received}, not {did}'s request")
    approved = probe.aweb(
        owner, *root, "approve", received["request_id"], "--out", response
    )
    expect(approved.code == 0, f"approve exited {approved.code}: {approved.stderr}")
    imported = answer(
        probe.aweb(
            home,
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
    expect(
        imported["id"] == did and imported["registration"] == "",
        f"import answered {imported}, not {did}'s local chain",
    )
    added = answer(
        probe.aweb(
            owner,
            "id",
            "team",
            "add-member",
            "--team",
            side,
            "--namespace",
            domain,
            "--did",
            did,
            "--name",
            mate,
            "--local",
            "--registry",
            REGISTRY,
        ),
        "aweb id team add-member --local",
    )
    fetched = fetch_certificate(probe, side, home, added, mate)
    facts.update(teammate=dict(home=home, alias=mate, did=did))
    return dict(did=did, added=added, fetched=fetched)


def other(side):
    return "beta" if side == "alpha" else "alpha"


def team_service(probe, side):
    """The team key's owner registers the team with its own server and
    publishes that server as the team's: the server stores the team under the
    registry's key, the other server has no such team, and show-server reads
    the record back verified."""
    facts = probe.facts[side]
    owner, team_id, origin = facts["owner"], facts["team_id"], ORIGINS[side]
    registered = answer(
        probe.aweb(
            owner, "id", "team", "register", "--service", origin, "--team", team_id
        ),
        "aweb id team register",
    )
    expect(
        (
            registered["status"],
            registered["awid_team_id"],
            registered["service_url"],
            registered["controller_did"],
        )
        == ("created", team_id, origin, facts["team_did_key"]),
        f"id team register answered {registered}",
    )
    query = "SELECT team_id, team_did_key FROM aweb.teams WHERE team_id = :'v1'"
    stored = probe.rows(side, query, team_id)
    expect(
        stored == [dict(team_id=team_id, team_did_key=facts["team_did_key"])],
        f"{side} stores the team as {stored}",
    )
    expect(
        probe.rows(other(side), query, team_id) == [],
        f"{other(side)} also stores {team_id}",
    )
    published = answer(
        probe.aweb(
            owner,
            "id",
            "team",
            "set-server",
            "--team",
            side,
            "--namespace",
            facts["domain"],
            "--url",
            origin,
        ),
        "aweb id team set-server",
    )
    expect(
        (
            published["status"],
            published["team_id"],
            published["server_url"],
            published["team_did_key"],
            published["registry_url"],
        )
        == ("published", team_id, origin, facts["team_did_key"], REGISTRY),
        f"id team set-server answered {published}",
    )
    shown = answer(
        probe.aweb(
            owner,
            "id",
            "team",
            "show-server",
            "--team",
            side,
            "--namespace",
            facts["domain"],
        ),
        "aweb id team show-server",
    )
    expect(shown == dict(published, status="verified"), f"show-server answered {shown}")
    return dict(registered=registered, stored=stored, published=published, shown=shown)


def workspace_bindings(probe, side):
    """Both of the side's members connect to their own server: each status
    shows its workspace, the side's server holds the row, the other none."""
    facts = probe.facts[side]
    evidence = {}
    for role in ("member", "teammate"):
        seat = facts[role]
        connected = answer(
            probe.aweb(
                seat["home"],
                "team",
                "connect",
                "--service",
                ORIGINS[side],
                "--team",
                facts["team_id"],
            ),
            "aweb team connect",
        )
        expect(
            (connected["team_id"], connected["alias"])
            == (facts["team_id"], seat["alias"]),
            f"connect answered {connected} for {seat}",
        )
        status = answer(
            probe.aweb(seat["home"], "workspace", "status"), "aweb workspace status"
        )
        expect(
            status["selected_team"] == facts["team_id"]
            and (status["workspace"]["alias"], status["workspace"]["workspace_id"])
            == (seat["alias"], connected["workspace_id"]),
            f"status shows {status}, not the connected workspace",
        )
        query = (
            "SELECT team_id, alias FROM aweb.workspaces "
            "WHERE workspace_id = :'v1'::uuid AND deleted_at IS NULL"
        )
        stored = probe.rows(side, query, connected["workspace_id"])
        expect(
            stored == [dict(team_id=facts["team_id"], alias=seat["alias"])],
            f"{side} stores {stored} for {seat['alias']}'s workspace",
        )
        elsewhere = probe.rows(other(side), query, connected["workspace_id"])
        expect(
            elsewhere == [], f"{other(side)} also stores {seat['alias']}'s workspace"
        )
        evidence[role] = dict(connected=connected, status=status, stored=stored)
    return evidence


def send(probe, side, sender, *args, body):
    facts = probe.facts[side]
    path = f"body-{secrets.token_hex(6)}.md"
    (probe.work / "homes" / path).write_text(body + "\n")
    return probe.aweb(
        sender["home"],
        "--team",
        facts["team_id"],
        "mail",
        "send",
        *args,
        "--body-file",
        f"{HOMES}/{path}",
    )


def inbox_holds(probe, side, seat, message_id, body):
    facts = probe.facts[side]
    listed = answer(
        probe.aweb(
            seat["home"], "--team", facts["team_id"], "mail", "inbox", "--show-all"
        ),
        "aweb mail inbox --show-all",
    )
    found = [m for m in listed["messages"] if m["message_id"] == message_id]
    expect(
        len(found) == 1 and found[0]["body"].strip() == body,
        f"{seat['alias']}'s inbox holds {found} for {message_id}",
    )
    return found[0]


def same_server_mail(probe, side):
    """The teammate mails the addressed member plaintext and the member
    replies in the conversation: both are in the recipients' inboxes and
    stored, in one conversation, on the side's server only."""
    facts = probe.facts[side]
    member, mate = facts["member"], facts["teammate"]
    subject, first, second = f"{side} plans", f"{side} one", f"{side} two"
    sent = answer(
        send(
            probe,
            side,
            mate,
            "--plaintext",
            "--to",
            member["alias"],
            "--subject",
            subject,
            body=first,
        ),
        "aweb mail send",
    )
    received = inbox_holds(probe, side, member, sent["message_id"], first)
    replied = answer(
        send(
            probe,
            side,
            member,
            "--conversation-id",
            sent["conversation_id"],
            body=second,
        ),
        "aweb mail send --conversation-id",
    )
    expect(
        replied["conversation_id"] == sent["conversation_id"],
        f"the reply answered {replied}, not conversation {sent['conversation_id']}",
    )
    answered = inbox_holds(probe, side, mate, replied["message_id"], second)
    query = (
        "SELECT body, content_mode FROM aweb.messages "
        "WHERE conversation_id = :'v1'::uuid ORDER BY created_at"
    )
    stored = probe.rows(side, query, sent["conversation_id"])
    expect(
        [(row["body"].strip(), row["content_mode"]) for row in stored]
        == [(first, "legacy_plaintext_v1"), (second, "legacy_plaintext_v1")],
        f"{side} stores the conversation as {stored}",
    )
    elsewhere = probe.rows(other(side), query, sent["conversation_id"])
    expect(elsewhere == [], f"{other(side)} also stores the conversation: {elsewhere}")
    return dict(
        sent=sent, received=received, replied=replied, answered=answered, stored=stored
    )


def absent_cross_server_route(probe):
    """alpha's member mails beta's member at its address before either
    namespace has a delivery origin, so the send is refused as the
    recipient's having none: exit 2, HTTP 424, recipient_route_missing.
    Neither server stores it,
    and the registry shows the requested address bound to beta's registered
    member and, like its namespace, without an origin. The verdict rests on
    the typed refusal and those independent reads only; the reads are taken
    whatever the refusal was, so a divergence carries them."""
    alpha, beta = probe.facts["alpha"], probe.facts["beta"]
    subject = f"cross-server {secrets.token_hex(4)}"
    result = send(
        probe,
        "alpha",
        alpha["member"],
        "--plaintext",
        "--to-address",
        beta["member"]["address"],
        "--subject",
        subject,
        body="across",
    )
    domain, person = beta["domain"], MEMBERS["beta"]
    reads = dict(
        stored=stored_by_subject(probe, subject),
        address=read_each(
            lambda: probe.registry_get(f"/v1/namespaces/{domain}/addresses/{person}")
        ),
        namespace=read_each(lambda: probe.registry_get(f"/v1/namespaces/{domain}")),
    )
    errors, evidence = absent_route_verdict(
        result,
        reads,
        recipient_did_aw=beta["member"]["did_aw"],
        controller_did=beta["controller_did"],
    )
    expect(not errors, json.dumps(dict(errors=errors, **evidence), default=str))
    return evidence


def stored_by_subject(probe, subject):
    query = "SELECT message_id FROM aweb.messages WHERE subject = :'v1'"
    return {
        side: read_each(lambda side=side: probe.rows(side, query, subject))
        for side in SIDES
    }


def one_side_routed_send(probe, sender_side, recipient_side, refusal):
    """The sender's member mails the recipient's member at its address while
    only alpha's namespace has its origin; the verdict rests on the typed
    refusal and the reads taken independently of it."""
    sender = probe.facts[sender_side]["member"]
    recipient = probe.facts[recipient_side]["member"]
    subject = f"one side routed {secrets.token_hex(4)}"
    result = send(
        probe,
        sender_side,
        sender,
        "--plaintext",
        "--to-address",
        recipient["address"],
        "--subject",
        subject,
        body="before both routes",
    )

    def origin(side):
        namespace = probe.registry_get(f"/v1/namespaces/{DOMAINS[side]}")
        return namespace["default_delivery_origin"]

    reads = dict(
        stored=stored_by_subject(probe, subject),
        origins={side: read_each(lambda side=side: origin(side)) for side in SIDES},
    )
    errors, evidence = one_side_routed_verdict(result, reads, refusal=refusal)
    expect(not errors, json.dumps(dict(errors=errors, **evidence), default=str))
    return evidence


def recipient_unrouted(probe):
    """alpha's routed member mails beta's unrouted member: alpha refuses it as
    the recipient's route, 424 recipient_route_missing."""
    return one_side_routed_send(probe, "alpha", "beta", RECIPIENT_UNROUTED)


def sender_unrouted(probe):
    """beta's unrouted member mails alpha's routed member: alpha refuses the
    sender, 424 sender_route_missing, and beta's answer relays that reason."""
    return one_side_routed_send(probe, "beta", "alpha", SENDER_UNROUTED)


def unknown_recipient(probe):
    """After the exchange, alpha's local teammate mails a name beta's
    namespace does not have: 404 recipient_identity_not_found from alpha's
    server, stored nowhere. A global sender's client would refuse first, as
    it binds every address send to the recipient's registered identity."""
    alpha = probe.facts["alpha"]
    address = f"{DOMAINS['beta']}/{UNKNOWN_NAME}"
    subject = f"unknown {secrets.token_hex(4)}"
    result = send(
        probe,
        "alpha",
        alpha["teammate"],
        "--plaintext",
        "--to-address",
        address,
        "--subject",
        subject,
        body="to nobody",
    )
    reads = dict(
        stored=stored_by_subject(probe, subject),
        address=read_each(
            lambda: probe.registry_get(
                f"/v1/namespaces/{DOMAINS['beta']}/addresses/{UNKNOWN_NAME}"
            )
        ),
    )
    errors, evidence = unknown_recipient_verdict(result, reads, address=address)
    expect(not errors, json.dumps(dict(errors=errors, **evidence), default=str))
    return evidence


def delivery_origin(probe, side):
    """The side's owner, holding its namespace's controller, sets the
    namespace's delivery origin to its own server: the registry records it
    on the namespace, the member's address inherits it, and the same origin
    again is unchanged."""
    facts = probe.facts[side]
    domain, origin = facts["domain"], ORIGINS[side]
    command = (
        "org",
        "set-delivery-origin",
        "--domain",
        domain,
        "--origin",
        origin,
    )
    want = dict(
        domain=domain,
        origin=origin,
        controller_did=facts["controller_did"],
        registry_url=REGISTRY,
    )
    updated = answer(
        probe.aweb(facts["owner"], *command), "aweb org set-delivery-origin"
    )
    expect(
        updated == dict(want, status="updated"),
        f"set-delivery-origin answered {updated}",
    )
    again = answer(
        probe.aweb(facts["owner"], *command),
        "aweb org set-delivery-origin again",
    )
    expect(
        again == dict(want, status="unchanged"),
        f"set-delivery-origin again answered {again}",
    )
    namespace = probe.registry_get(f"/v1/namespaces/{domain}")
    expect(
        namespace is not None
        and namespace["controller_did"] == facts["controller_did"]
        and namespace["default_delivery_origin"] == origin,
        f"the registry holds {side}'s namespace as {namespace}",
    )
    member = facts["member"]
    address = probe.registry_get(f"/v1/namespaces/{domain}/addresses/{MEMBERS[side]}")
    expect(
        address is not None
        and address["did_aw"] == member["did_aw"]
        and address["delivery"] == {"origin": origin, "source": "namespace"},
        f"the registry holds {side}'s member address as {address}",
    )
    return dict(updated=updated, again=again, namespace=namespace, address=address)


def stored_answer_ended(probe, side, address):
    """Wait until side's server reuses no stored answer about the address. It
    keeps one for at most a minute (docs/identity-messaging-contract.md), and
    refusing the address as a sender does not shorten it, so an answer from
    before the address had an origin can outlive the origin's setting."""
    query = (
        "SELECT scope_key, expires_at FROM aweb.federation_authority_results "
        "WHERE (scope_key = 'discovery:' || :'v1' "
        "OR scope_key LIKE 'origin:%:address:' || :'v1') "
        "AND expires_at > clock_timestamp()"
    )
    deadline = time.monotonic() + STORED_ANSWER_LIMIT
    while kept := probe.rows(side, query, address):
        expect(
            time.monotonic() < deadline,
            f"{side} still keeps an answer about {address}: {kept}",
        )
        time.sleep(0.5)


def cross_server_mail(probe):
    """With both origins set, alpha's member mails beta's member at its
    address and beta's member replies in the conversation: each reaches the
    other's inbox, and each server stores both messages under the same ids
    in that one conversation, the receiver's row naming the sender's and
    recipient's registered identities."""
    alpha, beta = probe.facts["alpha"], probe.facts["beta"]
    alice, bob = alpha["member"], beta["member"]
    stored_answer_ended(probe, "alpha", bob["address"])
    subject = f"cross-server {secrets.token_hex(4)}"
    first, second = "across to beta", "back to alpha"
    sent = answer(
        send(
            probe,
            "alpha",
            alice,
            "--plaintext",
            "--to-address",
            bob["address"],
            "--subject",
            subject,
            body=first,
        ),
        "aweb mail send --to-address",
    )
    expect(sent["status"] == "delivered", f"the cross-server send answered {sent}")
    received = inbox_holds(probe, "beta", bob, sent["message_id"], first)
    replied = answer(
        send(
            probe,
            "beta",
            bob,
            "--conversation-id",
            sent["conversation_id"],
            body=second,
        ),
        "aweb mail send --conversation-id",
    )
    expect(
        replied["conversation_id"] == sent["conversation_id"]
        and replied["status"] == "delivered",
        f"the reply answered {replied}, not delivery in conversation {sent['conversation_id']}",
    )
    answered = inbox_holds(probe, "alpha", alice, replied["message_id"], second)
    query = (
        "SELECT message_id, from_did, to_did, body, content_mode FROM aweb.messages "
        "WHERE conversation_id = :'v1'::uuid ORDER BY created_at"
    )
    stored = {side: probe.rows(side, query, sent["conversation_id"]) for side in SIDES}
    for side in SIDES:
        expect(
            [
                (row["message_id"], row["body"].strip(), row["content_mode"])
                for row in stored[side]
            ]
            == [
                (sent["message_id"], first, "legacy_plaintext_v1"),
                (replied["message_id"], second, "legacy_plaintext_v1"),
            ],
            f"{side} stores the conversation as {stored[side]}",
        )
    inbound = (stored["beta"][0], stored["alpha"][1])
    expect(
        [(row["from_did"], row["to_did"]) for row in inbound]
        == [(alice["did_aw"], bob["did_aw"]), (bob["did_aw"], alice["did_aw"])],
        f"the receivers record the parties as {inbound}",
    )
    return dict(
        sent=sent, received=received, replied=replied, answered=answered, stored=stored
    )


def cases():
    each = lambda step: [
        (f"{side}/{step.__name__}", lambda p, s=side: step(p, s)) for side in SIDES
    ]
    return [
        ("head-build", head_build),
        ("answering-person", answering_person),
        *each(namespace_team),
        *each(addressed_member),
        *each(local_teammate),
        *each(team_service),
        *each(workspace_bindings),
        *each(same_server_mail),
        ("absent-cross-server-route", absent_cross_server_route),
        ("alpha/delivery_origin", lambda p: delivery_origin(p, "alpha")),
        ("recipient-unrouted", recipient_unrouted),
        ("sender-unrouted", sender_unrouted),
        ("beta/delivery_origin", lambda p: delivery_origin(p, "beta")),
        ("cross-server-mail", cross_server_mail),
        ("unknown-recipient", unknown_recipient),
    ]


def journey(probe, steps=None, label="native-federation", needs=None):
    """Run the cases in order. A case needs every case before it, so by
    default the first failure ends the journey; a case named in needs needs
    only the cases listed for it. A case whose needs did not all pass is
    recorded as not run."""
    outcomes, status = [], {}
    for name, case in (steps or cases)():
        required = (needs or {}).get(name, tuple(status))
        if any(status[need] != "PASSED" for need in required):
            outcomes.append(dict(case=name, status="NOT_RUN"))
        else:
            try:
                outcomes.append(dict(case=name, status="PASSED", evidence=case(probe)))
            except Exception as error:
                outcomes.append(dict(case=name, status="FAILED", error=repr(error)))
            why = f": {outcomes[-1]['error']}" if "error" in outcomes[-1] else ""
            print(f"{label} {name}: {outcomes[-1]['status']}{why}", flush=True)
        status[name] = outcomes[-1]["status"]
    return outcomes


def source():
    def git(*args):
        return subprocess.run(
            ["git", *args], cwd=REPO, check=True, capture_output=True, text=True
        ).stdout.strip()

    return dict(
        sha=git("rev-parse", "HEAD"),
        tree=git("rev-parse", "HEAD^{tree}"),
        status=git("status", "--porcelain"),
    )


# The candidate gate's lane HOME, created inside the clone after the gate
# proved the clone clean (scripts/candidate-docker-gate.sh).
LANE_HOME_ENTRY = "?? .candidate-home/"


def unaccounted_changes(status, home):
    """The `git status --porcelain` lines that make the build not this
    checkout's source: every line except the gate's own lane HOME, and that
    only when it is this process's HOME."""
    lane_home = Path(home).resolve() == (REPO / ".candidate-home").resolve()
    return [
        line
        for line in status.splitlines()
        if line and not (lane_home and line == LANE_HOME_ENTRY)
    ]


def exit_status(passed, receipt):
    """0 only for passed cases with a written, clean cleanup receipt."""
    return 0 if passed and receipt["clean"] and receipt["work_removed"] else 1


def main(probe_type=None, steps=None, label="native-federation", needs=None):
    """Run one probe: probe_type builds its stack, steps are its cases and
    needs what any of them needs instead of every case before it; evidence
    goes to <LABEL>_EVIDENCE, by default <label>-evidence in the temporary
    directory."""
    probe_type, steps = probe_type or Probe, steps or cases
    variable = label.upper().replace("-", "_") + "_EVIDENCE"
    named = Path(
        os.environ.get(variable) or Path(tempfile.gettempdir()) / f"{label}-evidence"
    )
    # Only the parent is resolved; the entry itself is claimed as named.
    evidence = named.parent.resolve() / named.name
    try:
        claim_evidence(evidence)
    except FileExistsError:
        print(
            f"{label} probe: the evidence path {evidence} already exists; "
            "name a new one",
            file=sys.stderr,
        )
        return 2
    checkout = source()
    (evidence / "source.json").write_text(json.dumps(checkout, indent=2) + "\n")
    work = work_dir()
    probe = probe_type(evidence, work, checkout["sha"])

    def interrupted(signum, _frame):
        raise InterruptedError(f"{label} probe interrupted by signal {signum}")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    outcomes, started, receipt = [], None, None
    try:
        unaccounted = unaccounted_changes(
            checkout["status"], os.environ.get("HOME", "")
        )
        if unaccounted:
            raise RuntimeError(
                "the checkout is not clean; the build would not be its source: "
                + "; ".join(unaccounted)
            )
        started = probe.start()
        (evidence / "stack.json").write_text(json.dumps(started, indent=2) + "\n")
        outcomes = journey(probe, steps, label, needs)
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        receipt = probe.teardown()
        passed = (
            started is not None
            and len(outcomes) == len(steps())
            and all(row["status"] == "PASSED" for row in outcomes)
        )
        (evidence / "results.json").write_text(
            json.dumps(
                dict(source=checkout, passed=passed, outcomes=outcomes), indent=2
            )
            + "\n"
        )
        print(
            json.dumps(
                dict(
                    passed=passed,
                    clean=receipt["clean"],
                    work_removed=receipt["work_removed"],
                )
            ),
            flush=True,
        )
    return exit_status(passed, receipt)


if __name__ == "__main__":
    sys.exit(main())
