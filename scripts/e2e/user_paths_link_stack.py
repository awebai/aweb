#!/usr/bin/env python3
"""The link entry's disposable stack and its readiness check (aweb-adyx.18.1):
the lane's user-path stack, plus the link service's web and worker (the
service image built from the aweb-cloud checkout) on a database and Redis
of their own, and the run-local mail sink. The web serves TLS under a run CA
at ORIGIN = https://link.localhost:P, on one free non-default port P, and
stays on the stack's internal network; the host reaches it through one raw
TCP relay published on its loopback only (user_paths_link_front); nothing
else is published.

The readiness check stops before the first human prompt. Nothing here acts
as a person: no native prompt is answered, nothing is confirmed and no key
is unlocked. It reports which pieces worked: private DNS, same-registry
selection, network membership and port binding (configuration verified),
the HTTPS origin on P, the audience (configuration verified), the worker
and mail sink, the store readback and the web's egress against gate-owned
controls (unverified without them). What only a person can show, the signed
native proposal and the issuing browser's confirmation, stays pending
attendance.

With LINK_ATTENDED=1 and a READY readiness, the attended phase follows: the
sheet and Dashboard's record (origin, pin, deadline), the attended stack's
own hold while Juan runs the person steps (user_paths_link_steps) and the
issuing browser, then, once the run owner releases it, the readback judged
with registry-proof's rows (user_paths_link_readback). Only Juan answers the
prompts, unlocks the key and confirms; the run keeps no passphrase, code or
cookie.

The stack, its admission, timings and cleanup are user_paths_stack's own;
the customer's namespace is the attended entry's world, unchanged."""

import base64
from copy import deepcopy
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import time

import user_paths_stack as stack
import user_paths_attended_stack as attended

IMAGE = os.environ.get("USER_PATHS_ATTENDED_IMAGE")
SERVICE_IMAGE = os.environ.get("LINK_SERVICE_IMAGE")
SERVICE_CHECKOUT = os.environ.get("LINK_SERVICE_CHECKOUT")
SINK_CHECKOUT = os.environ.get("LINK_SINK_CHECKOUT")
# The sink's source: ac's journey_mail_sink.py at or after this commit.
SINK_FLOOR = "48a1e49f"
SINK_FILE = "scripts/journey_mail_sink.py"
HOST = "link.localhost"
REGISTRY = "http://awid:8010"
# The service image runs as this user; its TLS key must be readable by it.
SERVICE_USER = "1001:1001"
# How long the run certificate is valid: the run, with a margin.
CERTIFICATE_LIFETIME = timedelta(hours=2)
# The one address readiness starts a sign-in for; it never completes it.
READINESS_ADDRESS = "readiness@example.test"
# What the web refuses to start with: the worker's values only.
WEB_REFUSES = (
    "AWEB_CLOUD_STORED_KEY_",
    "AWEB_CLOUD_SES_ACCESS_KEY_ID",
    "AWEB_CLOUD_SES_SECRET_ACCESS_KEY",
    "AWEB_CLOUD_OUTBOX_PRIVATE_KEY",
)
LINK = stack.WORK / "link"
TLS = stack.WORK / "link-tls"
SINK = stack.WORK / "sink"
SCRIPTS = [
    "scripts/e2e/user_paths_attended_world.py",
    "scripts/e2e/user_paths_link_readiness.py",
    "scripts/e2e/user_paths_link.py",
    "scripts/e2e/user_paths_link_front.py",
    "scripts/e2e/user_paths_attended_steps.py",
    "scripts/e2e/user_paths_attended_keyring.py",
    "scripts/e2e/user_paths_link_steps.py",
    "scripts/e2e/user_paths_link_readback.py",
    "scripts/e2e/user_paths_link_code.py",
]
# "1" asks for the attended phase after a READY readiness; unset or empty
# runs readiness alone.
ATTENDED = os.environ.get("LINK_ATTENDED")
# What the attended verdict cannot judge: kept by its owner and referenced.
ATTENDED_EXTERNAL = [
    "the issuing browser's confirmation: the link (Dashboard's own receipt)"
]
# What the run keeps from the client container: public ids, exits, the
# attendee's reported prompt counts and the readback's judged rows.
KEPT = [
    "attended-world.json",
    "link-readiness.json",
    "attended/state.json",
    "attended/keyring.txt",
    "attended/readback.json",
]
# Each readiness piece and the kind of evidence it is.
READINESS = [
    ("private DNS", "behaviour"),
    ("same-registry selection", "behaviour"),
    ("network membership", "configuration verified"),
    ("port binding", "configuration verified"),
    ("HTTPS origin on P", "behaviour"),
    ("audience", "configuration verified"),
    ("worker and mail sink", "behaviour"),
    ("store readback", "behaviour"),
    ("web egress denied", "behaviour"),
]
# Gate-owned TCP destinations (host:port, comma-separated) with a listener
# the relay can reach: the comparison that lets a failure from link-web mean
# the network blocked it.
EGRESS_CONTROLS = os.environ.get("LINK_EGRESS_CONTROLS")
PENDING_ATTENDANCE = [
    "the native signed proposal answers 202 confirm_in_browser:"
    " the service accepts the audience",
    "the issuing browser's confirmation: the link",
]
# What this run writes in its evidence directory; begin() removes what an
# earlier invocation left, so none of it is credited to this one.
STAGE_OUTPUTS = [
    "link",
    "harness",
    "release",
    "source-sha.txt",
    "source-status.txt",
    "timings.json",
    "local-images.json",
    "infrastructure.json",
    "services.log",
]


def port_is_free(port):
    """Whether port can be bound on the host's loopback now."""
    probe = socket.socket()
    try:
        probe.bind(("127.0.0.1", port))
    except OSError:
        return False
    finally:
        probe.close()
    return True


def link_port(value, free=port_is_free):
    """P: one free, unprivileged port that is not HTTPS's default."""
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"LINK_PORT {value!r} is not a port number") from None
    if not 1024 <= port <= 65535:
        raise ValueError(f"LINK_PORT {port} is not an unprivileged port")
    if not free(port):
        raise ValueError(f"LINK_PORT {port} is in use on 127.0.0.1")
    return port


def git(checkout, *args):
    return subprocess.run(
        ["git", "-C", str(checkout), *args],
        capture_output=True,
        text=True,
        timeout=30,
    )


def service_source(checkout):
    """The aweb-cloud checkout's head, which the service image must report;
    a checkout with local changes is refused."""
    if not checkout:
        raise RuntimeError("infrastructure: LINK_SERVICE_CHECKOUT is missing")
    status = git(checkout, "status", "--porcelain")
    if status.returncode != 0 or status.stdout.strip():
        raise RuntimeError(f"the service checkout {checkout} is not a clean checkout")
    return git(checkout, "rev-parse", "HEAD").stdout.strip()


def sink_source(checkout, destination, *, floor=SINK_FLOOR):
    """The sink's committed file, copied to destination: the checkout's head
    must contain floor and the file must be as committed. -> its source."""
    if not checkout:
        raise RuntimeError("infrastructure: LINK_SINK_CHECKOUT is missing")
    head = git(checkout, "rev-parse", "HEAD")
    if head.returncode != 0:
        raise RuntimeError(f"the sink checkout {checkout} is not a repository")
    if git(checkout, "merge-base", "--is-ancestor", floor, "HEAD").returncode != 0:
        raise RuntimeError(f"the sink checkout's head does not contain {floor}")
    if git(checkout, "diff", "--quiet", "HEAD", "--", SINK_FILE).returncode != 0:
        raise RuntimeError(f"{SINK_FILE} differs from the checkout's head")
    source = Path(checkout) / SINK_FILE
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination / source.name)
    (destination / source.name).chmod(0o644)
    return dict(
        ac_sha=head.stdout.strip(),
        sink_file=SINK_FILE,
        sink_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    )


def run_secret():
    """32 random bytes, unpadded base64url."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


def service_env(origin, run_secrets, outbox):
    """Each service's environment: the worker's, and the web's once the
    outbox key exists. With no outbox yet, only the one-offs' (the worker's
    without it). -> {"worker": ..., "web": ...}."""
    base = dict(
        AWEB_CLOUD_ENVIRONMENT="development",
        AWEB_CLOUD_DATABASE_URL="postgresql://aweb:disposable@postgres:5432/link",
        AWEB_CLOUD_REDIS_URL="redis://redis:6379/3",
        AWEB_CLOUD_AWID_REGISTRY_URL=REGISTRY,
        AWEB_CLOUD_PUBLIC_ORIGIN=origin,
        AWEB_CLOUD_DASHBOARD_ORIGIN=origin,
        AWEB_CLOUD_EMAIL_HASH_KEY=run_secrets["email_hash_key"],
    )
    worker = dict(
        base,
        AWEB_CLOUD_EMAIL_FROM="signin@example.test",
        AWEB_CLOUD_SES_REGION="us-east-1",
        AWEB_CLOUD_SES_CONFIGURATION_SET="link-run",
        AWEB_CLOUD_SES_ACCESS_KEY_ID="sink",
        AWEB_CLOUD_SES_SECRET_ACCESS_KEY="sink",
        AWEB_CLOUD_SES_ENDPOINT_URL="http://mail-sink:8025",
        AWEB_CLOUD_STORED_KEY_RING=json.dumps({"1": run_secrets["ring"]}),
        AWEB_CLOUD_STORED_KEY_ACTIVE_KEY_ID="1",
    )
    if outbox is None:
        return dict(worker=worker)
    key_id, public_key = outbox
    published = dict(
        AWEB_CLOUD_OUTBOX_PUBLIC_KEYS=json.dumps({key_id: public_key}),
        AWEB_CLOUD_OUTBOX_ACTIVE_KEY_ID=key_id,
    )
    return dict(worker=dict(worker, **published), web=dict(base, **published))


def write_env(path, values):
    """values as a compose environment file only its owner can read."""
    for name, value in values.items():
        if "\n" in value or "\n" in name:
            raise ValueError(f"{name} cannot be written on one line")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as file:
        file.write("".join(f"{name}={value}\n" for name, value in values.items()))
    Path(path).chmod(0o600)


def link_configuration(base, *, port, service_image, runtime_image, dns):
    """base, the lane's stack, plus the link service's web, worker and
    one-offs, the mail sink and the loopback relay. Every service stays on
    the stack's internal network; the relay alone also joins the front
    network, whose one published port is P on the host's loopback, and
    relays it to the web."""
    configured = deepcopy(base)
    limits = dict(mem_limit="1g", pids_limit=256)
    service = dict(image=service_image, dns=[dns], **limits)
    web_command = [
        "uvicorn",
        "--factory",
        "aweb_cloud.main:serving_app",
        "--host",
        "0.0.0.0",
        "--port",
        str(port),
        "--proxy-headers",
        "--forwarded-allow-ips",
        "127.0.0.1",
        "--timeout-keep-alive",
        "120",
        "--ssl-certfile",
        "/tls/chain.crt",
        "--ssl-keyfile",
        "/tls/leaf.key",
    ]
    configured["services"].update(
        {
            "link-web": dict(
                service,
                command=web_command,
                env_file=[str(LINK / "web.env")],
                volumes=[f"{TLS}:/tls:ro"],
                networks={"default": {"aliases": [HOST]}},
            ),
            "link-worker": dict(
                service,
                command=["aweb-cloud", "worker"],
                env_file=[str(LINK / "worker.env")],
            ),
            # The migrations and the outbox key, with the worker's values and
            # no outbox yet.
            "link-keys": dict(
                service,
                command=["aweb-cloud", "migrate"],
                env_file=[str(LINK / "keys.env")],
            ),
            "mail-sink": dict(
                image=runtime_image,
                entrypoint=["python3", "/sink/journey_mail_sink.py"],
                volumes=[f"{SINK}:/sink:ro"],
                **limits,
            ),
            # Docker publishes no port from an internal network; the relay
            # is the one service that can be reached from the host.
            "link-front": dict(
                image=runtime_image,
                entrypoint=["python3", "/front.py", str(port)],
                volumes=[f"{stack.WORK}/user_paths_link_front.py:/front.py:ro"],
                networks={"default": {}, "front": {}},
                ports=[f"127.0.0.1:{port}:{port}"],
                **limits,
            ),
        }
    )
    # Masquerade off is defence in depth only: no claim rests on it.
    configured["networks"]["front"] = {
        "driver_opts": {"com.docker.network.bridge.enable_ip_masquerade": "false"}
    }
    return configured


def outbox_key(stdout):
    """The outbox key `aweb-cloud outbox-key create` printed, as one JSON
    line. -> (key id as a string, public key)."""
    lines = [line for line in stdout.splitlines() if line.strip()]
    if len(lines) != 1:
        raise ValueError(f"outbox-key create printed {len(lines)} lines, not one")
    created = json.loads(lines[0])
    return str(created["key_id"]), created["public_key"]


def published_registry(zone, domain):
    """The registry the namespace's _awid TXT record names in the stack's
    zone, or None when it has no record."""
    for line in zone.splitlines():
        found = re.match(rf'^_awid\.{re.escape(domain)}\.\s.*\sTXT\s+"(.*)"\s*$', line)
        if found:
            fields = dict(
                part.strip().split("=", 1)
                for part in found.group(1).split(";")
                if "=" in part
            )
            return fields.get("registry")
    return None


def configured_audience(environment, origin, registry):
    """The web's configured public origin and registry, from its container's
    environment (NAME=value entries), verified against the run's own. Only
    those two values are kept."""
    wanted = dict(
        AWEB_CLOUD_PUBLIC_ORIGIN=origin, AWEB_CLOUD_AWID_REGISTRY_URL=registry
    )
    found = {}
    for entry in environment:
        name, _, value = entry.partition("=")
        if name in wanted:
            found[name] = value
    return dict(
        ok=found == wanted,
        kind="configuration verified",
        detail=found,
    )


def membership_check(*, web, front, project):
    """Network membership from each container's networks (name -> address):
    the web on the stack's internal network alone, the relay on it and the
    front network. Records the relay's one routable interface."""
    internal, routable = f"{project}_default", f"{project}_front"
    return dict(
        ok=set(web) == {internal} and set(front) == {internal, routable},
        kind="configuration verified",
        detail=dict(
            web=sorted(web),
            relay=sorted(front),
            relay_routable={name: front[name] for name in front if name == routable},
        ),
    )


def egress_destinations(listed):
    """LINK_EGRESS_CONTROLS as (host, port) pairs."""
    destinations = []
    for entry in (listed or "").split(","):
        if entry.strip():
            host, _, port = entry.strip().rpartition(":")
            if not host or not port.isdigit():
                raise ValueError(f"egress control {entry.strip()!r} is not host:port")
            destinations.append((host, int(port)))
    return destinations


def egress_check(observations):
    """Whether link-web's egress is denied, from each destination's two TCP
    connects in this run: the relay's on the routable network (the
    comparison) and link-web's. A destination is blocked only when the relay
    reached it and link-web did not; one link-web reached fails the check;
    with no comparison reached the check proves nothing (ok None)."""
    blocked = [
        o["destination"] for o in observations if o["comparison"] and not o["web"]
    ]
    reached = [o["destination"] for o in observations if o["web"]]
    unverified = [
        o["destination"] for o in observations if not o["comparison"] and not o["web"]
    ]
    if reached:
        ok = False
    elif observations and not unverified:
        ok = True
    else:
        ok = None
    return dict(
        ok=ok,
        kind="behaviour",
        detail=dict(
            blocked=blocked,
            reached_by_web=reached,
            unverified=unverified,
            scope="TCP connect from link-web (internal network only) and from the"
            " relay (internal and front networks), to each gate-owned destination,"
            " in this run",
        ),
    )


def readiness(checks, cleanup_errors=()):
    """The readiness verdict: READY only when no piece failed or is missing
    and the cleanup succeeded. A piece that ran but could prove nothing (ok
    None) is listed unverified. What only a person can show stays pending."""
    failed = [
        name
        for name, _ in READINESS
        if (checks.get(name) or {}).get("ok", False) is False
    ]
    unverified = [
        name
        for name, _ in READINESS
        if name in checks and checks[name].get("ok") is None
    ]
    verdict = dict(
        status="FAILED" if failed or cleanup_errors else "READY",
        checks=checks,
        failed=failed,
        unverified=unverified,
        pending_attendance=PENDING_ATTENDANCE,
    )
    if cleanup_errors:
        verdict["cleanup_errors"] = list(cleanup_errors)
    return verdict


def write_verdict(verdict):
    (stack.EVIDENCE / "link/readiness.json").write_text(
        json.dumps(verdict, indent=2) + "\n"
    )
    summary = f"user-paths-link {verdict['status']}"
    if verdict.get("failed"):
        summary += "; not working: " + ", ".join(verdict["failed"])
    if verdict.get("unverified"):
        summary += "; unverified: " + ", ".join(verdict["unverified"])
    if verdict.get("cleanup_errors"):
        summary += "; cleanup failed: " + "; ".join(verdict["cleanup_errors"])
    summary += "; pending attendance: " + "; ".join(verdict["pending_attendance"])
    (stack.EVIDENCE / "link/summary.txt").write_text(summary + "\n")
    print(summary, flush=True)


def begin():
    """This invocation's evidence before any prerequisite: an earlier run's
    outputs are removed and the verdict stands FAILED until the run
    concludes."""
    for name in STAGE_OUTPUTS:
        path = stack.EVIDENCE / name
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
    (stack.EVIDENCE / "link").mkdir()
    write_verdict(
        dict(
            status="FAILED",
            failed=["not concluded"],
            pending_attendance=PENDING_ATTENDANCE,
        )
    )


def admit_inputs(check):
    """check's answer; a refused input fails the run as the lane's admission
    does: before anything is allocated, its scratch removed and the refusal
    recorded."""
    try:
        return check()
    except Exception as error:
        shutil.rmtree(stack.WORK, ignore_errors=True)
        (stack.EVIDENCE / "infrastructure.json").write_text(
            json.dumps(dict(status="FAILED", error=str(error)), indent=2)
        )
        raise RuntimeError("user-paths-link input refused: " + str(error)) from error


def add_link_database():
    """The service's database, made in init.sql as the lane makes peer's."""
    with (stack.WORK / "init.sql").open("a") as init:
        init.write(
            "CREATE DATABASE link;\n\\connect link\nCREATE EXTENSION pgcrypto WITH SCHEMA public;\n"
        )


def published_ports(listed):
    """The ports `compose ps --format json` reports published, as
    (service, address, port), from one object per line or one array."""
    text = listed.strip()
    entries = (
        json.loads(text)
        if text.startswith("[")
        else [json.loads(line) for line in text.splitlines() if line.strip()]
    )
    return sorted(
        (entry["Service"], publisher.get("URL"), publisher.get("PublishedPort"))
        for entry in entries
        for publisher in entry.get("Publishers") or []
        if publisher.get("PublishedPort")
    )


def admit_service_image(reference):
    """The service image, local and never pulled. -> its id."""
    if not reference:
        raise RuntimeError(
            "infrastructure: LINK_SERVICE_IMAGE is missing; Dispatch builds it from the service checkout"
        )
    inspected = stack.run(
        "docker", "image", "inspect", reference, capture=True, timeout=30
    )
    stack.LOCAL_IMAGES["service"] = json.loads(inspected.stdout)[0]["Id"]
    (stack.EVIDENCE / "local-images.json").write_text(
        json.dumps(stack.LOCAL_IMAGES, indent=2)
    )


def run_certificate():
    """The run CA and the web's leaf for HOST, made by the service
    checkout's run_tls in TLS: the key is readable by the service's user
    only, and the CA key is never written. -> the leaf's SPKI pin."""
    TLS.mkdir()
    TLS.chmod(0o755)
    program = (
        "import json,sys\n"
        "from datetime import timedelta\n"
        "from pathlib import Path\n"
        "from tests.browser.serving import run_tls\n"
        "made=run_tls(Path(sys.argv[1]),host=sys.argv[2],valid_for=timedelta(seconds=int(sys.argv[3])))\n"
        "print(json.dumps(dict(pin=made.pin,files=sorted(p.name for p in Path(sys.argv[1]).iterdir()))))\n"
    )
    made = subprocess.run(
        [
            "uv",
            "run",
            "--locked",
            "python",
            "-c",
            program,
            str(TLS),
            HOST,
            str(int(CERTIFICATE_LIFETIME.total_seconds())),
        ],
        cwd=Path(SERVICE_CHECKOUT) / "backend",
        check=True,
        capture_output=True,
        text=True,
        timeout=180,
    )
    answer = json.loads(made.stdout.strip().splitlines()[-1])
    if answer["files"] != ["ca.crt", "chain.crt", "leaf.key"]:
        raise RuntimeError(f"run_tls wrote {answer['files']}")
    for name in ("ca.crt", "chain.crt"):
        (TLS / name).chmod(0o644)
    return answer["pin"]


def in_client(name, *argv, timeout, user=None):
    """argv run in the client container; its stderr kept as evidence under
    name. -> its stdout."""
    options = ["--user", user] if user else []
    try:
        done = stack.compose(
            "exec", "-T", *options, "cli", *argv, capture=True, timeout=timeout
        )
    except subprocess.CalledProcessError as failed:
        (stack.EVIDENCE / f"link/{name}.stderr.txt").write_text(failed.stderr or "")
        raise
    (stack.EVIDENCE / f"link/{name}.stderr.txt").write_text(done.stderr)
    return done.stdout


def start_service(origin, port, run_secrets):
    """The link service on the started stack: its own database, the
    migrations and the outbox key as one-offs, then the web, the worker and
    the sink. -> the outbox key id."""
    configured = json.loads(stack.COMPOSE.read_text())
    dns = configured["services"]["awid"]["dns"][0]
    LINK.mkdir()
    LINK.chmod(0o700)
    write_env(LINK / "keys.env", service_env(origin, run_secrets, None)["worker"])
    # Compose reads every service's file; these stay empty until the outbox key exists.
    write_env(LINK / "web.env", {})
    write_env(LINK / "worker.env", {})
    stack.COMPOSE.write_text(
        json.dumps(
            link_configuration(
                configured,
                port=port,
                service_image=stack.LOCAL_IMAGES["service"],
                runtime_image=stack.LOCAL_IMAGES["runtime"],
                dns=dns,
            )
        )
    )
    stack.compose(
        "run", "--rm", "--no-deps", "--pull", "never", "link-keys", timeout=180
    )
    created = stack.compose(
        "run",
        "--rm",
        "--no-deps",
        "--pull",
        "never",
        "link-keys",
        "aweb-cloud",
        "outbox-key",
        "create",
        capture=True,
        timeout=60,
    )
    outbox = outbox_key(created.stdout)
    env = service_env(origin, run_secrets, outbox)
    write_env(LINK / "web.env", env["web"])
    write_env(LINK / "worker.env", env["worker"])
    # The key file belongs to the service's user, readable by it alone.
    stack.compose(
        "run",
        "--rm",
        "--no-deps",
        "--pull",
        "never",
        "--user",
        "0:0",
        "--entrypoint",
        "sh",
        "cli",
        "-c",
        f"chown {SERVICE_USER} /work/link-tls/leaf.key && chmod 0400 /work/link-tls/leaf.key",
        timeout=60,
    )
    stack.compose(
        "up",
        "--pull",
        "never",
        "-d",
        "mail-sink",
        "link-worker",
        "link-web",
        "link-front",
        timeout=120,
    )
    return outbox[0]


def trust_run_ca():
    """The run CA in the client container's own system store only."""
    in_client(
        "trust",
        "sh",
        "-c",
        "cp /work/link-tls/ca.crt /usr/local/share/ca-certificates/link-run.crt && update-ca-certificates",
        timeout=60,
        user="0:0",
    )


def only_listener(port):
    """Whether the run's one published port is the web's P on loopback."""
    published = published_ports(
        stack.compose("ps", "--format", "json", capture=True, timeout=30).stdout
    )
    return published == [("link-front", "127.0.0.1", port)], published


def host_front(origin, port, pin):
    """GET origin/ready from the host through its loopback, trusting only
    the run CA and requiring the leaf's pin. -> (ok, status)."""
    answered = subprocess.run(
        [
            "curl",
            "--silent",
            "--show-error",
            "--max-time",
            "20",
            "--resolve",
            f"{HOST}:{port}:127.0.0.1",
            "--cacert",
            str(TLS / "ca.crt"),
            "--pinnedpubkey",
            f"sha256//{pin}",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            origin + "/ready",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return (
        answered.returncode == 0 and answered.stdout == "200",
        answered.stdout or answered.stderr.strip(),
    )


def container(service):
    """The id of service's one container in this run's project."""
    return stack.compose("ps", "-q", service, capture=True, timeout=30).stdout.strip()


def inspected(service, template):
    return json.loads(
        stack.run(
            "docker",
            "inspect",
            "--format",
            template,
            container(service),
            capture=True,
            timeout=30,
        ).stdout
    )


def networks(service):
    """service's networks, name -> its address on each."""
    attached = inspected(service, "{{json .NetworkSettings.Networks}}")
    return {name: network.get("IPAddress") for name, network in attached.items()}


def connects(service, python, host, port):
    """Whether a TCP connect from inside service to host:port succeeds
    within five seconds."""
    try:
        stack.compose(
            "exec",
            "-T",
            service,
            python,
            "-c",
            "import socket,sys;socket.create_connection((sys.argv[1],int(sys.argv[2])),5)",
            host,
            str(port),
            capture=True,
            timeout=30,
        )
    except subprocess.CalledProcessError:
        return False
    return True


def keep_outputs():
    for relative in KEPT:
        source = stack.WORK / relative
        if source.exists():
            shutil.copy2(source, stack.EVIDENCE / "link" / Path(relative).name)


def attended_requested(value):
    if value in (None, ""):
        return False
    if value != "1":
        raise ValueError(f"LINK_ATTENDED is {value!r}: set it to 1 or leave it unset")
    return True


def fixture_address():
    """This run's own sign-in address; the internal sink receives its mail."""
    return f"person-{secrets.token_hex(4)}@example.test"


def browser_deadline(*, now, hold_seconds, certificate_until):
    """When the issuing browser's part must be over (Unix seconds): the
    hold's end, or the run certificate's, whichever comes first."""
    return int(min(now + hold_seconds, certificate_until))


def browser_record(origin, pin, deadline):
    """What Dashboard's issuing browser is given: the origin, the leaf's pin
    and the deadline, all public."""
    record = dict(origin=origin, pin=pin, deadline=deadline)
    (stack.EVIDENCE / "link/browser.json").write_text(
        json.dumps(record, indent=2) + "\n"
    )
    return record


def link_sheet(address, record):
    """The attendee's commands, in the order they type them."""
    lines = [
        "Attended link run: Juan's steps at the client container's terminal and",
        "in the issuing browser. Only you answer the prompts, unlock the human",
        "key and confirm; nothing else answers for you.",
        "",
        "1. Open a terminal on this host and attach to the client container:",
        f"   {attended.attach_command()}",
        "2. Start this session's keyring (type a throwaway password twice):",
        "   python3 /work/user_paths_attended_keyring.py",
        "3. Run each person step in turn, reading what each says first, until",
        "   the link step asks for the dashboard's link code:",
        "   python3 /work/user_paths_link_steps.py next",
        "   A refused step stays next; tell the run owner before going on.",
        "4. In the issuing browser, open the dashboard and sign in:",
        f"   origin {record['origin']}",
        f"   address {address}",
        "   The sign-in code is in this run's own mail sink; read it in the",
        "   attached terminal (it prints the code and keeps nothing):",
        f"   python3 /work/user_paths_link_code.py {address}",
        "   The browser must trust only this run's certificate:",
        f"   pin (SPKI SHA-256) {record['pin']}",
        "5. Issue a link code in the dashboard, paste it at the link step's",
        "   prompt and answer its confirmation yourself.",
        "6. In the issuing browser, check the displayed ID is the one the link",
        "   step proposed, then confirm it there.",
        "7. When the browser shows the link, the run owner releases the hold:",
        f"   touch {attended.RELEASE}",
        "",
        f"The hold ends as not attended at {record['deadline']} (Unix seconds) without a release.",
    ]
    text = "\n".join(lines) + "\n"
    (stack.EVIDENCE / "link/sheet.txt").write_text(text)
    print(text, flush=True)
    return text


def attended_verdict(outcome, rows, cleanup_errors=()):
    """The attended phase's verdict from the hold's outcome and the
    readback's judged rows: PASSED only when it was released, every row ran
    without a fault and the cleanup succeeded."""
    if outcome != "released":
        verdict = dict(status="NOT ATTENDED", outcome=outcome, credited=[])
    else:
        credited = [name for name, faults in rows if not faults]
        verdict = dict(
            status="PASSED" if rows and len(credited) == len(rows) else "FAILED",
            outcome=outcome,
            credited=credited,
            not_credited={name: faults for name, faults in rows if faults},
        )
    verdict["external"] = ATTENDED_EXTERNAL
    if cleanup_errors:
        verdict.update(status="FAILED", cleanup_errors=list(cleanup_errors))
    (stack.EVIDENCE / "link/attended.json").write_text(
        json.dumps(verdict, indent=2) + "\n"
    )
    return verdict


def main():
    begin()

    # A gate timeout/interrupt must reach the same owned cleanup as a failure.
    def interrupted(signum, _frame):
        raise InterruptedError(f"user-paths-link interrupted by signal {signum}")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    stack.admit_local_images(
        IMAGE,
        "infrastructure: USER_PATHS_ATTENDED_IMAGE is missing; build it with make user-paths-attended-image",
    )

    def inputs():
        admit_service_image(SERVICE_IMAGE)
        port = link_port(os.environ.get("LINK_PORT"))
        sources = dict(service_sha=service_source(SERVICE_CHECKOUT))
        sources.update(sink_source(SINK_CHECKOUT, SINK))
        return (
            port,
            sources,
            egress_destinations(EGRESS_CONTROLS),
            attended_requested(ATTENDED),
        )

    port, sources, egress, attend = admit_inputs(inputs)
    origin = f"https://{HOST}:{port}"
    stack.prepare_container_inputs()
    add_link_database()
    for relative in SCRIPTS:
        shutil.copy2(stack.REPO / relative, stack.WORK / Path(relative).name)
        (stack.WORK / Path(relative).name).chmod(0o644)
        shutil.copy2(stack.REPO / relative, stack.EVIDENCE / "harness")
    source_sha = stack.run("git", "rev-parse", "HEAD", capture=True).stdout.strip()
    (stack.EVIDENCE / "source-sha.txt").write_text(source_sha + "\n")
    (stack.EVIDENCE / "source-status.txt").write_text(
        stack.run("git", "status", "--porcelain", capture=True).stdout
    )
    stack.COMPOSE.write_text(json.dumps(stack.configuration()))
    checks = {}
    # The attended phase's hold outcome, judged rows and verdict; None when
    # it never ran.
    outcome, rows, attended_run = None, [], None
    try:
        with stack.phase("certificate"):
            # Taken before issue, so the certificate outlives what it bounds.
            certificate_until = time.time() + CERTIFICATE_LIFETIME.total_seconds()
            pin = run_certificate()
        sources.update(origin=origin, pin=pin)
        (stack.EVIDENCE / "link/sources.json").write_text(
            json.dumps(sources, indent=2) + "\n"
        )
        with stack.phase("setup"):
            stack.start_stack()
            start_service(
                origin, port, dict(ring=run_secret(), email_hash_key=run_secret())
            )
            trust_run_ca()
        with stack.phase("world"):
            in_client(
                "world",
                "env",
                "AWEB_BIN=" + stack.AWEB_BINARY,
                "python3",
                "/work/user_paths_attended_world.py",
                "/work/attended-world.json",
                timeout=180,
            )
        world = json.loads((stack.WORK / "attended-world.json").read_text())
        domain = world["inputs"]["domain"]
        # The world's team create succeeds only once the client's resolver
        # serves the namespace's _awid record (user_paths_aweb.once_served).
        checks["private DNS"] = dict(
            ok=True, kind="behaviour", detail=dict(namespace=domain)
        )
        registry = published_registry(
            (stack.WORK / "dns/test.zone").read_text(), domain
        )
        checks["same-registry selection"] = dict(
            ok=registry == REGISTRY, kind="behaviour", detail=dict(published=registry)
        )
        with stack.phase("readiness"):
            in_client(
                "readiness",
                "env",
                "AWEB_BIN=" + stack.AWEB_BINARY,
                "python3",
                "/work/user_paths_link_readiness.py",
                origin,
                sources["service_sha"],
                READINESS_ADDRESS,
                "/work/link-readiness.json",
                timeout=300,
            )
            inside = json.loads((stack.WORK / "link-readiness.json").read_text())
            checks["network membership"] = membership_check(
                web=networks("link-web"),
                front=networks("link-front"),
                project=stack.PROJECT,
            )
            listener_ok, listened = only_listener(port)
            checks["port binding"] = dict(
                ok=listener_ok,
                kind="configuration verified",
                detail=dict(published=listened),
            )
            front_ok, front = host_front(origin, port, pin)
            checks["HTTPS origin on P"] = dict(
                ok=inside["origin"]["ok"] and front_ok,
                kind="behaviour",
                detail=dict(
                    client=inside["origin"]["detail"],
                    host_loopback_with_pin=front,
                    scope="the client container through the system store; the host"
                    " through 127.0.0.1:P and the relay, trusting only the run CA"
                    " and requiring the leaf's pin",
                ),
            )
            environment = inspected("link-web", "{{json .Config.Env}}")
            checks["audience"] = configured_audience(environment, origin, REGISTRY)
            checks["web egress denied"] = egress_check(
                [
                    dict(
                        destination=f"{host}:{number}",
                        comparison=connects("link-front", "python3", host, number),
                        web=connects("link-web", "python", host, number),
                    )
                    for host, number in egress
                ]
            )
            checks["worker and mail sink"] = inside["worker and mail sink"]
            checks["store readback"] = inside["store readback"]
        if attend:
            outcome = "readiness not READY"
        if attend and readiness(checks)["status"] == "READY":
            address = fixture_address()
            deadline = browser_deadline(
                now=time.time(),
                hold_seconds=attended.HOLD_SECONDS,
                certificate_until=certificate_until,
            )
            link_sheet(address, browser_record(origin, pin, deadline))
            with stack.phase("hold"):
                outcome = attended.hold(max(0, deadline - time.time()))
            if outcome == "released":
                with stack.phase("readback"):
                    in_client(
                        "readback",
                        "env",
                        "AWEB_BIN=" + stack.AWEB_BINARY,
                        "python3",
                        "/work/user_paths_link_readback.py",
                        origin,
                        "/work/attended/readback.json",
                        timeout=120,
                    )
                    rows = json.loads(
                        (stack.WORK / "attended/readback.json").read_text()
                    )["rows"]
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        cleanup_errors = stack.owned_cleanup([("link outputs", keep_outputs)])
        stack.TIMINGS["total"] = round(time.monotonic() - stack.START, 3)
        (stack.EVIDENCE / "timings.json").write_text(
            json.dumps(stack.TIMINGS, indent=2) + "\n"
        )
        verdict = readiness(checks, cleanup_errors)
        write_verdict(verdict)
        if outcome is not None:
            attended_run = attended_verdict(outcome, rows, cleanup_errors)
        if cleanup_errors:
            raise RuntimeError("; ".join(cleanup_errors))
    assert verdict["status"] == "READY", verdict
    if attend:
        assert attended_run["status"] == "PASSED", attended_run


if __name__ == "__main__":
    main()
