#!/usr/bin/env python3
"""The link entry's disposable stack and its readiness check (aweb-adyx.18.1):
the lane's user-path stack, plus the link service's web and worker (the
service image built from the aweb-cloud checkout) on a database and Redis
of their own, and the run-local mail sink. The web serves TLS under a run CA
at ORIGIN = https://link.localhost:P, P = 18443. Every service is on one
internal, IPv4-isolated network without IPv6, and nothing is published. The
host reaches the web only by exec'ing RELAY_ARGV in the idle relay
(user_paths_link_relay), as the run owner's wrapper does for each loopback
connection. Every service but the resolver resolves through the stack's
CoreDNS, which serves the test zone and refuses every other name.

The readiness check stops before the first human prompt. Nothing here acts
as a person: no native prompt is answered, nothing is confirmed and no key
is unlocked. It reports which pieces worked: private DNS, same-registry
selection, the network boundary and one network with nothing published
(configuration verified), the in-run boundary and scoped DNS (each
container's own view, user_paths_link_probe), the HTTPS origin on P from
the client and through the relay, the audience (configuration verified),
the worker and mail sink, the store readback and the link reads (each of
registry-proof's reads once, for a never-linked probe). What only a person can
show, the signed native proposal and the issuing browser's confirmation,
stays pending attendance.

With LINK_ATTENDED=1 and a READY readiness with nothing unverified, the
attended phase follows: link/relay.json (the relay's project, container and
argv), link/browser.json (origin, pin, leaf fingerprint, deadline), the
readiness verdict and the sheet, then link/ready, the wrapper's signal to
open. The attended stack's own hold runs while Juan runs the person steps
(user_paths_link_steps) and the issuing browser; once the wrapper has
closed everything it opened and written the release, the readback is
judged with registry-proof's rows (user_paths_link_readback). Cleanup
withdraws link/ready first. Only Juan answers the prompts, unlocks the key
and confirms; the run keeps no passphrase, code or cookie.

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
import ssl
import subprocess
import threading
import time

import user_paths_stack as stack
import user_paths_attended_stack as attended
import user_paths_link_probe as probing

IMAGE = os.environ.get("USER_PATHS_ATTENDED_IMAGE")
SERVICE_IMAGE = os.environ.get("LINK_SERVICE_IMAGE")
SERVICE_CHECKOUT = os.environ.get("LINK_SERVICE_CHECKOUT")
SINK_CHECKOUT = os.environ.get("LINK_SINK_CHECKOUT")
# The sink's source: ac's journey_mail_sink.py at or after this commit.
SINK_FLOOR = "48a1e49f"
SINK_FILE = "scripts/journey_mail_sink.py"
HOST = "link.localhost"
# The port ORIGIN and the audience name; the wrapper's loopback listener and
# the web both use it.
PORT = 18443
# What the attended wrapper runs by `docker exec -i` in the relay container,
# once per browser connection.
RELAY_ARGV = ["python3", "/relay/pipe.py", str(PORT)]
# Where the in-run boundary is observed, each from its own view.
BOUNDARY_SERVICES = ("link-relay", "link-web")
# Services whose images have no Python to run the probe's query in; their
# resolver upstreams are read with cat and judged alone.
UNQUERIED_SERVICES = ("postgres", "redis")
# The answers a connect gives when no route leads out. A refusal or a
# permission error means something answered, so it is not one of them.
BLOCKED_CONNECT = ("ENETUNREACH", "EHOSTUNREACH", "timeout")
# The interpreter on each service image's PATH: the service image's
# python, the runtime image's python3 elsewhere.
INTERPRETERS = {"link-web": "python", "link-worker": "python"}
# CoreDNS refuses an external name, and Docker's embedded resolver, which
# then has no other upstream to try, answers the client SERVFAIL
# (moby daemon/libnetwork/resolver.go, forwardExtDNS).
EMBEDDED_ANSWER = "SERVFAIL"
# The stack's one network: no route out of the subnet, no gateway address
# on the host side of the bridge, no IPv6.
NETWORK = {
    "internal": True,
    "enable_ipv6": False,
    "driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
}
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
    "scripts/e2e/user_paths_link_relay.py",
    "scripts/e2e/user_paths_link_probe.py",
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
    "the issuing browser's confirmation of the link: aweb-cloud main 6a7bdda's own tests"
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
    ("network boundary", "configuration verified"),
    ("one network, nothing published", "configuration verified"),
    ("in-run boundary", "behaviour"),
    ("scoped DNS", "behaviour"),
    ("HTTPS origin on P", "behaviour"),
    ("audience", "configuration verified"),
    ("worker and mail sink", "behaviour"),
    ("store readback", "behaviour"),
    ("link reads", "behaviour"),
]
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
    """P: PORT, free on the host's loopback now; no other port is chosen."""
    if value != str(PORT):
        raise ValueError(f"LINK_PORT is {value!r}: this entry serves only {PORT}")
    port = PORT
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
    # The web refuses to start unless both are true; nothing else reads them.
    web_only = dict(
        AWEB_REQUIRE_REGISTERED_CERTIFICATES="true",
        AWEB_ENFORCE_TEAM_KEY_PINS="true",
    )
    return dict(
        worker=dict(worker, **published), web=dict(base, **published, **web_only)
    )


def write_env(path, values):
    """values as a compose environment file only its owner can read."""
    for name, value in values.items():
        if "\n" in value or "\n" in name:
            raise ValueError(f"{name} cannot be written on one line")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as file:
        file.write("".join(f"{name}={value}\n" for name, value in values.items()))
    Path(path).chmod(0o600)


def link_corefile():
    """The entry's CoreDNS: the lane's test zone, and a refusal for every
    other name. Each query is logged. It forwards nothing, so it makes no
    lookups of its own; Docker's embedded resolver answers the stack's
    container names and aliases before it asks CoreDNS."""
    return (
        "test:53 {\n log\n file /zones/test.zone { reload 1s }\n}\n"
        ".:53 {\n log\n acl {\n  block\n }\n}\n"
    )


def link_network(base, dns):
    """base on the entry's one network; once the resolver's address is
    known, every service but the resolver itself resolves through it, so
    Docker's embedded resolver forwards to CoreDNS and not to the host."""
    configured = deepcopy(base)
    configured["networks"]["default"] = deepcopy(NETWORK)
    if dns:
        for name, service in configured["services"].items():
            if name != "dns":
                service["dns"] = [dns]
    return configured


def link_configuration(base, *, port, service_image, runtime_image, dns):
    """base, the lane's stack, plus the link service's web, worker and
    one-offs, the mail sink and the relay, all on the one network, with
    nothing published. The wrapper reaches the web only through the relay's
    fixed argv."""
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
            # Idle until the wrapper runs RELAY_ARGV in it.
            "link-relay": dict(
                image=runtime_image,
                entrypoint=["sleep", "infinity"],
                volumes=[f"{stack.WORK}/user_paths_link_relay.py:/relay/pipe.py:ro"],
                **limits,
            ),
        }
    )
    return link_network(configured, dns)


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


def network_check(inspected):
    """The one network as Docker reads it back: internal, the isolated
    gateway mode, no IPv6 and no gateway in any IPAM entry."""
    config = (inspected.get("IPAM") or {}).get("Config") or []
    options = inspected.get("Options") or {}
    return dict(
        ok=inspected.get("Internal") is True
        and inspected.get("EnableIPv6") is False
        and options.get("com.docker.network.bridge.gateway_mode_ipv4") == "isolated"
        and not any(entry.get("Gateway") for entry in config),
        kind="configuration verified",
        detail=dict(
            name=inspected.get("Name"),
            internal=inspected.get("Internal"),
            ipv6=inspected.get("EnableIPv6"),
            gateway_mode_ipv4=options.get(
                "com.docker.network.bridge.gateway_mode_ipv4"
            ),
            gateways=[entry["Gateway"] for entry in config if entry.get("Gateway")],
            subnets=[entry.get("Subnet") for entry in config],
        ),
    )


def placement_check(attached, network, published):
    """Every container on network only, and nothing published."""
    elsewhere = sorted(name for name, names in attached.items() if names != [network])
    return dict(
        ok=bool(attached) and not elsewhere and not published,
        kind="configuration verified",
        detail=dict(networks=attached, elsewhere=elsewhere, published=published),
    )


def boundary_check(observed):
    """From each of link-web's and the relay's own view: no default route,
    IPv6 loopback only, no public TCP, no proxy variables."""

    def holds(seen):
        return (
            seen["route_read"] == "read"
            and seen["default_route"] is False
            and seen["ipv6_read"] in ("read", "absent")
            and set(seen["ipv6"]) <= {"::1"}
            and seen["public_tcp"] in BLOCKED_CONNECT
            and not seen["proxy_names"]
        )

    failed = sorted(
        name
        for name in BOUNDARY_SERVICES
        if name not in observed or not holds(observed[name])
    )
    return dict(
        ok=not failed,
        kind="behaviour",
        detail=dict(
            failed=failed,
            observed={
                name: {
                    key: seen[key]
                    for key in (
                        "route_read",
                        "routes",
                        "default_route",
                        "ipv6_read",
                        "ipv6",
                        "public_tcp",
                        "proxy_names",
                    )
                }
                for name, seen in observed.items()
            },
            scope="each container's own route table, IPv6 addresses, environment and one TCP"
            " connect to 1.1.1.1:443, in this run; host access paths Docker Desktop keeps"
            " outside the route table are not observed",
        ),
    )


def dns_check(services, resolver, dns, log):
    """Each service's embedded resolver forwards to CoreDNS only. Its direct
    query for an external name reaches CoreDNS, whose log line for that
    name says REFUSED, and comes back EMBEDDED_ANSWER; UNQUERIED_SERVICES
    are judged by their upstreams alone. CoreDNS's own container is the
    named exception: it serves link_corefile exactly, which forwards
    nothing, and coredns is PID 1 and its only other process; its
    upstreams are recorded, unjudged."""
    lines = log.splitlines()
    judged, failed = {}, []
    for name, seen in sorted(services.items()):
        holds = seen["ext_servers"] == [dns]
        line = None
        if seen["query"] is None:
            holds = holds and name in UNQUERIED_SERVICES
        else:
            asked = seen["query"]["name"]
            logged = [entry for entry in lines if f'"A IN {asked}. ' in entry]
            refused = [entry for entry in logged if '" REFUSED ' in entry]
            line = refused[0] if refused else (logged[0] if logged else None)
            holds = (
                holds and seen["query"]["answer"] == EMBEDDED_ANSWER and bool(refused)
            )
        judged[name] = dict(
            ext_servers=seen["ext_servers"], query=seen["query"], log=line
        )
        if not holds:
            failed.append(name)
    corefile = resolver["corefile"]
    exception_holds = (
        corefile == link_corefile()
        and len(resolver["processes"]) == 1
        and resolver["processes"][0][0] == 1
        and resolver["processes"][0][1][:1] == ["/opt/user-paths/coredns"]
    )
    if not exception_holds:
        failed.append("dns")
    return dict(
        ok=bool(services) and not failed,
        kind="behaviour",
        detail=dict(
            failed=failed,
            services=judged,
            resolver=dict(
                ext_servers_unjudged=resolver["ext_servers"],
                processes=resolver["processes"],
                serves_link_corefile=corefile == link_corefile(),
            ),
            scope="each service's resolv.conf upstreams and, where it has Python,"
            " one direct query to 127.0.0.11 for a name of its own, matched in"
            " CoreDNS's log, in this run",
        ),
    )


def der_items(data):
    """The DER elements in data, as (tag, whole element, content)."""
    items, at = [], 0
    while at < len(data):
        tag, length = data[at], data[at + 1]
        head = 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(data[at + 2 : at + 2 + count], "big")
            head += count
        items.append(
            (tag, data[at : at + head + length], data[at + head : at + head + length])
        )
        at += head + length
    return items


def spki_pin(der):
    """The base64 SHA-256 of a certificate's SubjectPublicKeyInfo."""
    ((_, _, certificate),) = der_items(der)
    _, _, tbs = der_items(certificate)[0]
    fields = der_items(tbs)
    # version [0] is optional; then serial, signature, issuer, validity,
    # subject, subjectPublicKeyInfo.
    if fields[0][0] == 0xA0:
        fields = fields[1:]
    return base64.b64encode(hashlib.sha256(fields[5][1]).digest()).decode()


def leaf_fingerprint(chain_pem):
    """The SHA-256 fingerprint of the chain's first certificate, as
    colon-separated upper-case hex."""
    first = chain_pem[
        : chain_pem.index("-----END CERTIFICATE-----")
        + len("-----END CERTIFICATE-----")
    ]
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(first)).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def relay_tls(open_stream, *, host, port, ca_file, pin, timeout=30):
    """GET /ready over TLS through one stream the relay carries, trusting
    only ca_file, checking host and requiring pin. open_stream() -> (writer,
    reader, close); the stream is closed after timeout seconds whatever its
    state. -> dict(ok, status, pin, fingerprint) or the error."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(ca_file))
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=host)
    writer, reader, close_stream = open_stream()
    closing = threading.Lock()
    closed = []

    def close():
        with closing:
            if not closed:
                closed.append(True)
                close_stream()

    deadline = threading.Timer(timeout, close)
    deadline.start()

    def flush():
        pending = memoryview(outgoing.read())
        while pending:
            pending = pending[writer.write(pending) :]

    def fill():
        data = reader.read(65536)
        if data:
            incoming.write(data)
        else:
            incoming.write_eof()

    def step(operation, *args):
        while True:
            try:
                answer = operation(*args)
                flush()
                return answer
            except ssl.SSLWantReadError:
                flush()
                fill()

    try:
        step(tls.do_handshake)
        der = tls.getpeercert(binary_form=True)
        presented = spki_pin(der)
        fingerprint = hashlib.sha256(der).hexdigest().upper()
        fingerprint = ":".join(
            fingerprint[i : i + 2] for i in range(0, len(fingerprint), 2)
        )
        if presented != pin:
            return dict(
                ok=False,
                pin=presented,
                fingerprint=fingerprint,
                error="the leaf's pin differs",
            )
        step(
            tls.write,
            f"GET /ready HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode(),
        )
        answer = b""
        while b"\r\n" not in answer:
            try:
                chunk = step(tls.read, 65536)
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                break
            if not chunk:
                break
            answer += chunk
        status = answer.split(b"\r\n", 1)[0].decode(errors="replace")
        return dict(
            ok=status.split(" ")[1:2] == ["200"],
            status=status,
            pin=presented,
            fingerprint=fingerprint,
        )
    except (ssl.SSLError, OSError, IndexError, ValueError) as error:
        return dict(ok=False, error=str(error))
    finally:
        deadline.cancel()
        close()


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


def ps_entries(listed):
    """`compose ps --format json`'s entries, from one object per line or
    one array."""
    text = listed.strip()
    return (
        json.loads(text)
        if text.startswith("[")
        else [json.loads(line) for line in text.splitlines() if line.strip()]
    )


def published_ports(listed):
    """The ports `compose ps --format json` reports published, as
    (service, address, port)."""
    return sorted(
        (entry["Service"], publisher.get("URL"), publisher.get("PublishedPort"))
        for entry in ps_entries(listed)
        for publisher in entry.get("Publishers") or []
        if publisher.get("PublishedPort")
    )


def running_services(listed):
    """The services `compose ps --format json` lists running."""
    return sorted({entry["Service"] for entry in ps_entries(listed)})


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
        "link-relay",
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


def probe(service, *argv):
    """user_paths_link_probe run in service by its own source, so the
    service needs no mount of it. -> what it observed."""
    source = (stack.REPO / "scripts/e2e/user_paths_link_probe.py").read_text()
    interpreter = INTERPRETERS.get(service, "python3")
    done = stack.compose(
        "exec",
        "-T",
        service,
        interpreter,
        "-c",
        source,
        *argv,
        capture=True,
        timeout=60,
    )
    return json.loads(done.stdout)


def upstreams(service):
    """The embedded resolver's upstreams in a service with no Python."""
    done = stack.compose(
        "exec", "-T", service, "cat", "/etc/resolv.conf", capture=True, timeout=30
    )
    return probing.ext_servers(done.stdout)


def relay_stream():
    """One stream through the relay as the wrapper opens it: RELAY_ARGV
    exec'd in the relay's container, its stdin and stdout the stream."""
    process = subprocess.Popen(
        [
            "docker",
            "compose",
            "-p",
            stack.PROJECT,
            "-f",
            str(stack.COMPOSE),
            "exec",
            "-T",
            "link-relay",
            *RELAY_ARGV,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
        cwd=stack.REPO,
    )

    def close():
        process.stdin.close()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        process.stdout.close()

    return process.stdin, process.stdout, close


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


def browser_record(origin, pin, fingerprint, deadline):
    """What the issuing browser is given: the origin, the leaf's pin and
    fingerprint and the deadline, all public."""
    record = dict(origin=origin, pin=pin, fingerprint=fingerprint, deadline=deadline)
    (stack.EVIDENCE / "link/browser.json").write_text(
        json.dumps(record, indent=2) + "\n"
    )
    return record


def relay_record(project, container):
    """What the wrapper execs for each connection: the relay's container in
    this run's compose project, and RELAY_ARGV."""
    record = dict(project=project, container=container, argv=RELAY_ARGV)
    (stack.EVIDENCE / "link/relay.json").write_text(json.dumps(record, indent=2) + "\n")
    return record


def hand_over(verdict, *, relay, browser, address):
    """Everything the wrapper and the attendee read, then link/ready last:
    the wrapper opens on ready and reads the rest at once."""
    relay_record(*relay)
    record = browser_record(*browser)
    write_verdict(verdict)
    link_sheet(address, record)
    mark_ready(verdict)


def withdraw_ready():
    """Remove link/ready, so nothing opens on a stack being taken down."""
    (stack.EVIDENCE / "link/ready").unlink(missing_ok=True)


def may_open(verdict):
    """Whether the wrapper may open: READY with nothing unverified."""
    return verdict["status"] == "READY" and not verdict["unverified"]


def mark_ready(verdict):
    """Write link/ready, the wrapper's go signal, only when may_open.
    -> whether it was written."""
    if not may_open(verdict):
        return False
    (stack.EVIDENCE / "link/ready").write_text("READY\n")
    return True


def link_sheet(address, record):
    """The attendee's commands, in the order they type them."""
    lines = [
        "Attended link run: Juan's steps at the client container's terminal and",
        "in the issuing browser. Only you answer the prompts, unlock the human",
        "key and confirm; nothing else answers for you.",
        "",
        "Before any step: these hold for the whole run. If one does not, stop",
        "and tell the run owner.",
        "- Mail in this run is local only: no message reaches a real inbox. The",
        "  sign-in code is read only in the attached terminal, with:",
        f"  python3 /work/user_paths_link_code.py {address}",
        f"- Sign in only with this run's fixture address: {address}",
        "  Never start a sign-in for any other address.",
        "- Do not touch the browser until the link step asks for the link code",
        "  (step 3 below).",
        "",
        "1. Open a terminal on this host and attach to the client container:",
        f"   {attended.attach_command()}",
        "2. Start this session's keyring (type a throwaway password twice):",
        "   python3 /work/user_paths_attended_keyring.py",
        "3. Run each person step in turn, reading what each says first, until",
        "   the link step asks for the dashboard's link code:",
        "   python3 /work/user_paths_link_steps.py next",
        "   A refused step stays next; tell the run owner before going on.",
        "4. The run owner's wrapper opens the issuing browser with a",
        "   certificate-error exception for this run's leaf only (its SPKI);",
        "   check it shows the dashboard at:",
        f"   origin {record['origin']}",
        f"   pin (SPKI SHA-256) {record['pin']}",
        f"   leaf fingerprint (SHA-256) {record['fingerprint']}",
        "   Sign in with:",
        f"   address {address}",
        "   The sign-in code is in this run's own mail sink; read it in the",
        "   attached terminal (it prints the code and keeps nothing):",
        f"   python3 /work/user_paths_link_code.py {address}",
        "5. Issue a link code in the dashboard, paste it at the link step's",
        "   prompt and answer its confirmation yourself.",
        "6. In the issuing browser, check the displayed ID is the one the link",
        "   step proposed, then confirm it there.",
        "7. When the browser shows the link, tell the run owner. Their wrapper",
        "   closes the listener and the browser and removes its profile, then",
        f"   writes {attended.RELEASE}, which ends the hold.",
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
        return port, sources, attended_requested(ATTENDED)

    port, sources, attend = admit_inputs(inputs)
    origin = f"https://{HOST}:{port}"
    stack.prepare_container_inputs()
    # The link stack's resolver forwards nothing; the zone is the lane's.
    (stack.WORK / "dns/Corefile").write_text(link_corefile())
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
            stack.start_stack(configure=link_network)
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
            network = f"{stack.PROJECT}_default"
            checks["network boundary"] = network_check(
                json.loads(
                    stack.run(
                        "docker",
                        "network",
                        "inspect",
                        network,
                        capture=True,
                        timeout=30,
                    ).stdout
                )[0]
            )
            listed = stack.compose(
                "ps", "--format", "json", capture=True, timeout=30
            ).stdout
            running = running_services(listed)
            checks["one network, nothing published"] = placement_check(
                {service: sorted(networks(service)) for service in running},
                network,
                published_ports(listed),
            )
            token = secrets.token_hex(4)
            observed = {
                service: probe(
                    service, "boundary", f"{service}-{token}.link-refused.example"
                )
                for service in running
                if service != "dns" and service not in UNQUERIED_SERVICES
            }
            checks["in-run boundary"] = boundary_check(
                {name: observed[name] for name in BOUNDARY_SERVICES if name in observed}
            )
            for service in UNQUERIED_SERVICES:
                observed[service] = dict(ext_servers=upstreams(service), query=None)
            checks["scoped DNS"] = dns_check(
                observed,
                probe("dns", "resolver"),
                json.loads(stack.COMPOSE.read_text())["services"]["awid"]["dns"][0],
                stack.compose(
                    "logs", "--no-color", "dns", capture=True, timeout=30
                ).stdout,
            )
            fingerprint = leaf_fingerprint((TLS / "chain.crt").read_text())
            through_relay = relay_tls(
                relay_stream, host=HOST, port=port, ca_file=TLS / "ca.crt", pin=pin
            )
            checks["HTTPS origin on P"] = dict(
                ok=inside["origin"]["ok"]
                and through_relay["ok"]
                and through_relay.get("fingerprint") == fingerprint,
                kind="behaviour",
                detail=dict(
                    client=inside["origin"]["detail"],
                    host_through_relay=through_relay,
                    leaf_fingerprint=fingerprint,
                    scope="the client container through the system store; the host"
                    " through RELAY_ARGV exec'd in the relay, as the wrapper runs it,"
                    " trusting only the run CA and requiring the leaf's pin",
                ),
            )
            environment = inspected("link-web", "{{json .Config.Env}}")
            checks["audience"] = configured_audience(environment, origin, REGISTRY)
            checks["worker and mail sink"] = inside["worker and mail sink"]
            checks["store readback"] = inside["store readback"]
            checks["link reads"] = inside["link reads"]
        if attend:
            outcome = "readiness not READY"
        before_hold = readiness(checks)
        if attend and may_open(before_hold):
            address = fixture_address()
            deadline = browser_deadline(
                now=time.time(),
                hold_seconds=attended.HOLD_SECONDS,
                certificate_until=certificate_until,
            )
            hand_over(
                before_hold,
                relay=(stack.PROJECT, container("link-relay")),
                browser=(origin, pin, fingerprint, deadline),
                address=address,
            )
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
        cleanup_errors = stack.owned_cleanup(
            [("ready withdrawn", withdraw_ready), ("link outputs", keep_outputs)]
        )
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
