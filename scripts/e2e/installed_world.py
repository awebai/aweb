#!/usr/bin/env python3
"""The installed journeys' world: the candidate's AWID behind a TLS front at one registry origin, a resolver that
names that origin and the cases' namespaces and nothing else, and, when a case asks, the captured SMTP server.

Every service is deploy/team/compose.test.yaml's, unchanged; the world adds one overlay, which pins the services
network to SUBNET (compose.test.yaml gives the resolver, the front and SMTP fixed addresses on it) and gives the
registry its served namespaces and a standing signer. The registry signs standing with its configured signer, as a
deployment's does: its origin is HTTPS, so AWID_STANDING_SIGNING_KEY_FILE loads, and no app code is replaced.

A case may ask for a second registry, at its own origin and serving its own namespaces: the same image behind the
same front, with its own database, cache and standing signer, as a person's issuer elsewhere is. The first registry
then serves only the other namespaces.

A case may ask for member standing on its server, as server/docker-compose.own.yml runs it
(AWEB_MEMBER_STANDING=true): the world is ready only once the server has logged that its standing clock is trusted,
the line docs/own-servers-install.md has its operator check.

The run owns everything it makes:
- WORK (fresh; on the gate's daemon-visible bind root) holds state.json, written with the Compose project's name
  before any service starts, so teardown always knows what to remove;
- WORK/world is TEST_WORLD_DIR: the zones, the Corefile, the run CA's certificate, the front's certificate and key,
  and the Caddyfile. The CA's key exists only in memory while the leaf is signed;
- WORK/private (0700) holds the standing signer. Neither directory is evidence.

`held` brings the world up, hands its state to the case, and always takes it down: a failure while it is up stays
the first failure, and a teardown that leaves any container, volume or network of the project behind fails a world
that otherwise passed. `publish` adds one TXT record to the namespace zone a name lies in and restarts the resolver.
"""

from contextlib import contextmanager
import base64
import csv
import datetime
import io
import ipaddress
import json
import re
import os
from pathlib import Path
import secrets
import shutil
import string
import subprocess
import sys
import time
import urllib.parse
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

REPO = Path(__file__).resolve().parents[2]
COMPOSE_TEST = REPO / "deploy" / "team" / "compose.test.yaml"
SUBNET = "10.243.17.0/24"
DNS_IP, FRONT_IP, SMTP_IP = (str(ipaddress.ip_network(SUBNET)[n]) for n in (2, 3, 4))
# Where Docker gives addresses to the world's containers that have no fixed one. Compose starts them in parallel,
# so without this range one of them can take a fixed address before its own container claims it.
DYNAMIC_RANGE = "10.243.17.128/25"
SIGNER_IN_REGISTRY = "/run/aweb-test/standing.pem"
# Case K's aweb server: the candidate's server/Dockerfile image at its own origin in the awebai.org namespace, behind
# the same front, with its own PostgreSQL and Redis. Member standing stays at the server's default, off.
SERVER_HOST = "service.awebai.org"
SERVER_NAMESPACE = "awebai.org"
SERVER_SERVICES = ["server-db", "server-redis", "server"]
# The line a server with member standing logs at its start when it can admit by standing
# (aweb standing_admission.build_standing_feeds; awid standing_clock.kernel_clock_report).
STANDING_CLOCK_LINE = "Member standing's clock is "
STANDING_CLOCK_TRUSTED = STANDING_CLOCK_LINE + "trusted"
# Case m's operator services in one served namespace D other than awebai.org: the key holder and the mailbox
# verifier (started by the case on the world's network as holder and verifier) behind the front at holder.D and
# verify.D, and the compose test world's smtp service, Mailpit at the verified case m's digest, at mail.D on the
# services network only.
MAILPIT_IMAGE = (
    "docker.io/axllent/mailpit"
    "@sha256:e22dce5b36f93c77082e204a3942fb6b283b7896e057458400a4c88344c3df68"
)
# Mailpit's HTTP API on the world's run-local mail origin: the operations the journeys use, "message" keeping its
# {message_id}. Each is written whole, origin and route, because check-private-boundary.py recognises these as the
# fixture's Mailpit only on this origin.
MAILPIT_API = {
    "ready": "http://mail.{domain}:8025/api/v1/info",
    "messages": "http://mail.{domain}:8025/api/v1/messages",
    "message": "http://mail.{domain}:8025/api/v1/message/{message_id}",
}


def mailpit_api(domain: str) -> dict[str, str]:
    """The world's Mailpit operations for the services' DOMAIN."""
    return {name: url.replace("{domain}", domain) for name, url in MAILPIT_API.items()}


SERVICE_ROUTES = {"holder": "holder:8081", "verifier": "verifier:8090"}


def service_hosts(domain: str, served: dict) -> dict:
    if domain == SERVER_NAMESPACE or domain not in served or served[domain]["registry"]:
        raise Refused(
            f"the services' namespace {domain!r} is not a served namespace other than {SERVER_NAMESPACE}"
        )
    return {
        "holder": f"holder.{domain}",
        "verifier": f"verify.{domain}",
        "mail": f"mail.{domain}",
    }


LOSS_PROXY = Path(__file__).resolve().parent / "installed" / "loss_proxy.py"
LOSS_PATH = re.compile(r"^/v1(/[A-Za-z0-9._:-]+)+$")
SERVICES = ["dns", "registry-db", "registry-redis", "registry", "world-front"]
# The second registry's services, when a case asks for one: compose.test.yaml's registry, its database and its cache,
# under these names in the overlay.
SECOND_SERVICES = ["registry2-db", "registry2-redis", "registry2"]
SIGNER2_IN_REGISTRY = "/run/aweb-test/standing2.pem"
# The registry is ready once its origin answers through the resolver, the front and the run CA. Each attempt is
# bounded; the whole wait is bounded by READY_DEADLINE on a monotonic clock.
# Each probe also gets READY_ALLOWANCE beyond its request for its container's own start; the wait as a whole never
# runs past READY_DEADLINE + READY_ALLOWANCE.
READY_DEADLINE, READY_REQUEST, READY_ALLOWANCE = 120, 5, 60
READY_PROBE = """
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=float(sys.argv[2])) as answer:
    if answer.status != 200:
        sys.exit(1)
print("ready")
"""
COMMAND_TIMEOUT = 300
# down's calls, each bounded by COMMAND_TIMEOUT: the case containers' list and removal, compose down, and the
# containers, case containers, volumes and networks readbacks.
TEARDOWN_CALLS = 7
TXT_CHARACTERS = set(string.printable) - set('"\\\r\n\t\x0b\x0c')


class Refused(ValueError):
    """An input the world will not serve."""


class WorldFailed(RuntimeError):
    """The world could not be brought up, changed or taken down cleanly."""


class WorldNotReady(WorldFailed):
    """The world's services did not start, or did not answer as ready: the shared prerequisite of every case."""


# The one read of a world's service states when it is not ready, and what of it is published.
SNAPSHOT_TIMEOUT = 60
SNAPSHOT_FIELDS = (
    ("service", "Service"),
    ("name", "Name"),
    ("state", "State"),
    ("exit_code", "ExitCode"),
    ("health", "Health"),
)


def service_states(work: Path, state: dict, run) -> dict:
    """The project's services as `compose ps -a` shows them, reduced in memory to SNAPSHOT_FIELDS; a read that
    fails or gives no answer is state UNKNOWN with an error built only from its exit status, its timeout or its
    exception's type: none of the read's own output or message is published."""
    try:
        shown = call(
            run,
            compose(work, state, "ps", "-a", "--format", "json"),
            work,
            state,
            timeout=SNAPSHOT_TIMEOUT,
        )
        if shown.returncode:
            return {
                "state": "UNKNOWN",
                "error": f"compose ps exited {shown.returncode}",
            }
        text = shown.stdout.strip()
        listed = (
            json.loads(text)
            if text.startswith("[")
            else [json.loads(line) for line in text.splitlines() if line.strip()]
        )
        return {
            "services": [
                {key: entry.get(field, "") for key, field in SNAPSHOT_FIELDS}
                for entry in listed
            ]
        }
    except subprocess.TimeoutExpired:
        return {
            "state": "UNKNOWN",
            "error": f"compose ps gave no answer within {SNAPSHOT_TIMEOUT}s",
        }
    except Exception as error:
        return {
            "state": "UNKNOWN",
            "error": f"the state read failed ({type(error).__name__})",
        }


def zones(origin: str, namespaces: list[str], front_ip: str) -> dict:
    """The resolver's zones: the registry host's own, with its one A record at the front, and one empty zone per
    namespace, which only `publish` adds records to."""
    host = registry_host(origin)
    registry_zone = host.split(".", 1)[1] if host.count(".") >= 1 else ""
    if not registry_zone:
        raise Refused(f"{origin} names no host inside a zone")
    served = {
        registry_zone: {
            "name": registry_zone,
            "serial": 1,
            "registry": True,
            "records": [[f"{host}.", "A", front_ip]],
        }
    }
    for namespace in namespaces:
        for other in served:
            if (
                namespace == other
                or namespace.endswith("." + other)
                or other.endswith("." + namespace)
            ):
                raise Refused(f"the namespace {namespace} overlaps the zone {other}")
        served[namespace] = {
            "name": namespace,
            "serial": 1,
            "registry": False,
            "records": [],
        }
    return served


def registry_host(origin: str) -> str:
    return urlsplit(origin).hostname or ""


def zone_text(zone: dict) -> str:
    name = zone["name"]
    lines = [
        f"$ORIGIN {name}.",
        "$TTL 1",
        f"@ IN SOA ns.{name}. hostmaster.{name}. ({zone['serial']} 1 1 1 1)",
        f"@ IN NS ns.{name}.",
        "ns IN A 127.0.0.1",
    ]
    for owner, kind, value in zone["records"]:
        lines.append(
            f'{owner} IN TXT "{value}"'
            if kind == "TXT"
            else f"{owner} IN {kind} {value}"
        )
    return "\n".join(lines) + "\n"


# The live service's names. A forwarding world never serves them: it must not answer for the trust roots it
# forwards to.
LIVE_NAMES = ("aweb.ai", "awdid.org", "awid.ai")


def corefile(served: dict, forward: bool = False) -> str:
    """One block per zone. With no forwarder every other name is refused; with FORWARD every other name goes to
    the resolver the DNS container was given, unchanged (`forward . /etc/resolv.conf`)."""
    return "".join(
        f"{name} {{\n    file /zones/{name}.db\n    errors\n}}\n" for name in served
    ) + (". {\n    forward . /etc/resolv.conf\n    errors\n}\n" if forward else "")


def refuse_live_zones(served: dict) -> None:
    """A forwarding world serves no zone that is, holds or lies under a live name."""
    for name in served:
        for live in LIVE_NAMES:
            if name == live or name.endswith("." + live) or live.endswith("." + name):
                raise Refused(
                    f"a forwarding world cannot serve {name}: it would answer for the live {live}"
                )


def add_txt(served: dict, name: str, value: str, replace: bool = False) -> dict:
    """One TXT at NAME in the namespace zone it lies in, with that zone's next serial; with REPLACE, the only one."""
    zone = next(
        (
            z
            for z in served.values()
            if not z["registry"]
            and (name == z["name"] or name.endswith("." + z["name"]))
        ),
        None,
    )
    if zone is None:
        raise Refused(f"{name} is in no served namespace")
    if not value or len(value) > 255 or not set(value) <= TXT_CHARACTERS:
        raise Refused(
            "the TXT value must be 1-255 printable characters without quotes or backslashes"
        )
    owner = f"{name}."
    if replace:
        zone["records"] = [
            r for r in zone["records"] if not (r[0] == owner and r[1] == "TXT")
        ]
    zone["records"].append([owner, "TXT", value])
    zone["serial"] += 1
    return zone


# Caddy's error log writes a failed request whole (its query and its headers, a custom header's value too) through
# the default logger, which no site's filter covers: the front writes none.
FRONT_GLOBAL = "{\n    log default {\n        exclude http.log.error\n    }\n}\n"
FRONT_LOG = (
    "    log {\n"
    "        output stdout\n"
    "        format filter {\n"
    "            wrap json\n"
    "            request>headers delete\n"
    '            request>uri regexp \\?.*$ ""\n'
    "            request>remote_port delete\n"
    "            request>tls delete\n"
    "            resp_headers delete\n"
    "            user_id delete\n"
    "        }\n"
    "    }\n"
)


def caddyfile(
    origin: str,
    upstream: str = "registry:8010",
    server: bool = False,
    services: dict | None = None,
    second: str | None = None,
) -> str:
    sites = [(origin, upstream)] + (
        [(f"https://{SERVER_HOST}", "server:8000")] if server else []
    )
    sites += [(second, "registry2:8010")] if second else []
    sites += [(f"https://{host}", route) for host, route in (services or {}).items()]
    return FRONT_GLOBAL + "".join(
        f"{site} {{\n    tls /tls/server.pem /tls/server.key\n    reverse_proxy {to}\n"
        # The front's access log names each request's caller, which the services behind it see only as the
        # front. Caddy filters it before writing: no request or response header (the service token and ID chain
        # among them), no query, port, TLS or user field. A failed case keeps its fixed fields alone (service_logs).
        + FRONT_LOG
        + "}\n"
        for site, to in sites
    )


def write_env(path: Path, values: dict) -> None:
    write(path, "".join(f"{k}={v}\n" for k, v in values.items()).encode(), 0o600)


def server_services(work: Path, state: dict) -> dict:
    """The server, its database and its Redis, and the registry's share of the service token, the secrets only in
    0600 env-files in WORK/private, which Compose reads on the host. The stores are on tmpfs."""
    private, password, token = (
        work / "private",
        secrets.token_hex(24),
        secrets.token_hex(32),
    )
    origin = state["server"]["origin"]
    write_env(
        private / "server.env",
        {
            "AWEB_DATABASE_URL": f"postgresql://aweb:{password}@server-db:5432/aweb",
            "AWEB_REDIS_URL": "redis://server-redis:6379/0",
            "AWID_SERVICE_TOKEN": token,
            "AWID_REGISTRY_URL": state["origin"],
            "AWEB_PUBLIC_ORIGIN": origin,
            "AWEB_DISCOVERY_ORIGIN": origin,
            "AWEB_REQUIRE_REGISTERED_CERTIFICATES": "true",
            "AWEB_ENFORCE_TEAM_KEY_PINS": "true",
            **(
                {"AWEB_MEMBER_STANDING": "true"}
                if state["server"]["member_standing"] == "on"
                else {}
            ),
        },
    )
    write_env(
        private / "server-db.env",
        {"POSTGRES_USER": "aweb", "POSTGRES_DB": "aweb", "POSTGRES_PASSWORD": password},
    )
    write_env(private / "registry.env", {"AWID_SERVICE_TOKEN": token})
    return {
        "registry": {"env_file": [str(private / "registry.env")]},
        "server-db": {
            "image": "postgres:16-alpine",
            "env_file": [str(private / "server-db.env")],
            "tmpfs": ["/var/lib/postgresql/data"],
            "networks": ["services"],
            "healthcheck": {
                "test": ["CMD-SHELL", "pg_isready -U aweb -d aweb"],
                "interval": "2s",
                "timeout": "5s",
                "retries": 30,
            },
        },
        "server-redis": {
            "image": "redis:7-alpine",
            "tmpfs": ["/data"],
            "networks": ["services"],
        },
        "server": {
            "image": state["server"]["image"],
            "env_file": [str(private / "server.env")],
            "dns": [DNS_IP],
            "environment": {"SSL_CERT_FILE": "/etc/aweb-test/ca.pem"},
            "volumes": [
                f"{work / 'world' / 'tls' / 'ca.pem'}:/etc/aweb-test/ca.pem:ro"
            ],
            "networks": ["services"],
            "depends_on": {
                "server-db": {"condition": "service_healthy"},
                "server-redis": {"condition": "service_started"},
            },
        },
    }


def loss_target(method: str, path: str) -> tuple[str, str]:
    """A registry write whose answer may be lost: POST or PATCH to one exact /v1 path, no query or dot segment."""
    if (
        method not in ("POST", "PATCH")
        or not LOSS_PATH.fullmatch(path)
        or "/../" in path + "/"
        or "/./" in path + "/"
    ):
        raise Refused(f"{method} {path} is not a registry write to one exact /v1 path")
    return method, path


def loss_service(work: Path, state: dict) -> dict:
    """loss_proxy.py on the registry's image, between the front and the registry: the first 2xx answer to the one
    target write is withheld from the client after the registry committed it, and recorded in WORK/loss."""
    loss = state["loss"]
    return {
        "image": state["awid_image"],
        "user": f"{os.getuid()}:{os.getgid()}",
        "entrypoint": [
            "python",
            "-I",
            "-B",
            "/loss/loss_proxy.py",
            "0.0.0.0:8010",
            "registry:8010",
            loss["method"],
            loss["path"],
            "/record/loss.jsonl",
        ],
        "volumes": [
            f"{work / 'loss-proxy' / 'loss_proxy.py'}:/loss/loss_proxy.py:ro",
            f"{work / 'loss'}:/record",
        ],
        "networks": ["services"],
        "depends_on": ["registry"],
    }


def certificates(tls: Path, hosts: list[str], now: datetime.datetime) -> None:
    """The run CA's certificate and one leaf for exactly HOSTS, both valid for twelve hours from five minutes before
    NOW (a small allowance for clock skew between containers)."""

    def name(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    start = now - datetime.timedelta(minutes=5)
    end = start + datetime.timedelta(hours=12)
    ca_key, leaf_key = (
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP256R1()),
    )
    ca = (
        x509.CertificateBuilder()
        .subject_name(name("installed journeys run CA"))
        .issuer_name(name("installed journeys run CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name(hosts[0]))
        .issuer_name(ca.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    write(tls / "ca.pem", ca.public_bytes(serialization.Encoding.PEM), 0o644)
    write(tls / "server.pem", leaf.public_bytes(serialization.Encoding.PEM), 0o644)
    write(
        tls / "server.key",
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        0o600,
    )


def standing_signer(private: Path, name: str = "standing.pem") -> Path:
    """A disposable Ed25519 seed in the PEM the registry reads (awid signing.load_signing_key_pem). The registry
    runs as its own user (awid/Dockerfile.release, 1001), so the one mounted file is world-readable; it stays in the
    run's private directory."""
    body = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    path = private / name
    write(
        path,
        f"-----BEGIN ED25519 PRIVATE KEY-----\n{body}\n-----END ED25519 PRIVATE KEY-----\n".encode(),
        0o644,
    )
    return path


def overlay(namespaces: list[str], signer: Path) -> dict:
    return {
        "networks": {
            "services": {
                "ipam": {"config": [{"subnet": SUBNET, "ip_range": DYNAMIC_RANGE}]}
            }
        },
        "services": {
            "registry": {
                "environment": {
                    "AWID_SERVED_NAMESPACES": ",".join(namespaces),
                    "AWID_STANDING_SIGNING_KEY_FILE": SIGNER_IN_REGISTRY,
                },
                "volumes": [f"{signer}:{SIGNER_IN_REGISTRY}:ro"],
            }
        },
    }


def write(path: Path, data: bytes, mode: int) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as file:
        file.write(data)
    os.chmod(path, mode)


def save(work: Path, state: dict) -> None:
    temporary = work / "state.json.tmp"
    temporary.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    temporary.replace(work / "state.json")


def compose(work: Path, state: dict, *args: str) -> list[str]:
    return [
        "docker",
        "compose",
        "-p",
        state["project"],
        "-f",
        str(COMPOSE_TEST),
        "-f",
        str(work / "compose-overlay.json"),
        *args,
    ]


def environment(work: Path, state: dict) -> dict:
    return {
        **os.environ,
        "TEST_WORLD_DIR": str(work / "world"),
        "TEST_DNS_IP": DNS_IP,
        "TEST_FRONT_IP": FRONT_IP,
        "TEST_SMTP_IP": SMTP_IP,
        "TEST_AWID_IMAGE": state["awid_image"],
        "TEST_CLI_IMAGE": state["cli_image"],
        "TEST_REGISTRY_ORIGIN": state["origin"],
    }


def call(run, argv, work, state, timeout=COMMAND_TIMEOUT):
    return run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=environment(work, state),
        cwd=REPO,
    )


def tail(text: str) -> str:
    return (text or "").strip()[-400:]


def claim(
    work: Path,
    awid_image: str,
    cli_image: str,
    origin: str,
    namespaces: list[str],
    smtp: bool = False,
    loss: tuple[str, str] | None = None,
    server_image: str | None = None,
    services: str | None = None,
    second: dict | None = None,
    member_standing: bool = False,
    forward_dns: bool = False,
) -> dict:
    """WORK, fresh, for this world alone, and its state naming the project: nothing else is touched, so work that
    already exists (another world's or not) is refused before any Docker call. SECOND, when given, is the second
    registry: {"origin": ..., "namespaces": [...]}, its namespaces among NAMESPACES."""
    served = zones(origin, namespaces, FRONT_IP)
    if second:
        second = second_registry(second, origin, namespaces, served)
    if member_standing and not server_image:
        raise Refused(
            "member standing is the server's: a world without one cannot have it"
        )
    if forward_dns:
        refuse_live_zones(served)
    if server_image:
        if SERVER_NAMESPACE not in served or served[SERVER_NAMESPACE]["registry"]:
            raise Refused(
                f"the server's host {SERVER_HOST} needs the namespace {SERVER_NAMESPACE} served"
            )
        served[SERVER_NAMESPACE]["records"].append([f"{SERVER_HOST}.", "A", FRONT_IP])
    if loss:
        loss_target(*loss)
    hosts = service_hosts(services, served) if services else {}
    for name in ("holder", "verifier"):
        if name in hosts:
            served[services]["records"].append([f"{hosts[name]}.", "A", FRONT_IP])
    work.mkdir(parents=True)
    project = "aweb-installed-" + secrets.token_hex(6)
    state = {
        "project": project,
        "origin": origin,
        "namespaces": namespaces,
        "awid_image": awid_image,
        "cli_image": cli_image,
        "smtp": smtp or bool(services),
        "zones": served,
        "ready": False,
        "network": f"{project}_services",
        "dns_ip": DNS_IP,
        "ca_pem": str(work / "world" / "tls" / "ca.pem"),
        "image": awid_image,
        "second": second,
        "forward_dns": forward_dns,
        "loss": dict(zip(("method", "path"), loss_target(*loss))) if loss else None,
        "server": {
            "host": SERVER_HOST,
            "origin": f"https://{SERVER_HOST}",
            "image": server_image,
            "member_standing": "on" if member_standing else "off",
            "live": None,
        }
        if server_image
        else None,
        "services": {
            "hosts": hosts,
            "routes": {hosts[name]: route for name, route in SERVICE_ROUTES.items()},
            "mail": {
                "image": MAILPIT_IMAGE,
                "smtp": f"{hosts['mail']}:1025",
                **mailpit_api(services),
            },
        }
        if services
        else None,
    }
    save(work, state)
    return state


def second_registry(
    second: dict, origin: str, namespaces: list[str], served: dict
) -> dict:
    """The second registry's origin and namespaces, checked, with its host's zone added to SERVED: an HTTPS origin
    other than the first's, in a zone of its own, serving some of NAMESPACES and leaving the first at least one."""
    other, theirs = second.get("origin", ""), list(second.get("namespaces") or [])
    if not other.startswith("https://") or other == origin:
        raise Refused(
            f"the second registry's origin {other!r} is not an HTTPS origin of its own"
        )
    if (
        not theirs
        or not set(theirs) <= set(namespaces)
        or set(theirs) == set(namespaces)
    ):
        raise Refused(
            f"the second registry's namespaces {theirs} must be some, not all, of {namespaces}"
        )
    host = registry_host(other)
    zone = host.split(".", 1)[1] if host.count(".") >= 1 else ""
    if not zone:
        raise Refused(f"{other} names no host inside a zone")
    for name in served:
        if zone == name or zone.endswith("." + name) or name.endswith("." + zone):
            raise Refused(f"the second registry's zone {zone} overlaps the zone {name}")
    served[zone] = {
        "name": zone,
        "serial": 1,
        "registry": True,
        "records": [[f"{host}.", "A", FRONT_IP]],
    }
    return {"origin": other, "namespaces": theirs}


def second_services(work: Path, state: dict, signer: Path) -> dict:
    """compose.test.yaml's registry, database and cache again, as registry2: its own origin, namespaces and standing
    signer, on the same network, resolver and run CA."""
    second = state["second"]
    return {
        "registry2-db": {
            "image": "postgres:16-alpine",
            "environment": {"POSTGRES_HOST_AUTH_METHOD": "trust"},
            "tmpfs": ["/var/lib/postgresql/data"],
            "networks": ["services"],
            "healthcheck": {
                "test": ["CMD-SHELL", "pg_isready -U postgres"],
                "interval": "2s",
                "timeout": "5s",
                "retries": 30,
            },
        },
        "registry2-redis": {
            "image": "redis:7-alpine",
            "tmpfs": ["/data"],
            "networks": ["services"],
            "healthcheck": {
                "test": ["CMD", "redis-cli", "ping"],
                "interval": "2s",
                "timeout": "5s",
                "retries": 30,
            },
        },
        "registry2": {
            "image": state["awid_image"],
            "dns": [DNS_IP],
            "environment": {
                "AWID_DATABASE_URL": "postgresql://postgres@registry2-db:5432/postgres",
                "AWID_REDIS_URL": "redis://registry2-redis:6379/0",
                "AWID_DB_SCHEMA": "awid",
                "AWID_HOST": "0.0.0.0",
                "AWID_PORT": "8010",
                "AWID_PUBLIC_ORIGINS": second["origin"],
                "AWID_SERVED_NAMESPACES": ",".join(second["namespaces"]),
                "AWID_STANDING_SIGNING_KEY_FILE": SIGNER2_IN_REGISTRY,
                "SSL_CERT_FILE": "/etc/aweb-test/ca.pem",
            },
            "volumes": [
                f"{work / 'world' / 'tls' / 'ca.pem'}:/etc/aweb-test/ca.pem:ro",
                f"{signer}:{SIGNER2_IN_REGISTRY}:ro",
            ],
            "networks": ["services"],
            "depends_on": {
                "registry2-db": {"condition": "service_healthy"},
                "registry2-redis": {"condition": "service_healthy"},
            },
        },
    }


def refuse_overlapping_network(work: Path, state: dict, run) -> None:
    """The world pins SUBNET; an existing network on it is someone else's and is left alone: the world refuses."""
    listed = call(run, ["docker", "network", "ls", "--quiet"], work, state)
    if listed.returncode:
        raise WorldFailed(
            f"the daemon's networks could not be listed (exit {listed.returncode})"
        )
    ids = listed.stdout.split()
    if not ids:
        return
    inspected = call(
        run,
        [
            "docker",
            "network",
            "inspect",
            "--format",
            "{{.Name}}{{range .IPAM.Config}} {{.Subnet}}{{end}}",
            *ids,
        ],
        work,
        state,
    )
    if inspected.returncode:
        raise WorldFailed(
            f"the daemon's networks could not be inspected (exit {inspected.returncode})"
        )
    ours = ipaddress.ip_network(SUBNET)
    for line in inspected.stdout.splitlines():
        name, *subnets = line.split()
        for subnet in subnets:
            try:
                theirs = ipaddress.ip_network(subnet, strict=False)
            except ValueError:
                continue
            if theirs.version == ours.version and theirs.overlaps(ours):
                raise Refused(
                    f"the network {name} ({subnet}) overlaps the world's {SUBNET}"
                )


def start(work: Path, state: dict, run=subprocess.run, clock=time) -> dict:
    refuse_overlapping_network(work, state, run)
    for directory in ("world", "world/dns", "world/tls", "world/front"):
        (work / directory).mkdir(mode=0o700)
    # The resolver's zones are public test data that CoreDNS, which runs as its own non-root user, reads at /zones.
    os.chmod(work / "world" / "dns", 0o755)
    private = work / "private"
    private.mkdir(mode=0o700)
    certificates(
        work / "world" / "tls",
        [
            registry_host(state["origin"]),
            *([SERVER_HOST] if state["server"] else []),
            *(
                [registry_host(state["second"]["origin"])]
                if state.get("second")
                else []
            ),
            *(state["services"]["hosts"].values() if state["services"] else []),
        ],
        datetime.datetime.now(datetime.timezone.utc),
    )
    for zone in state["zones"].values():
        write(
            work / "world" / "dns" / f"{zone['name']}.db",
            zone_text(zone).encode("utf-8"),
            0o644,
        )
    write(
        work / "world" / "dns" / "Corefile",
        corefile(state["zones"], bool(state.get("forward_dns"))).encode("utf-8"),
        0o644,
    )
    (work / "world" / "front" / "Caddyfile").write_text(
        caddyfile(
            state["origin"],
            "loss:8010" if state["loss"] else "registry:8010",
            server=bool(state["server"]),
            services=state["services"]["routes"] if state["services"] else None,
            second=state["second"]["origin"] if state.get("second") else None,
        ),
        encoding="utf-8",
    )
    second = state.get("second")
    first = [
        n for n in state["namespaces"] if not second or n not in second["namespaces"]
    ]
    services = overlay(first, standing_signer(private))
    if second:
        services["services"].update(
            second_services(work, state, standing_signer(private, "standing2.pem"))
        )
    if state["loss"]:
        (work / "loss").mkdir(mode=0o700)
        # Mounted from WORK, on the gate's bind root: a lane's checkout is a named volume the daemon cannot bind.
        (work / "loss-proxy").mkdir(mode=0o755)
        shutil.copyfile(LOSS_PROXY, work / "loss-proxy" / "loss_proxy.py")
        services["services"]["loss"] = loss_service(work, state)
    if state["services"]:
        services["services"]["smtp"] = {
            "image": MAILPIT_IMAGE,
            "networks": {"services": {"aliases": [state["services"]["hosts"]["mail"]]}},
        }
    if state["server"]:
        for name, spec in server_services(work, state).items():
            services["services"].setdefault(name, {}).update(spec)
    (work / "compose-overlay.json").write_text(
        json.dumps(services, indent=2) + "\n", encoding="utf-8"
    )
    started = call(
        run,
        compose(
            work,
            state,
            "up",
            "-d",
            *SERVICES,
            *(["smtp"] if state["smtp"] else []),
            *(["loss"] if state["loss"] else []),
            *(SERVER_SERVICES if state["server"] else []),
            *(SECOND_SERVICES if state.get("second") else []),
        ),
        work,
        state,
    )
    try:
        if started.returncode:
            raise WorldNotReady(
                f"the world's services did not start (exit {started.returncode}): {tail(started.stderr)}"
            )
        wait_ready(work, state, run, clock, state["origin"] + "/health")
        if state.get("second"):
            wait_ready(work, state, run, clock, state["second"]["origin"] + "/health")
        if state["services"]:
            wait_ready(work, state, run, clock, state["services"]["mail"]["ready"])
        if state["server"]:
            wait_ready(work, state, run, clock, state["server"]["origin"] + "/live")
            state["server"]["live"] = "200"
            if state["server"]["member_standing"] == "on":
                standing_clock(work, state, run)
    except WorldNotReady:
        # Kept beside the failure for its diagnosis; held's teardown still follows, and this failure stays first.
        try:
            write(
                work / "services.json",
                (
                    json.dumps(service_states(work, state, run), indent=2) + "\n"
                ).encode(),
                0o644,
            )
        except Exception:
            pass
        raise
    state["ready"] = True
    save(work, state)
    return state


def up(
    work: Path,
    awid_image: str,
    cli_image: str,
    origin: str,
    namespaces: list[str],
    smtp: bool = False,
    run=subprocess.run,
    clock=time,
    loss: tuple[str, str] | None = None,
    server_image: str | None = None,
    services: str | None = None,
    second: dict | None = None,
    member_standing: bool = False,
    forward_dns: bool = False,
) -> dict:
    """claim then start, with no teardown of its own: `held` is the world's owner."""
    return start(
        work,
        claim(
            work,
            awid_image,
            cli_image,
            origin,
            namespaces,
            smtp,
            loss,
            server_image,
            services,
            second,
            member_standing,
            forward_dns,
        ),
        run=run,
        clock=clock,
    )


# What a failed case keeps of its world's services: each one's last LOG_LINES, read through fixed records.
LOG_LINES = 200
SERVICE_LINE = re.compile(r"^(registry2|registry|server|world-front)-\d+\s+\|\s?(.*)$")
ACCESS_LINE = re.compile(
    r'^(?:INFO|WARNING|ERROR):\s+\S+ - "([A-Z]+) (\S+) HTTP/[0-9.]+" ([1-5]\d\d)\b'
)
# The requests a member's join, connect and ID-tree check make, each a full template: its {} slots are always
# replaced, whatever they hold (the server's connect, and the registry reads behind its ID-tree check:
# awid/registry.py). Any other request is withheld.
ROUTES = (
    ("POST", "/v1/connect"),
    ("POST", "/v1/id-certificates/status"),
    ("GET", "/v1/namespaces/{}"),
    ("GET", "/v1/namespaces/{}/teams/{}"),
    ("GET", "/v1/namespaces/{}/teams/{}/revocations"),
    ("GET", "/v1/namespaces/{}/teams/{}/certificates/{}/status"),
    ("POST", "/v1/namespaces/{}/teams/{}/certificates"),
    ("GET", "/v1/namespaces/{}/addresses/{}"),
    ("GET", "/v1/did/{}"),
    ("GET", "/v1/did/{}/key"),
    ("GET", "/v1/did/{}/full"),
    ("GET", "/v1/registry/signing-key"),
    ("GET", "/v1/revocation-feed"),
)
ROUTE_PATTERNS = [
    (
        method,
        template,
        re.compile("^" + re.escape(template).replace(r"\{\}", "[^/]+") + "$"),
    )
    for method, template in ROUTES
]
# The ID-tree log lines, by their fixed text and the service that logs them. The server's: its refusal
# (server/src/aweb/id_chain_auth.py), which alone keeps what follows it, and only when that is one whole reason
# code the public source spells (awid/src); and its cached-evidence failure (awid/identity_observation.py). Each
# registry's: the DNS lookup failure its status handler answers 503 for
# (awid_service/routes/id_certificates.py), kept without its domain or exception.
REFUSED = "ID-tree request refused: "
# The server's identity-tree status refresh failure (awid/registry.py, _refresh_id_status), kept with its exception
# class alone and only when that is one of the classes its handler names, or theirs in awid: anything else is
# "(another class)". Its malformed-status and identity-binding failures keep their fixed text alone.
REFRESH_FAILED = "AWID identity-tree status refresh failed for "
REFRESH_CLASS = re.compile(r"^\S+: ([A-Za-z_][A-Za-z0-9_]*)\(")
REFRESH_CLASSES = {
    "DnsVerificationError",
    "DnsLookupError",
    "RegistryError",
    "RegistryThrottled",
    "DIDKeyNotFoundError",
    "ValueError",
    "OSError",
    "TimeoutError",
    "ConnectionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
}
MALFORMED = ("AWID identity-tree status for ", " is malformed; no evidence is served")
SERVER_FIXED = ("Identity binding registry dependency failed",)
MESSAGES = {
    "server": ("ID-tree cached evidence failed", *SERVER_FIXED),
    "registry": ("ID-tree DNS authority lookup unavailable for",),
    "registry2": ("ID-tree DNS authority lookup unavailable for",),
}
REASON = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+")
REASON_SOURCE = "awid/src"


def reason_codes(repo: Path = REPO) -> set:
    """The snake_case string literals of the registry library's public source: the words a refusal reason may be."""
    literal = re.compile(r'"(' + REASON.pattern + r')"')
    return {
        code
        for path in sorted((repo / REASON_SOURCE).rglob("*.py"))
        for code in literal.findall(path.read_text(encoding="utf-8", errors="replace"))
    }


def template_of(method: str, path: str) -> str | None:
    """A known request's template, its query dropped and every slot replaced; None for any other."""
    path = path.split("?", 1)[0].split("#", 1)[0]
    for known, template, pattern in ROUTE_PATTERNS:
        if method == known and pattern.match(path):
            return template
    return None


def front_line(record: dict, callers: dict, hosts: dict) -> str | None:
    """A front access record as `front CALLER METHOD TARGET TEMPLATE STATUS`: its caller named from the world's own
    containers (other when none is at that address), its target from the world's own hosts; no header, address,
    query or slot value. None for a host or request the world does not know."""
    request = record.get("request")
    status = record.get("status")
    if (
        not isinstance(request, dict)
        or type(status) is not int
        or not 100 <= status <= 599
    ):
        return None
    method, host, uri = request.get("method"), request.get("host"), request.get("uri")
    if not all(isinstance(v, str) for v in (method, host, uri)):
        return None
    target = hosts.get(host.split(":", 1)[0])
    template = template_of(method, uri)
    if target is None or template is None:
        return None
    caller = callers.get(request.get("remote_ip"), "other")
    return f"front {caller} {method} {target} {template} {status}"


def screened_line(
    service: str, payload: str, reasons: set, callers=None, hosts=None
) -> str | None:
    """One service line as a fixed record, or None. A request: its method, template and status; at the front, its
    caller and target too. An ID-tree line its own service logs: its fixed text, for the server's refusal its
    reason code, and for its status refresh failure its exception class."""
    if service == "world-front":
        try:
            record = json.loads(payload)
        except ValueError:
            return None
        return (
            front_line(record, callers or {}, hosts or {})
            if isinstance(record, dict)
            else None
        )
    access = ACCESS_LINE.match(payload)
    if access:
        method, path, status = access.groups()
        template = template_of(method, path)
        return f"{service} {method} {template} {status}" if template else None
    try:
        record = json.loads(payload)
    except ValueError:
        return None
    message = record.get("message") if isinstance(record, dict) else None
    if not isinstance(message, str):
        return None
    if service == "server" and message.startswith(REFUSED):
        reason = message[len(REFUSED) :]
        if REASON.fullmatch(reason) and reason in reasons:
            return f'{service} "{REFUSED.strip()}" {reason}'
        return f'{service} "{REFUSED.strip()}" (reason withheld)'
    if service == "server" and message.startswith(REFRESH_FAILED):
        named = REFRESH_CLASS.match(message[len(REFRESH_FAILED) :])
        cls = (
            named.group(1)
            if named and named.group(1) in REFRESH_CLASSES
            else "(another class)"
        )
        return f'{service} "{REFRESH_FAILED.strip()}" {cls}'
    if (
        service == "server"
        and message.startswith(MALFORMED[0])
        and message.endswith(MALFORMED[1])
    ):
        return f'{service} "AWID identity-tree status is malformed"'
    for fixed in MESSAGES.get(service, ()):
        if message.startswith(fixed):
            return f'{service} "{fixed}"'
    return None


def screened_logs(
    stdout: str, stderr: str, reasons: set, callers=None, hosts=None
) -> str:
    """Both streams as fixed records, in order, then how many lines each source withheld."""
    kept, withheld = [], {}
    for line in [*(stdout or "").splitlines(), *(stderr or "").splitlines()]:
        if not line.strip():
            continue
        labelled = SERVICE_LINE.match(line)
        service = labelled.group(1) if labelled else "compose"
        screened = (
            screened_line(service, labelled.group(2), reasons, callers, hosts)
            if labelled
            else None
        )
        if screened is None:
            withheld[service] = withheld.get(service, 0) + 1
        else:
            kept.append(screened)
    kept += [
        f"({source}: {count} lines withheld)"
        for source, count in sorted(withheld.items())
    ]
    return "".join(line + "\n" for line in kept)


def service_logs(
    work: Path,
    state,
    run=subprocess.run,
    timeout: float = COMMAND_TIMEOUT,
    reasons=None,
    clock=time,
) -> str:
    """The server's and each registry's last LOG_LINES as fixed records: what a failed case keeps to find its
    cause. "" for a world that was not claimed; a fixed sentence when the logs could not be read. TIMEOUT bounds
    the whole read on CLOCK: the logs and then the callers share it, and callers it leaves no time for are
    unknown while the logs already read are kept."""
    deadline = clock.monotonic() + timeout
    if not isinstance(state, dict) or not state.get("project"):
        return ""
    services = [
        "registry",
        *(["registry2"] if state.get("second") else []),
        *(["server"] if state.get("server") else []),
        "world-front",
    ]
    try:
        logged = call(
            run,
            compose(
                work, state, "logs", "--no-color", "--tail", str(LOG_LINES), *services
            ),
            work,
            state,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return f"(the services' logs were not read within {timeout:.0f}s)\n"
    except OSError as error:
        return f"(the services' logs were not read: {type(error).__name__})\n"
    if logged.returncode:
        return f"(the services' logs were not read: exit {logged.returncode})\n"
    left = deadline - clock.monotonic()
    if left < CALLERS_MINIMUM:
        callers, note = {}, "(callers unknown: the read's bound is spent)\n"
    else:
        callers, note = world_callers(work, state, run, left)
    return note + screened_logs(
        logged.stdout,
        logged.stderr,
        reasons if reasons is not None else reason_codes(),
        callers,
        world_hosts(state),
    )


# The least time a callers read is started with; less leaves them unknown.
CALLERS_MINIMUM = 0.5


def world_hosts(state: dict) -> dict:
    """The front's hosts by the fixed name of what they serve."""
    hosts = {urllib.parse.urlsplit(state["origin"]).hostname: "registry"}
    second = state.get("second")
    if isinstance(second, dict) and second.get("origin"):
        hosts[urllib.parse.urlsplit(second["origin"]).hostname] = "registry2"
    if state.get("server"):
        hosts[SERVER_HOST] = "server"
    return hosts


def world_callers(work: Path, state: dict, run, timeout: float) -> tuple[dict, str]:
    """Each address on the world's network by the fixed name of its container: a service, the person's CLI
    container (cli), or another container of this world (machine). A note when they could not be read."""
    try:
        inspected = call(
            run,
            [
                "docker",
                "network",
                "inspect",
                state["network"],
                "--format",
                '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{"\\n"}}{{end}}',
            ],
            work,
            state,
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, OSError) as error:
        return {}, f"(callers unknown: {type(error).__name__})\n"
    if inspected.returncode:
        return {}, f"(callers unknown: exit {inspected.returncode})\n"
    project = state["project"]
    services = {
        f"{project}-{name}-1": name for name in ("server", "registry", "registry2")
    }
    callers = {}
    for line in inspected.stdout.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        name, address = parts[0], parts[1].split("/", 1)[0]
        if name in services:
            callers[address] = services[name]
        elif name == f"{project}-cli":
            callers[address] = "cli"
        elif name.startswith(f"{project}-"):
            callers[address] = "machine"
    return callers, ""


def standing_clock(work: Path, state: dict, run) -> None:
    """The server with member standing logged, at its start, that its standing clock is trusted; otherwise the world
    is not ready, and what it logged instead is the reason."""
    logged = call(
        run, compose(work, state, "logs", "--no-color", "server"), work, state
    )
    said = [
        line[line.index(STANDING_CLOCK_LINE) :]
        for line in (logged.stdout or "").splitlines()
        if STANDING_CLOCK_LINE in line
    ]
    if logged.returncode or not any(x.startswith(STANDING_CLOCK_TRUSTED) for x in said):
        raise WorldNotReady(
            f"the server did not log that its standing clock is trusted (exit {logged.returncode}): "
            f"{said or tail(logged.stderr)}"
        )


def wait_ready(work: Path, state: dict, run, clock, url: str) -> None:
    """Ready once URL answers 200 through the resolver, the front and the CA, and that answer completes
    within READY_DEADLINE. Each attempt asks for no more than the time left, and its process gets that plus
    READY_ALLOWANCE, never past the deadline's own allowance."""
    began = clock.monotonic()
    deadline, last = began + READY_DEADLINE, "no attempt"
    while (left := deadline - clock.monotonic()) > 0:
        request = min(READY_REQUEST, left)
        probe = [
            "run",
            "--rm",
            "--no-deps",
            "-T",
            "--name",
            f"{state['project']}-ready-probe",
            "--entrypoint",
            "python",
            "registry",
            "-c",
            READY_PROBE,
            url,
            f"{request:.3f}",
        ]
        # request <= left, so this never runs past the deadline's own allowance.
        allowed = request + READY_ALLOWANCE
        try:
            answer = call(
                run, compose(work, state, *probe), work, state, timeout=allowed
            )
        except subprocess.TimeoutExpired:
            last = "the probe itself timed out"
        else:
            if answer.returncode == 0 and answer.stdout.strip() == "ready":
                if clock.monotonic() <= deadline:
                    return
                last = "it answered ready only after the deadline"
                break
            last = f"exit {answer.returncode}: {tail(answer.stderr)}"
        clock.sleep(max(0.0, min(1.0, deadline - clock.monotonic())))
    raise WorldNotReady(
        f"{url} did not answer through the front within {READY_DEADLINE}s ({last})"
    )


def down(work: Path, state: dict, run=subprocess.run) -> list[str]:
    """Take STATE's project down and read back that nothing of it remains. Every step is attempted; each failure or
    leftover is one error, and so is a receipt (WORK/teardown.json) that cannot be written."""
    errors = []
    errors += remove_case_containers(work, state, run)
    label = f"label=com.docker.compose.project={state['project']}"
    owned = f"label=aweb.installed.project={state['project']}"
    steps = [
        (
            "compose down",
            compose(
                work, state, "down", "--volumes", "--remove-orphans", "--timeout", "10"
            ),
            False,
        ),
        (
            "containers",
            ["docker", "ps", "-a", "--filter", label, "--format", "{{.Names}}"],
            True,
        ),
        (
            "case containers",
            ["docker", "ps", "-a", "--filter", owned, "--format", "{{.Names}}"],
            True,
        ),
        (
            "volumes",
            ["docker", "volume", "ls", "--filter", label, "--format", "{{.Name}}"],
            True,
        ),
        (
            "networks",
            ["docker", "network", "ls", "--filter", label, "--format", "{{.Name}}"],
            True,
        ),
    ]
    for what, argv, readback in steps:
        try:
            result = call(run, argv, work, state)
        except Exception as error:
            errors.append(f"{what}: {type(error).__name__}, its effect unknown")
            continue
        if result.returncode:
            errors.append(f"{what} exited {result.returncode}: {tail(result.stderr)}")
        elif readback and result.stdout.split():
            errors.append(f"{what} left: {' '.join(result.stdout.split())}")
    try:
        (work / "teardown.json").write_text(
            json.dumps({"project": state["project"], "errors": errors}, indent=2)
            + "\n",
            encoding="utf-8",
        )
    except Exception as error:
        errors.append(
            f"the teardown receipt could not be written: {type(error).__name__}"
        )
    return errors


def owner_label(state: dict) -> list[str]:
    """The label every container a case starts in this world carries, so the world removes it."""
    return ["--label", f"aweb.installed.project={state['project']}"]


def remove_case_containers(work: Path, state: dict, run) -> list[str]:
    """The case's own containers (owner_label), removed with their anonymous volumes before the project goes."""
    owned = f"label=aweb.installed.project={state['project']}"
    try:
        listed = call(run, ["docker", "ps", "-aq", "--filter", owned], work, state)
        if listed.returncode:
            return [f"case containers could not be listed (exit {listed.returncode})"]
        names = listed.stdout.split()
        if not names:
            return []
        removed = call(run, ["docker", "rm", "-f", "-v", *names], work, state)
    except Exception as error:
        return [f"case containers: {type(error).__name__}, their removal unknown"]
    if removed.returncode:
        return [
            f"case containers were not removed (exit {removed.returncode}): {tail(removed.stderr)}"
        ]
    return []


ROSTER_COLUMNS = [
    "domain",
    "name",
    "team_did_key",
    "certificate_id",
    "member_did_key",
    "member_did_aw",
    "alias",
    "identity_scope",
]
TEAM_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DOMAIN_NAME = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


def roster_sql(domain: str, team: str) -> str:
    """TEAM of DOMAIN: its unrevoked certificates, public identifiers only, from the registry's own
    schema (compose.test.yaml: AWID_DB_SCHEMA awid)."""
    if not DOMAIN_NAME.fullmatch(domain):
        raise Refused(f"{domain!r} is not a lower-case domain name")
    if not TEAM_NAME.fullmatch(team):
        raise Refused(f"{team!r} is not a lower-case team name")
    return (
        "SELECT t.domain, t.name, t.team_did_key, tc.certificate_id, tc.member_did_key, tc.member_did_aw, "
        "tc.alias, tc.identity_scope FROM awid.teams AS t "
        "JOIN awid.team_certificates AS tc ON tc.team_uuid=t.team_uuid "
        f"WHERE t.domain='{domain}' AND t.name='{team}' AND t.deleted_at IS NULL AND tc.revoked_at IS NULL "
        "ORDER BY tc.certificate_id;"
    )


def roster_rows(text: str) -> list[dict]:
    rows = list(csv.reader(io.StringIO(text)))
    if not rows or rows[0] != ROSTER_COLUMNS:
        raise WorldFailed(
            f"the roster answer's columns are {rows[0] if rows else None}, not {ROSTER_COLUMNS}"
        )
    return [dict(zip(ROSTER_COLUMNS, row, strict=True)) for row in rows[1:]]


def roster(work: Path, domain: str, team: str, run=subprocess.run) -> list[dict]:
    state = json.loads((work / "state.json").read_text(encoding="utf-8"))
    read = call(
        run,
        compose(
            work,
            state,
            "exec",
            "-T",
            "registry-db",
            "psql",
            "-U",
            "postgres",
            "-d",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
            "--csv",
            "-c",
            roster_sql(domain, team),
        ),
        work,
        state,
    )
    if read.returncode:
        raise WorldFailed(
            f"the roster read failed (exit {read.returncode}): {tail(read.stderr)}"
        )
    return roster_rows(read.stdout)


@contextmanager
def held(
    work: Path,
    awid_image: str,
    cli_image: str,
    origin: str,
    namespaces: list[str],
    smtp: bool = False,
    run=subprocess.run,
    clock=time,
    loss: tuple[str, str] | None = None,
    server_image: str | None = None,
    services: str | None = None,
    outcome: dict | None = None,
    second: dict | None = None,
    member_standing: bool = False,
    forward_dns: bool = False,
):
    """The world for one case. Teardown is armed only once this call has claimed WORK; the case's own failure
    stays the raised one, with teardown's errors attached as a note; a case that passed fails if its world could
    not be taken down cleanly. OUTCOME, when given, receives "teardown": the list of teardown's errors (empty only
    when it completed cleanly), set once teardown has run; a world that never claimed WORK sets nothing."""
    state, first = (
        claim(
            work,
            awid_image,
            cli_image,
            origin,
            namespaces,
            smtp,
            loss,
            server_image,
            services,
            second,
            member_standing,
            forward_dns,
        ),
        None,
    )
    try:
        yield start(work, state, run=run, clock=clock)
    except BaseException as error:
        first = error
        raise
    finally:
        try:
            errors = down(work, state, run=run)
        except Exception as error:
            errors = [f"teardown did not complete: {type(error).__name__}"]
        if outcome is not None:
            outcome["teardown"] = list(errors)
        if errors and first is not None:
            first.add_note("world teardown: " + "; ".join(errors))
        elif errors:
            raise WorldFailed("teardown: " + "; ".join(errors))


def publish(
    work: Path, name: str, value: str, run=subprocess.run, replace: bool = False
) -> None:
    state = json.loads((work / "state.json").read_text(encoding="utf-8"))
    zone = add_txt(state["zones"], name, value, replace=replace)
    (work / "world" / "dns" / f"{zone['name']}.db").write_text(
        zone_text(zone), encoding="utf-8"
    )
    save(work, state)
    restarted = call(run, compose(work, state, "restart", "dns"), work, state)
    if restarted.returncode:
        raise WorldFailed(
            f"the resolver did not restart (exit {restarted.returncode}): {tail(restarted.stderr)}"
        )


def main(argv: list[str], run=subprocess.run) -> int:
    """A held world's changes from a case's process, one call each:
    publish|replace WORK NAME VALUE, roster WORK DOMAIN TEAM OUT."""
    if len(argv) == 4 and argv[0] in ("publish", "replace"):
        publish(Path(argv[1]), argv[2], argv[3], run=run, replace=argv[0] == "replace")
        return 0
    if len(argv) == 5 and argv[0] == "roster":
        rows = roster(Path(argv[1]), argv[2], argv[3], run=run)
        Path(argv[4]).write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
        return 0
    raise SystemExit(
        "usage: installed_world.py publish|replace WORK NAME VALUE | roster WORK DOMAIN TEAM OUT"
    )


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
