#!/usr/bin/env python3
"""Own one disposable real user-path stack; retain phase timings and artifacts."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
import uuid
from user_paths_result import PENDING_THROUGH_AWEB, qualification

REPO = Path(__file__).resolve().parents[2]
CLIENT_USER = f"{os.getuid()}:{os.getgid()}"
PROJECT = "aweb-user-paths-" + uuid.uuid4().hex[:12]
EVIDENCE = Path(
    os.environ.get(
        "USER_PATHS_EVIDENCE", Path(tempfile.gettempdir()) / (PROJECT + "-evidence")
    )
).resolve()
EVIDENCE.mkdir(parents=True, exist_ok=True)
WORK = Path(
    tempfile.mkdtemp(
        prefix=PROJECT + "-",
        dir=os.environ.get("AWEB_DOCKER_BIND_ROOT", tempfile.gettempdir()),
    )
)
COMPOSE = WORK / "compose.json"
TIMINGS = {}
START = time.monotonic()
RUNTIME_REF = os.environ.get("USER_PATHS_RUNTIME_IMAGE") or os.environ.get(
    "CANDIDATE_GATE_IMAGE"
)
PILOT_REF = os.environ.get("USER_PATHS_PILOT_IMAGE")
PILOT_SHA = os.environ.get("USER_PATHS_PILOT_SOURCE_SHA")
PILOT_AWEB_SHA = os.environ.get("USER_PATHS_PILOT_AWEB_COMMIT")
LOCAL_IMAGES = {}
AWEB_BINARY = "/opt/user-paths/aweb"
MOUNTED_SERVER = """
from contextlib import asynccontextmanager
import uvicorn
from starlette.applications import Starlette
from starlette.routing import Mount
from aweb.api import create_app
api = create_app()
@asynccontextmanager
async def lifespan(_):
    async with api.router.lifespan_context(api):
        yield
uvicorn.run(Starlette(routes=[Mount("/api", app=api)], lifespan=lifespan), host="0.0.0.0", port=8000)
"""
EMPTY_ZONE = "$ORIGIN test.\n$TTL 1\n@ IN SOA ns.test. hostmaster.test. (1 1 1 1 1)\n@ IN NS ns.test.\nns IN A 127.0.0.1\n"


@contextmanager
def phase(name):
    started = time.monotonic()
    try:
        yield
    finally:
        TIMINGS[name] = round(time.monotonic() - started, 3)
        (EVIDENCE / "timings.json").write_text(json.dumps(TIMINGS, indent=2) + "\n")
        print(f"user-paths phase {name}: {TIMINGS[name]:.3f}s", flush=True)


def run(*args, capture=False, timeout=None):
    remaining = max(1, 600 - (time.monotonic() - START))
    return subprocess.run(
        args,
        check=True,
        text=True,
        capture_output=capture,
        timeout=timeout or remaining,
        cwd=REPO,
    )


def compose(*args, **kwargs):
    return run("docker", "compose", "-p", PROJECT, "-f", str(COMPOSE), *args, **kwargs)


# The registry with its own real standing signer, as the in-process fixture
# gives it one (scripts/test-egress/aweb_fixture.py): a disposable seed for
# the lane's own issuer, its origin. The service's configured signer accepts
# only an HTTPS issuer, and the lane's registry is plain HTTP inside the
# isolated stack; the feed, signing key and statements are the real code's.
REGISTRY_SERVER = """
import uvicorn
from awid.did import did_key_from_signing_key, generate_keypair
from awid_service.main import create_app
from awid_service.standing_feed import StandingSigner
app = create_app()
seed, _ = generate_keypair()
app.state.standing_signer = StandingSigner("http://awid:8010", seed, did_key_from_signing_key(seed))
uvicorn.run(app, host="0.0.0.0", port=8010)
"""


def configuration(dns=None):
    token = "disposable-user-path-service-token-32-bytes"
    awid = dict(
        AWID_DATABASE_URL="postgresql://aweb:disposable@postgres:5432/aweb",
        AWID_REDIS_URL="redis://redis:6379/0",
        AWID_DB_SCHEMA="awid",
        AWID_HOST="0.0.0.0",
        AWID_PORT="8010",
        AWID_RATE_LIMIT_DISABLED="true",
        AWID_SERVICE_TOKEN=token,
        AWID_ALLOW_INSECURE_DELIVERY_ORIGIN="1",
        AWID_PUBLIC_ORIGINS="http://awid:8010",
        APP_ENV="development",
    )
    common = dict(
        AWEB_REDIS_URL="redis://redis:6379/1",
        AWID_REGISTRY_URL="http://awid:8010",
        AWID_SERVICE_TOKEN=token,
        AWEB_HOST="0.0.0.0",
        AWEB_PORT="8000",
        AWEB_FEDERATION_TEST="1",
        APP_ENV="development",
    )
    services = {
        "dns": dict(
            image=LOCAL_IMAGES["runtime"],
            entrypoint=["/opt/user-paths/coredns"],
            command=["-conf", "/zones/Corefile"],
            volumes=[f"{WORK}/dns:/zones:ro"],
        ),
        "postgres": dict(
            image=LOCAL_IMAGES["postgres"],
            environment=dict(
                POSTGRES_USER="aweb", POSTGRES_PASSWORD="disposable", POSTGRES_DB="aweb"
            ),
            volumes=[f"{WORK}/init.sql:/docker-entrypoint-initdb.d/init.sql:ro"],
            tmpfs=["/var/lib/postgresql/data"],
            healthcheck=dict(
                test=["CMD-SHELL", "pg_isready -U aweb -d aweb"],
                interval="1s",
                timeout="2s",
                retries=30,
            ),
        ),
        "redis": dict(image=LOCAL_IMAGES["redis"]),
        "awid": dict(
            image=LOCAL_IMAGES["runtime"],
            entrypoint=[
                "/opt/candidate-browser/server/.venv/bin/python",
                "-c",
                REGISTRY_SERVER,
            ],
            environment=awid,
        ),
        "server": dict(
            image=LOCAL_IMAGES["runtime"],
            # The real app under /api, as a hosted service mounts it
            # (scripts/test-egress/aweb_fixture.py serves it the same way), so
            # `aweb id team register` reaches the service at its origin and
            # members connect to the mounted base. A mounted app runs its own
            # lifespan only when its host runs it (aweb.api.create_app).
            entrypoint=[
                "/opt/candidate-browser/server/.venv/bin/python",
                "-c",
                MOUNTED_SERVER,
            ],
            environment=dict(
                common,
                AWEB_DATABASE_URL="postgresql://aweb:disposable@postgres:5432/aweb",
                AWEB_PUBLIC_ORIGIN="http://server.localhost:8000",
            ),
            # A team server record names plain http only on a loopback host,
            # and AWID counts every name under .localhost as one. The alias
            # resolves through the stack's DNS like any service name.
            networks={"default": {"aliases": ["server.localhost"]}},
        ),
        "peer": dict(
            image=LOCAL_IMAGES["runtime"],
            entrypoint=[
                "/opt/candidate-browser/server/.venv/bin/aweb",
                "serve",
                "--host",
                "0.0.0.0",
                "--port",
                "8000",
            ],
            environment=dict(
                common,
                AWEB_DATABASE_URL="postgresql://aweb:disposable@postgres:5432/peer",
                AWEB_PUBLIC_ORIGIN="http://peer:8000",
            ),
        ),
        "cli": dict(
            image=LOCAL_IMAGES["runtime"],
            user=CLIENT_USER,
            entrypoint=["sleep", "infinity"],
            environment={"APP_ENV": "development"},
            volumes=[f"{WORK}:/work", "identities:/identities"],
        ),
    }
    if PILOT_REF:
        database = "postgresql://aweb:disposable@postgres:5432/pilot"
        services["pilot-migrate"] = dict(
            image=LOCAL_IMAGES["pilot"],
            entrypoint=["aweb-cloud"],
            command=["migrate"],
            environment=dict(AWEB_CLOUD_DATABASE_URL=database),
        )
        services["pilot"] = dict(
            image=LOCAL_IMAGES["pilot"],
            # Keep Dockerfile.release's ordinary serving command.
            environment=dict(
                AWEB_CLOUD_DATABASE_URL=database,
                AWEB_CLOUD_ENVIRONMENT="development",
                AWEB_CLOUD_REDIS_URL="redis://redis:6379/2",
                AWEB_CLOUD_AWID_REGISTRY_URL="http://awid:8010",
                AWEB_CLOUD_AWID_SERVICE_TOKEN=token,
                AWEB_CLOUD_PUBLIC_ORIGIN="http://pilot.localhost:8000",
                AWEB_CLOUD_RUN_STARTUP_MIGRATIONS="false",
                AWEB_CLOUD_DATABASE_POOL_MIN="1",
                AWEB_CLOUD_DATABASE_POOL_MAX="5",
            ),
            networks={"default": {"aliases": ["pilot.localhost"]}},
        )
    for service in services.values():
        service.update(mem_limit="1g", pids_limit=256)
    for name in ("awid", "server", "peer", "cli", "pilot", "pilot-migrate"):
        if dns and name in services:
            services[name]["dns"] = [dns]
    return dict(
        services=services,
        networks={"default": {"internal": True}},
        volumes={"identities": {}},
    )


def wait_ready():
    # Health probes run inside the client, against actual services; no ports exported.
    compose(
        "exec",
        "-T",
        "cli",
        "python3",
        "-c",
        """
import json,sys,time,urllib.error,urllib.request
for origin in ['http://awid:8010','http://server:8000/api','http://peer:8000']:
 end=time.monotonic()+75
 while True:
  try:
   with urllib.request.urlopen(origin+'/health',timeout=1) as r:
    if r.status==200:break
  except OSError:pass
  assert time.monotonic()<end,origin
  time.sleep(.1)
if sys.argv[1]:
 base='http://pilot.localhost:8000'
 observed={}
 for path in ['/ready','/health','/api/health']:
  end=time.monotonic()+75
  while True:
   try:
    with urllib.request.urlopen(base+path,timeout=1) as r:
     assert r.status==200
     body=json.load(r)
    break
   except OSError:pass
   assert time.monotonic()<end,path
   time.sleep(.1)
  observed[path]=body
  if path in ['/ready','/health']:
   assert body['git_sha']==sys.argv[1],body
   assert body['aweb_commit']==sys.argv[2],body
  if path=='/health':
   assert body['database']==body['redis']=='ok',body
   assert body['migrations_pending']==0,body
 try:
  urllib.request.urlopen(base+'/api/v1/agents',timeout=1)
 except urllib.error.HTTPError as error:
  error.close()
  assert error.code==401,error.code
 else:raise AssertionError('pilot authenticated route accepted no credentials')
 print(json.dumps(dict(pilot=observed,mounted_health=200,unauthenticated_route=401)))
""",
        PILOT_SHA or "",
        PILOT_AWEB_SHA or "",
    )


def start_stack():
    (WORK / "dns/test.zone").write_text(EMPTY_ZONE)
    COMPOSE.write_text(json.dumps(configuration()))
    compose("up", "--pull", "never", "-d", "dns", "postgres", "redis")
    dns = run(
        "docker",
        "inspect",
        "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        compose("ps", "-q", "dns", capture=True).stdout.strip(),
        capture=True,
    ).stdout.strip()
    COMPOSE.write_text(json.dumps(configuration(dns)))
    compose("up", "--pull", "never", "-d", "--wait", "postgres")
    if PILOT_REF:
        for name in ("before", "after"):
            report = json.loads(
                compose(
                    "run",
                    "--rm",
                    "--no-deps",
                    "--pull",
                    "never",
                    "pilot-migrate",
                    "migrations",
                    "pending",
                    "--json",
                    capture=True,
                ).stdout
            )
            (EVIDENCE / f"pilot-migrations-{name}.json").write_text(
                json.dumps(report, indent=2) + "\n"
            )
            assert report["git_sha"] == PILOT_SHA and report["read_only"] is True, (
                report
            )
            assert report["pending"] == (4 if name == "before" else 0), report
            assert all(
                not m["modified"] and not m["unknown"]
                for m in report["modules"].values()
            ), report
            if name == "before":
                compose("run", "--rm", "--no-deps", "--pull", "never", "pilot-migrate")
    compose("up", "--pull", "never", "-d", "awid", "server", "peer", "cli")
    if PILOT_REF:
        compose("up", "--pull", "never", "-d", "pilot")
    # The public CLI owns each identity. Only the empty parent needs chown.
    compose(
        "run",
        "--rm",
        "--no-deps",
        "--pull",
        "never",
        "--user",
        "0:0",
        "--entrypoint",
        "chown",
        "cli",
        CLIENT_USER,
        "/identities",
    )
    wait_ready()


def prepare_container_inputs() -> None:
    (WORK / "dns").mkdir()
    (WORK / "dns").chmod(0o755)
    (WORK / "dns/Corefile").write_text(
        "test:53 {\n file /zones/test.zone { reload 1s }\n}\n.:53 {\n forward . 127.0.0.11\n}\n"
    )
    (WORK / "dns/test.zone").write_text(EMPTY_ZONE)
    (WORK / "init.sql").write_text(
        "CREATE EXTENSION pgcrypto WITH SCHEMA public;\nCREATE DATABASE peer;\n\\connect peer\nCREATE EXTENSION pgcrypto WITH SCHEMA public;\n"
        + ("CREATE DATABASE pilot;\n" if PILOT_REF else "")
    )
    # These public fixtures are read by Postgres/CoreDNS, not CLIENT_USER.
    for relative in ("init.sql", "dns/Corefile", "dns/test.zone"):
        (WORK / relative).chmod(0o644)
    # The case runner reads its own source from the mounted work directory.
    shutil.copy2(REPO / "scripts/e2e/user_paths_aweb.py", WORK / "user_paths_aweb.py")
    (WORK / "user_paths_aweb.py").chmod(0o644)
    (EVIDENCE / "harness").mkdir(exist_ok=True)
    shutil.copy2(REPO / "scripts/e2e/user_paths_aweb.py", EVIDENCE / "harness")


def record(result):
    (EVIDENCE / "qualification.json").write_text(json.dumps(result, indent=2) + "\n")
    (EVIDENCE / "coverage-summary.txt").write_text(result["coverage_summary"] + "\n")


def begin():
    """States the lane's coverage before anything runs, even if infrastructure
    fails before the stack starts. Results an earlier invocation left in this
    evidence directory are removed, so none is credited to this one."""
    shutil.rmtree(EVIDENCE / "aweb", ignore_errors=True)
    initial = qualification([], time.monotonic() - START, [], stack_started=False)
    record(initial)
    for path in PENDING_THROUGH_AWEB:
        print("pending through aweb: " + path, flush=True)
    print(initial["coverage_summary"], flush=True)


def conclude(seconds, cleanup_errors, *, stack_started, invocation_failed):
    """Qualifies this invocation's own case results and records the verdict."""
    results = EVIDENCE / "aweb/results.json"
    outcomes = json.loads(results.read_text())["outcomes"] if results.exists() else []
    result = qualification(
        outcomes,
        seconds,
        cleanup_errors,
        stack_started=stack_started,
        invocation_failed=invocation_failed,
    )
    record(result)
    return result


def main():
    status = 1
    begin()

    # A gate timeout/interrupt must reach the same owned cleanup as a failure.
    def interrupted(signum, _frame):
        raise InterruptedError(f"user-paths interrupted by signal {signum}")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        with phase("local-images"):
            if any((PILOT_REF, PILOT_SHA, PILOT_AWEB_SHA)) and not (
                PILOT_REF
                and re.fullmatch(r"[0-9a-f]{40}", PILOT_SHA or "")
                and re.fullmatch(r"[0-9a-f]{40}", PILOT_AWEB_SHA or "")
            ):
                raise RuntimeError(
                    "pilot needs USER_PATHS_PILOT_IMAGE, full USER_PATHS_PILOT_SOURCE_SHA and USER_PATHS_PILOT_AWEB_COMMIT"
                )
            if not RUNTIME_REF:
                raise RuntimeError(
                    "infrastructure: USER_PATHS_RUNTIME_IMAGE/CANDIDATE_GATE_IMAGE is missing; prepare the candidate image before running user-paths"
                )
            for role, reference in [
                ("runtime", RUNTIME_REF),
                ("postgres", "postgres:17"),
                ("redis", "redis:7"),
            ] + ([("pilot", PILOT_REF)] if PILOT_REF else []):
                inspected = run("docker", "image", "inspect", reference, capture=True)
                record = json.loads(inspected.stdout)[0]
                LOCAL_IMAGES[role] = record["Id"]
                if (
                    role == "pilot"
                    and (record["Config"].get("Labels") or {}).get(
                        "org.opencontainers.image.revision"
                    )
                    != PILOT_SHA
                ):
                    raise RuntimeError(
                        "pilot image revision differs from USER_PATHS_PILOT_SOURCE_SHA"
                    )
                if role == "runtime":
                    labels = record["Config"].get("Labels") or {}
                    tree = run(
                        "git", "rev-parse", "HEAD^{tree}", capture=True
                    ).stdout.strip()
                    if (
                        labels.get("aweb.user-paths-ready") != "1"
                        or labels.get("aweb.user-paths-source-tree") != tree
                    ):
                        raise RuntimeError(
                            "infrastructure: local runtime lacks prepared user-paths inputs for this source tree; rebuild the candidate image"
                        )
            (EVIDENCE / "local-images.json").write_text(
                json.dumps(LOCAL_IMAGES, indent=2)
            )
    except Exception as error:
        shutil.rmtree(WORK)
        (EVIDENCE / "infrastructure.json").write_text(
            json.dumps(dict(status="FAILED", error=str(error)), indent=2)
        )
        raise RuntimeError(
            "user-paths infrastructure prerequisite failed; no pull or retry attempted: "
            + str(error)
        ) from error
    prepare_container_inputs()
    source_sha = run("git", "rev-parse", "HEAD", capture=True).stdout.strip()
    (EVIDENCE / "source-sha.txt").write_text(source_sha + "\n")
    (EVIDENCE / "source-status.txt").write_text(
        run("git", "status", "--porcelain", capture=True).stdout
    )
    COMPOSE.write_text(json.dumps(configuration()))
    stack_started = False
    try:
        with phase("setup"):
            start_stack()
        stack_started = True
        with phase("aweb"):
            try:
                compose(
                    "exec",
                    "-T",
                    "-e",
                    "AWEB_BIN=" + AWEB_BINARY,
                    "-e",
                    "USER_PATHS_SOURCE_SHA=" + source_sha,
                    "cli",
                    "python3",
                    "/work/user_paths_aweb.py",
                    "/work/aweb",
                )
            except subprocess.CalledProcessError:
                pass
            else:
                # Only a runner invocation that returned cleanly may count.
                status = 0
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        cleanup_errors = []

        def cleanup_action(description, action):
            try:
                action()
            except Exception as error:
                cleanup_errors.append(description + ": " + str(error))

        with phase("cleanup"):
            # The case results only: member homes hold private keys.
            if (WORK / "aweb/results.json").exists():

                def keep_results():
                    (EVIDENCE / "aweb").mkdir(exist_ok=True)
                    shutil.copy2(WORK / "aweb/results.json", EVIDENCE / "aweb")

                cleanup_action("aweb evidence", keep_results)
            cleanup_action(
                "logs",
                lambda: (EVIDENCE / "services.log").write_text(
                    compose("logs", "--no-color", capture=True, timeout=15).stdout
                ),
            )
            cleanup_action(
                "compose down",
                lambda: compose("down", "-v", "--remove-orphans", timeout=45),
            )
            for resource, command in [
                ("container", ["ps", "-aq"]),
                ("network", ["network", "ls", "-q"]),
                ("volume", ["volume", "ls", "-q"]),
            ]:

                def check_absent():
                    remaining = run(
                        "docker",
                        *command,
                        "--filter",
                        "label=com.docker.compose.project=" + PROJECT,
                        capture=True,
                        timeout=10,
                    ).stdout.strip()
                    if remaining:
                        raise RuntimeError(f"owned {resource} remains: {remaining}")

                cleanup_action(resource + " absence", check_absent)
            cleanup_action("scratch homes", lambda: shutil.rmtree(WORK))
        TIMINGS["total"] = round(time.monotonic() - START, 3)
        (EVIDENCE / "timings.json").write_text(json.dumps(TIMINGS, indent=2) + "\n")
        result = conclude(
            TIMINGS["total"],
            cleanup_errors,
            stack_started=stack_started,
            invocation_failed=status != 0,
        )
        print(
            "user-paths " + result["status"] + "; " + result["coverage_summary"],
            flush=True,
        )
        if cleanup_errors:
            raise RuntimeError("; ".join(cleanup_errors))
    assert status == 0 and TIMINGS["total"] < 600, TIMINGS
    assert result["status"] == "PASSED", result


if __name__ == "__main__":
    main()
