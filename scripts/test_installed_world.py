"""Controls for scripts/e2e/installed_world.py, the installed journeys' world.

Its renderers are checked against what the world's services read, and its
lifecycle against a scripted Docker that records every call and can fail any
of them: the world never starts a service before its state names the project,
it is always taken down, a failure while it is up stays the first failure,
and a teardown that leaves anything of the project behind is a failure.
"""

import datetime
import ipaddress
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parent / "e2e"))

import installed_world as world  # noqa: E402

ORIGIN = "https://api.awdid.org"
NAMESPACES = ["awebai.org", "bob-issuer.test"]
AWID = "sha256:" + "a" * 64
CLI = "sha256:" + "c" * 64


class Docker:
    """A scripted docker: each call is recorded with its timeout; FAIL maps an argv fragment to the exit it answers
    with; LEFT lists what a readback after `down` still finds; NETWORKS lists the daemon's existing networks as
    "name subnet" lines. A readiness probe answers ready after READY_AFTER attempts, each advancing CLOCK by
    PROBE_SECONDS; HANG makes every probe time out."""

    def __init__(
        self,
        fail=None,
        left=None,
        ready_after=0,
        clock=None,
        probe_seconds=0,
        hang=False,
        networks=None,
        owned=None,
        roster="",
        services="",
        snapshot_hangs=False,
        snapshot_error=None,
        logs="",
        logs_stderr="",
        logs_error=None,
        containers="",
    ):
        self.calls, self.timeouts, self.fail, self.left = [], [], fail or {}, left or {}
        self.probes, self.ready_after, self.clock = 0, ready_after, clock
        self.probe_seconds, self.hang, self.networks = (
            probe_seconds,
            hang,
            networks or [],
        )
        self.owned, self.roster, self.services = list(owned or []), roster, services
        self.snapshot_hangs, self.snapshot_error = snapshot_hangs, snapshot_error
        self.logs, self.logs_stderr, self.logs_error = logs, logs_stderr, logs_error
        self.containers = containers

    def __call__(self, argv, timeout=None, **kwargs):
        self.calls.append(list(argv))
        self.timeouts.append(timeout)
        text = " ".join(argv)
        for fragment, code in self.fail.items():
            if fragment in text:
                return Result(argv, code, "", f"scripted failure: {fragment}")
        if argv[:2] == ["docker", "compose"] and "ps" in argv and "--format" in argv:
            if self.snapshot_hangs:
                raise subprocess.TimeoutExpired(argv, timeout)
            if isinstance(self.snapshot_error, BaseException):
                raise self.snapshot_error
            if self.snapshot_error is not None:
                return Result(argv, 1, "", self.snapshot_error)
            return Result(argv, 0, self.services, "")
        if argv[:2] == ["docker", "compose"] and "logs" in argv:
            if self.logs_error is not None and "--tail" in argv:
                raise self.logs_error
            return Result(argv, 0, self.logs, self.logs_stderr)
        if "ready-probe" in text:
            self.probes += 1
            if self.hang:
                if self.clock:
                    self.clock.now += timeout
                raise subprocess.TimeoutExpired(argv, timeout)
            if self.clock:
                self.clock.now += self.probe_seconds
            ok = self.probes > self.ready_after
            return Result(
                argv, 0 if ok else 1, "ready\n" if ok else "", "" if ok else "not yet"
            )
        if argv[1:3] == ["ps", "-aq"]:
            return Result(argv, 0, "".join(f"{name}\n" for name in self.owned), "")
        if argv[1:3] == ["rm", "-f"]:
            self.owned = [name for name in self.owned if name not in argv]
            return Result(argv, 0, "", "")
        if "psql" in argv:
            return Result(argv, 0, self.roster, "")
        if argv[1:3] == ["network", "ls"] and "--filter" not in argv:
            return Result(
                argv, 0, "".join(f"{line.split()[0]}\n" for line in self.networks), ""
            )
        if argv[1:3] == ["network", "inspect"] and ".Containers" in text:
            return Result(argv, 0, self.containers, "")
        if argv[1:3] == ["network", "inspect"]:
            return Result(argv, 0, "".join(f"{line}\n" for line in self.networks), "")
        readback = {"ps": "container", "volume": "volume", "network": "network"}.get(
            argv[1]
        )
        if readback and (argv[1] == "ps" or argv[2] == "ls"):
            return Result(
                argv,
                0,
                "".join(f"{name}\n" for name in self.left.get(readback, [])),
                "",
            )
        return Result(argv, 0, "", "")

    def compose(self, verb):
        return [c for c in self.calls if c[:2] == ["docker", "compose"] and verb in c]


class Result:
    def __init__(self, args, returncode, stdout, stderr):
        self.args, self.returncode, self.stdout, self.stderr = (
            args,
            returncode,
            stdout,
            stderr,
        )


class Renderers(unittest.TestCase):
    def test_the_resolver_serves_exactly_the_registry_host_and_the_namespaces(self):
        zones = world.zones(ORIGIN, NAMESPACES, "10.243.17.3")
        self.assertEqual(sorted(zones), ["awdid.org", "awebai.org", "bob-issuer.test"])
        corefile = world.corefile(zones)
        for zone in zones:
            self.assertIn(f"{zone} {{\n    file /zones/{zone}.db\n", corefile)
        self.assertNotIn("forward", corefile)
        self.assertIn(
            "api.awdid.org. IN A 10.243.17.3", world.zone_text(zones["awdid.org"])
        )
        self.assertNotIn("TXT", world.zone_text(zones["awebai.org"]))

    def test_a_namespace_that_is_the_registry_host_zone_is_refused(self):
        with self.assertRaises(world.Refused):
            world.zones(
                "https://registry.founder.test", ["founder.test"], "10.243.17.3"
            )

    def test_publish_appends_one_txt_with_the_next_serial_and_replace_keeps_only_it(
        self,
    ):
        zones = world.zones(ORIGIN, NAMESPACES, "10.243.17.3")
        serial = zones["awebai.org"]["serial"]
        world.add_txt(zones, "_awid.awebai.org", "v=awid1 one")
        world.add_txt(zones, "_awid.awebai.org", "v=awid1 two")
        text = world.zone_text(zones["awebai.org"])
        self.assertEqual(zones["awebai.org"]["serial"], serial + 2)
        self.assertIn('_awid.awebai.org. IN TXT "v=awid1 one"', text)
        world.add_txt(zones, "_awid.awebai.org", "v=awid1 three", replace=True)
        text = world.zone_text(zones["awebai.org"])
        self.assertNotIn("one", text)
        self.assertEqual(text.count("IN TXT"), 1)
        self.assertEqual(zones["bob-issuer.test"]["records"], [])

    def test_a_name_outside_every_served_namespace_is_refused(self):
        zones = world.zones(ORIGIN, NAMESPACES, "10.243.17.3")
        for name in ("_awid.other.test", "_awid.notawebai.org", "api.awdid.org"):
            with self.assertRaises(world.Refused):
                world.add_txt(zones, name, "v=awid1 x")

    def test_a_txt_value_that_would_break_the_zone_is_refused(self):
        zones = world.zones(ORIGIN, NAMESPACES, "10.243.17.3")
        for value in ('a"b', "a\nb", "a\\b", "x" * 256):
            with self.assertRaises(world.Refused):
                world.add_txt(zones, "_awid.awebai.org", value)

    def test_the_front_terminates_the_registry_origin_with_the_run_certificate(self):
        caddyfile = world.caddyfile(ORIGIN)
        self.assertIn("https://api.awdid.org {", caddyfile)
        self.assertIn("tls /tls/server.pem /tls/server.key", caddyfile)
        self.assertIn("reverse_proxy registry:8010", caddyfile)

    def test_no_container_can_be_given_a_fixed_address_dynamically(self):
        """Compose starts the world in parallel: a container without a fixed address takes one from the overlay's
        dynamic range, so every fixed address must be a distinct usable address of the pool's subnet outside it."""
        overlay = world.overlay(NAMESPACES, Path("/run/private/standing.pem"))
        (pool,) = overlay["networks"]["services"]["ipam"]["config"]
        self.assertEqual(sorted(pool), ["ip_range", "subnet"])
        subnet = ipaddress.ip_network(pool["subnet"])
        dynamic = ipaddress.ip_network(pool["ip_range"])
        self.assertTrue(dynamic.subnet_of(subnet))
        fixed = [
            ipaddress.ip_address(a)
            for a in (world.DNS_IP, world.FRONT_IP, world.SMTP_IP)
        ]
        self.assertEqual(len(set(fixed)), 3)
        gateway = next(subnet.hosts())
        for address in fixed:
            self.assertIn(address, set(subnet.hosts()))
            self.assertNotEqual(address, gateway)
            self.assertNotIn(address, dynamic)

    def test_the_overlay_pins_the_network_and_gives_the_registry_its_namespaces_and_signer(
        self,
    ):
        overlay = world.overlay(NAMESPACES, Path("/run/private/standing.pem"))
        self.assertEqual(
            overlay["networks"]["services"]["ipam"]["config"],
            [{"subnet": world.SUBNET, "ip_range": world.DYNAMIC_RANGE}],
        )
        registry = overlay["services"]["registry"]
        self.assertEqual(
            registry["environment"]["AWID_SERVED_NAMESPACES"],
            "awebai.org,bob-issuer.test",
        )
        self.assertEqual(
            registry["environment"]["AWID_STANDING_SIGNING_KEY_FILE"],
            world.SIGNER_IN_REGISTRY,
        )
        self.assertEqual(
            registry["volumes"],
            [f"/run/private/standing.pem:{world.SIGNER_IN_REGISTRY}:ro"],
        )
        self.assertNotIn("ports", json.dumps(overlay))


class Certificates(unittest.TestCase):
    def test_one_leaf_for_exactly_the_hosts_signed_by_the_run_ca_for_at_most_twelve_hours(
        self,
    ):
        tls = Path(tempfile.mkdtemp())
        now = datetime.datetime(2026, 12, 8, tzinfo=datetime.timezone.utc)
        world.certificates(tls, ["api.awdid.org", "smtp.alice-org.test"], now)
        ca = x509.load_pem_x509_certificate((tls / "ca.pem").read_bytes())
        leaf = x509.load_pem_x509_certificate((tls / "server.pem").read_bytes())
        names = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        self.assertEqual(
            names.get_values_for_type(x509.DNSName),
            ["api.awdid.org", "smtp.alice-org.test"],
        )
        leaf.verify_directly_issued_by(ca)
        self.assertIsInstance(leaf.public_key(), ec.EllipticCurvePublicKey)
        for certificate in (ca, leaf):
            self.assertLessEqual(
                certificate.not_valid_after_utc - certificate.not_valid_before_utc,
                datetime.timedelta(hours=12),
            )
            self.assertLessEqual(certificate.not_valid_before_utc, now)
        self.assertEqual(stat.S_IMODE((tls / "server.key").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((tls / "ca.pem").stat().st_mode), 0o644)
        self.assertFalse((tls / "ca.key").exists())

    def test_the_standing_signer_is_an_ed25519_seed_pem_the_registry_reads(self):
        private = Path(tempfile.mkdtemp())
        path = world.standing_signer(private)
        lines = path.read_bytes().strip().splitlines()
        self.assertEqual(lines[0], b"-----BEGIN ED25519 PRIVATE KEY-----")
        self.assertEqual(lines[-1], b"-----END ED25519 PRIVATE KEY-----")
        # The registry runs as its own user (awid/Dockerfile.release: 1001), so the file mounted into it is
        # readable; it lives only in the run's private directory, which no evidence includes.
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp()) / "world-1"

    def up(self, docker, **kwargs):
        return world.up(
            self.work,
            AWID,
            CLI,
            ORIGIN,
            NAMESPACES,
            run=docker,
            clock=Clock(),
            **kwargs,
        )

    def test_up_names_the_project_before_starting_anything_then_waits_for_the_origin(
        self,
    ):
        docker = Docker(ready_after=2)
        state = self.up(docker)
        self.assertTrue(state["ready"])
        saved = json.loads((self.work / "state.json").read_text())
        self.assertEqual(saved["project"], state["project"])
        self.assertTrue(state["project"].startswith("aweb-installed-"))
        started = docker.compose("up")[0]
        self.assertEqual(started[started.index("-p") + 1], state["project"])
        self.assertIn(str(world.COMPOSE_TEST), started)
        self.assertEqual(
            started[-5:],
            ["dns", "registry-db", "registry-redis", "registry", "world-front"],
        )
        self.assertEqual(docker.probes, 3)
        self.assertEqual(stat.S_IMODE((self.work / "private").stat().st_mode), 0o700)

    def test_the_resolver_can_read_its_zones_as_its_own_non_root_user(self):
        """CoreDNS runs as a non-root user and reads WORK/world/dns, mounted as /zones; the zones are public test
        data, while the run's private material stays owner-only."""
        self.up(Docker())
        dns = self.work / "world" / "dns"
        self.assertEqual(stat.S_IMODE(dns.stat().st_mode), 0o755)
        files = sorted(dns.iterdir())
        self.assertIn(dns / "Corefile", files)
        self.assertTrue(any(f.suffix == ".db" for f in files))
        for path in files:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644, path.name)
        self.assertEqual(stat.S_IMODE((self.work / "private").stat().st_mode), 0o700)
        self.assertEqual(
            stat.S_IMODE((self.work / "world" / "tls" / "server.key").stat().st_mode),
            0o600,
        )

    SERVICES = (
        '{"Service":"dns","State":"exited","ExitCode":1,"Health":"","Name":"x-dns-1","Labels":"secret=1"}\n'
        '{"Service":"registry","State":"running","ExitCode":0,"Health":"healthy","Name":"x-registry-1"}\n'
    )
    STATES = [
        {
            "service": "dns",
            "name": "x-dns-1",
            "state": "exited",
            "exit_code": 1,
            "health": "",
        },
        {
            "service": "registry",
            "name": "x-registry-1",
            "state": "running",
            "exit_code": 0,
            "health": "healthy",
        },
    ]

    def not_ready(self, docker):
        with self.assertRaises(world.WorldNotReady) as raised:
            with world.held(
                self.work, AWID, CLI, ORIGIN, NAMESPACES, run=docker, clock=Clock()
            ):
                self.fail("the body must not run")
        return raised.exception, json.loads((self.work / "services.json").read_text())

    def test_a_world_that_is_not_ready_keeps_its_services_states_before_teardown(self):
        for shown in (
            self.SERVICES,
            json.dumps([json.loads(line) for line in self.SERVICES.splitlines()]),
        ):
            with self.subTest(shown=shown[:12]):
                self.work = Path(tempfile.mkdtemp()) / "world-1"
                docker = Docker(ready_after=10**6, services=shown)
                error, kept = self.not_ready(docker)
                self.assertIn("did not answer", str(error))
                self.assertEqual(kept, {"services": self.STATES})
                snapshot = next(
                    i
                    for i, c in enumerate(docker.calls)
                    if "ps" in c and "--format" in c
                )
                snapshot_call = docker.calls[snapshot]
                self.assertEqual(
                    snapshot_call[snapshot_call.index("-p") + 1],
                    json.loads((self.work / "state.json").read_text())["project"],
                )
                down = next(
                    i
                    for i, c in enumerate(docker.calls)
                    if c[:2] == ["docker", "compose"] and "down" in c
                )
                self.assertLess(snapshot, down)

    def test_services_that_do_not_start_keep_their_states_too(self):
        error, kept = self.not_ready(Docker(fail={"up -d": 1}, services=self.SERVICES))
        self.assertIn("did not start", str(error))
        self.assertEqual(kept, {"services": self.STATES})

    def test_a_failed_snapshot_keeps_the_readiness_failure_and_the_teardown(self):
        for docker in (
            Docker(ready_after=10**6, fail={"ps -a --format json": 1}),
            Docker(ready_after=10**6, services="not json"),
            Docker(ready_after=10**6, snapshot_hangs=True),
        ):
            with self.subTest():
                self.work = Path(tempfile.mkdtemp()) / "world-1"
                error, kept = self.not_ready(docker)
                self.assertIn("did not answer", str(error))
                self.assertEqual(sorted(kept), ["error", "state"])
                self.assertEqual(kept["state"], "UNKNOWN")
                self.assertTrue(docker.compose("down"))

    def test_a_failed_snapshot_publishes_no_text_of_its_own_failure(self):
        marker = "PRIVATE-CONFIG-MARKER"
        for docker in (
            Docker(ready_after=10**6, snapshot_error=f"error: {marker}\n"),
            Docker(ready_after=10**6, snapshot_error=OSError(marker)),
            Docker(ready_after=10**6, services=f'{{"Service": "{marker}"'),
        ):
            with self.subTest():
                self.work = Path(tempfile.mkdtemp()) / "world-1"
                error, kept = self.not_ready(docker)
                self.assertIn("did not answer", str(error))
                self.assertEqual(kept["state"], "UNKNOWN")
                self.assertNotIn(marker, (self.work / "services.json").read_text())
                self.assertTrue(docker.compose("down"))

    def test_the_snapshot_publishes_only_the_service_states(self):
        self.not_ready(Docker(ready_after=10**6, services=self.SERVICES))
        text = (self.work / "services.json").read_text()
        self.assertNotIn("secret", text)
        self.assertNotIn("Labels", text)

    def test_the_captured_smtp_server_starts_only_when_asked(self):
        docker = Docker()
        self.up(docker, smtp=True)
        self.assertEqual(docker.compose("up")[0][-1], "smtp")

    def test_an_origin_that_never_answers_fails_up_by_its_deadline_and_the_world_is_still_taken_down(
        self,
    ):
        docker = Docker(ready_after=10**6)
        with self.assertRaises(world.WorldFailed) as raised:
            with world.held(
                self.work, AWID, CLI, ORIGIN, NAMESPACES, run=docker, clock=Clock()
            ):
                self.fail("the body must not run")
        self.assertIn("did not answer", str(raised.exception))
        self.assertEqual(len(docker.compose("down")), 1)

    def test_a_failure_while_held_stays_the_first_failure_and_teardown_still_runs(self):
        docker = Docker(fail={"down": 1})
        with self.assertRaises(KeyError) as raised:
            with world.held(
                self.work, AWID, CLI, ORIGIN, NAMESPACES, run=docker, clock=Clock()
            ):
                raise KeyError("the case's own failure")
        self.assertIn("the case's own failure", str(raised.exception))
        teardown = json.loads((self.work / "teardown.json").read_text())
        self.assertTrue(any("down" in error for error in teardown["errors"]))

    def test_a_teardown_that_leaves_any_project_resource_fails_a_held_world_that_passed(
        self,
    ):
        for kind in ("container", "volume", "network"):
            docker = Docker(left={kind: ["left-behind"]})
            work = Path(tempfile.mkdtemp()) / "world"
            with self.assertRaises(world.WorldFailed) as raised:
                with world.held(
                    work, AWID, CLI, ORIGIN, NAMESPACES, run=docker, clock=Clock()
                ):
                    pass
            self.assertIn("left-behind", str(raised.exception))

    def test_teardown_attempts_every_readback_even_when_one_fails(self):
        docker = Docker(fail={"down": 1, "volume ls": 1})
        state = self.up(Docker())
        errors = world.down(self.work, state, run=docker)
        # the failed down and the failed volume readback; the case-container step finds nothing to remove
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any(c[:3] == ["docker", "network", "ls"] for c in docker.calls))
        self.assertTrue(any(c[:3] == ["docker", "ps", "-a"] for c in docker.calls))

    def test_publish_rewrites_the_zone_and_restarts_only_the_resolver(self):
        docker = Docker()
        self.up(docker)
        world.publish(
            self.work, "_awid.awebai.org", "v=awid1 controller=did:key:z6Mk", run=docker
        )
        self.assertIn(
            'IN TXT "v=awid1 controller=did:key:z6Mk"',
            (self.work / "world/dns/awebai.org.db").read_text(),
        )
        restarted = docker.compose("restart")
        self.assertEqual(len(restarted), 1)
        self.assertEqual(restarted[0][-1], "dns")

    def held(self, docker, clock=None, **kwargs):
        return world.held(
            self.work,
            AWID,
            CLI,
            ORIGIN,
            NAMESPACES,
            run=docker,
            clock=clock or Clock(),
            **kwargs,
        )

    def test_work_that_already_holds_another_world_is_refused_without_any_docker_call(
        self,
    ):
        self.up(Docker())
        before = {p.name: p.read_bytes() for p in self.work.iterdir() if p.is_file()}
        docker = Docker()
        with self.assertRaises(FileExistsError):
            with self.held(docker):
                self.fail("the body must not run")
        self.assertEqual(docker.calls, [])
        self.assertEqual(
            {p.name: p.read_bytes() for p in self.work.iterdir() if p.is_file()}, before
        )

    def test_a_start_that_fails_after_its_claim_still_takes_down_its_own_project(self):
        docker = Docker(fail={" up ": 1})
        with self.assertRaises(world.WorldFailed):
            with self.held(docker):
                self.fail("the body must not run")
        project = json.loads((self.work / "state.json").read_text())["project"]
        down = docker.compose("down")
        self.assertEqual(len(down), 1)
        self.assertEqual(down[0][down[0].index("-p") + 1], project)

    def test_an_existing_network_on_the_subnet_refuses_the_world_and_is_left_alone(
        self,
    ):
        docker = Docker(networks=["someone-else 10.243.17.128/25"])
        with self.assertRaises(world.Refused):
            with self.held(docker):
                self.fail("the body must not run")
        self.assertEqual(docker.compose("up"), [])
        self.assertFalse(any("rm" in c and "someone-else" in c for c in docker.calls))

    def test_a_network_off_the_subnet_does_not_refuse_the_world(self):
        docker = Docker(networks=["bridge 172.17.0.0/16"])
        with self.held(docker) as state:
            self.assertTrue(state["ready"])

    def test_a_ready_answer_that_completes_after_the_deadline_is_not_ready(self):
        clock = Clock()
        docker = Docker(clock=clock, probe_seconds=121)
        with self.assertRaises(world.WorldFailed) as raised:
            with self.held(docker, clock=clock):
                self.fail("the body must not run")
        self.assertIn("after the deadline", str(raised.exception))

    def test_a_ready_answer_within_the_deadline_is_ready(self):
        clock = Clock()
        docker = Docker(clock=clock, probe_seconds=1, ready_after=3)
        with self.held(docker, clock=clock) as state:
            self.assertTrue(state["ready"])
        self.assertLessEqual(clock.now, world.READY_DEADLINE)

    def test_each_attempt_carries_only_the_time_that_remains(self):
        clock = Clock()
        docker = Docker(clock=clock, probe_seconds=58, ready_after=10**6)
        with self.assertRaises(world.WorldFailed):
            with self.held(docker, clock=clock):
                pass
        probes = [
            (c, t)
            for c, t in zip(docker.calls, docker.timeouts)
            if "ready-probe" in " ".join(c)
        ]
        last, timeout = probes[-1]
        remaining = world.READY_DEADLINE - (58 + 1) * (len(probes) - 1)
        self.assertLessEqual(float(last[-1]), remaining)
        self.assertLess(float(last[-1]), world.READY_REQUEST)
        self.assertLessEqual(timeout, float(last[-1]) + world.READY_ALLOWANCE)

    def test_hung_probes_are_bounded_by_the_deadline_and_its_allowance(self):
        clock = Clock()
        docker = Docker(clock=clock, hang=True)
        with self.assertRaises(world.WorldFailed) as raised:
            with self.held(docker, clock=clock):
                pass
        self.assertIn("timed out", str(raised.exception))
        self.assertLessEqual(clock.now, world.READY_DEADLINE + world.READY_ALLOWANCE)

    def test_a_teardown_receipt_that_cannot_be_written_keeps_the_case_failure_first(
        self,
    ):
        docker = Docker()
        with self.assertRaises(KeyError) as raised:
            with self.held(docker):
                (self.work / "teardown.json").mkdir()
                raise KeyError("the case's own failure")
        self.assertIn("teardown", " ".join(getattr(raised.exception, "__notes__", [])))
        self.assertEqual(len(docker.compose("down")), 1)
        for kind in (
            ["docker", "ps", "-a"],
            ["docker", "volume", "ls"],
            ["docker", "network", "ls"],
        ):
            self.assertTrue(
                any(c[: len(kind)] == kind and "--filter" in c for c in docker.calls)
            )

    def test_a_teardown_receipt_that_cannot_be_written_fails_a_world_that_passed(self):
        docker = Docker()
        with self.assertRaises(world.WorldFailed) as raised:
            with self.held(docker):
                (self.work / "teardown.json").mkdir()
        self.assertIn("receipt", str(raised.exception))


class Loss(unittest.TestCase):
    TARGET = ("POST", "/v1/namespaces/awebai.org/teams")

    def test_a_lost_answer_world_routes_the_front_through_the_proxy_on_the_registry_image(
        self,
    ):
        work = Path(tempfile.mkdtemp()) / "world"
        docker = Docker()
        state = world.up(
            work,
            AWID,
            CLI,
            ORIGIN,
            NAMESPACES,
            run=docker,
            clock=Clock(),
            loss=self.TARGET,
        )
        self.assertEqual(
            state["loss"], {"method": "POST", "path": "/v1/namespaces/awebai.org/teams"}
        )
        self.assertIn(
            "reverse_proxy loss:8010",
            (work / "world" / "front" / "Caddyfile").read_text(),
        )
        self.assertNotIn(
            "registry:8010", (work / "world" / "front" / "Caddyfile").read_text()
        )
        service = json.loads((work / "compose-overlay.json").read_text())["services"][
            "loss"
        ]
        self.assertEqual(service["image"], AWID)
        self.assertEqual(
            service["entrypoint"],
            [
                "python",
                "-I",
                "-B",
                "/loss/loss_proxy.py",
                "0.0.0.0:8010",
                "registry:8010",
                "POST",
                "/v1/namespaces/awebai.org/teams",
                "/record/loss.jsonl",
            ],
        )
        self.assertIn(f"{work / 'loss'}:/record", service["volumes"])
        # The proxy is mounted from the world's own directory, which the gate's daemon can see; never from the
        # checkout, which in a gate lane is a named volume.
        copied = work / "loss-proxy" / "loss_proxy.py"
        self.assertIn(f"{copied}:/loss/loss_proxy.py:ro", service["volumes"])
        self.assertEqual(copied.read_bytes(), world.LOSS_PROXY.read_bytes())
        self.assertEqual(docker.compose("up")[0][-1], "loss")

    def test_a_world_without_a_loss_has_no_proxy(self):
        work = Path(tempfile.mkdtemp()) / "world"
        world.up(work, AWID, CLI, ORIGIN, NAMESPACES, run=Docker(), clock=Clock())
        self.assertNotIn(
            "loss", json.loads((work / "compose-overlay.json").read_text())["services"]
        )
        self.assertIn(
            "reverse_proxy registry:8010",
            (work / "world" / "front" / "Caddyfile").read_text(),
        )

    def test_only_a_registry_write_to_one_exact_v1_path_can_be_lost(self):
        for method, path in (
            ("GET", "/v1/did"),
            ("POST", "/v2/did"),
            ("POST", "/v1/did?x=1"),
            ("PATCH", "/v1/../admin"),
            ("POST", "/v1/./did"),
        ):
            with self.assertRaises(world.Refused):
                world.loss_target(method, path)
        self.assertEqual(
            world.loss_target("PATCH", "/v1/namespaces/awebai.org"),
            ("PATCH", "/v1/namespaces/awebai.org"),
        )


SERVER = "sha256:" + "5" * 64


class Server(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp()) / "world"
        self.docker = Docker()
        self.state = world.up(
            self.work,
            AWID,
            CLI,
            ORIGIN,
            NAMESPACES,
            run=self.docker,
            clock=Clock(),
            server_image=SERVER,
        )

    def test_the_server_is_live_at_its_own_origin_with_member_standing_off(self):
        self.assertEqual(
            self.state["server"],
            {
                "host": world.SERVER_HOST,
                "origin": f"https://{world.SERVER_HOST}",
                "image": SERVER,
                "member_standing": "off",
                "live": "200",
            },
        )
        self.assertEqual(
            self.docker.compose("up")[0][-3:], ["server-db", "server-redis", "server"]
        )
        live = [c for c in self.docker.calls if "ready-probe" in " ".join(c)]
        self.assertTrue(any(f"https://{world.SERVER_HOST}/live" in c for c in live))

    def test_the_front_and_the_resolver_name_the_server_and_its_certificate_covers_it(
        self,
    ):
        self.assertIn(
            f"https://{world.SERVER_HOST} {{",
            (self.work / "world/front/Caddyfile").read_text(),
        )
        self.assertIn(
            "reverse_proxy server:8000",
            (self.work / "world/front/Caddyfile").read_text(),
        )
        self.assertIn(
            f"{world.SERVER_HOST}. IN A {world.FRONT_IP}",
            (self.work / "world/dns/awebai.org.db").read_text(),
        )
        leaf = x509.load_pem_x509_certificate(
            (self.work / "world/tls/server.pem").read_bytes()
        )
        names = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        self.assertEqual(
            names.get_values_for_type(x509.DNSName),
            ["api.awdid.org", world.SERVER_HOST],
        )

    def test_the_server_s_secrets_stay_in_private_env_files_and_the_registry_shares_its_token(
        self,
    ):
        overlay = json.loads((self.work / "compose-overlay.json").read_text())
        server = overlay["services"]["server"]
        self.assertEqual(server["image"], SERVER)
        self.assertEqual(
            server["env_file"], [str(self.work / "private" / "server.env")]
        )
        self.assertEqual(
            overlay["services"]["registry"]["env_file"],
            [str(self.work / "private" / "registry.env")],
        )
        self.assertNotIn("AWID_SERVICE_TOKEN", json.dumps(overlay))
        self.assertNotIn("PASSWORD", json.dumps(overlay))
        for name in ("server.env", "server-db.env", "registry.env"):
            self.assertEqual(
                stat.S_IMODE((self.work / "private" / name).stat().st_mode), 0o600
            )
        env = dict(
            line.split("=", 1)
            for line in (self.work / "private/server.env").read_text().splitlines()
        )
        registry = dict(
            line.split("=", 1)
            for line in (self.work / "private/registry.env").read_text().splitlines()
        )
        self.assertEqual(env["AWID_SERVICE_TOKEN"], registry["AWID_SERVICE_TOKEN"])
        self.assertEqual(env["AWEB_PUBLIC_ORIGIN"], f"https://{world.SERVER_HOST}")
        self.assertEqual(env["AWID_REGISTRY_URL"], ORIGIN)
        self.assertNotIn("AWEB_MEMBER_STANDING", env)
        self.assertNotIn("token", json.dumps(self.state).lower())

    def test_a_server_needs_its_host_s_namespace_served(self):
        with self.assertRaises(world.Refused):
            world.claim(
                Path(tempfile.mkdtemp()) / "w",
                AWID,
                CLI,
                ORIGIN,
                ["bob-issuer.test"],
                server_image=SERVER,
            )


SELF_HOSTED = "https://registry.founder.test"
COLLEAGUE = "https://registry.colleague.test"
OWN_NAMESPACES = ["awebai.org", "second-org.test"]
SECOND = {"origin": COLLEAGUE, "namespaces": ["second-org.test"]}


class SecondRegistry(unittest.TestCase):
    """Case o's world: the organisation's own registry and server, and a second registry, where its colleague's ID
    is, behind the same front and resolver."""

    def setUp(self):
        self.work = Path(tempfile.mkdtemp()) / "world"
        self.docker = Docker()
        self.state = world.up(
            self.work,
            AWID,
            CLI,
            SELF_HOSTED,
            OWN_NAMESPACES,
            run=self.docker,
            clock=Clock(),
            server_image=SERVER,
            second=SECOND,
        )

    def test_the_second_registry_starts_with_its_own_store_and_is_ready_at_its_own_origin(
        self,
    ):
        self.assertEqual(self.state["second"], SECOND)
        self.assertEqual(self.docker.compose("up")[0][-3:], world.SECOND_SERVICES)
        live = [" ".join(c) for c in self.docker.calls if "ready-probe" in " ".join(c)]
        self.assertTrue(any(f"{COLLEAGUE}/health" in c for c in live))
        self.assertTrue(any(f"{SELF_HOSTED}/health" in c for c in live))

    def test_each_registry_serves_only_its_own_namespaces_and_signs_with_its_own_key(
        self,
    ):
        overlay = json.loads((self.work / "compose-overlay.json").read_text())
        first = overlay["services"]["registry"]["environment"]
        second = overlay["services"]["registry2"]["environment"]
        self.assertEqual(first["AWID_SERVED_NAMESPACES"], "awebai.org")
        self.assertEqual(second["AWID_SERVED_NAMESPACES"], "second-org.test")
        self.assertEqual(second["AWID_PUBLIC_ORIGINS"], COLLEAGUE)
        self.assertEqual(
            second["AWID_DATABASE_URL"],
            "postgresql://postgres@registry2-db:5432/postgres",
        )
        self.assertEqual(second["AWID_REDIS_URL"], "redis://registry2-redis:6379/0")
        signers = [
            v.split(":")[0]
            for name in ("registry", "registry2")
            for v in overlay["services"][name]["volumes"]
            if v.endswith(":ro") and "standing" in v
        ]
        self.assertEqual(len(set(signers)), 2)
        self.assertNotEqual(
            (self.work / "private/standing.pem").read_bytes(),
            (self.work / "private/standing2.pem").read_bytes(),
        )
        self.assertEqual(overlay["services"]["registry2"]["dns"], [world.DNS_IP])

    def test_the_front_resolver_and_certificate_name_both_registries_and_the_server(
        self,
    ):
        caddy = (self.work / "world/front/Caddyfile").read_text()
        self.assertIn(f"{COLLEAGUE} {{", caddy)
        self.assertIn("reverse_proxy registry2:8010", caddy)
        self.assertIn(
            f"registry.colleague.test. IN A {world.FRONT_IP}",
            (self.work / "world/dns/colleague.test.db").read_text(),
        )
        self.assertIn(
            "colleague.test {", (self.work / "world/dns/Corefile").read_text()
        )
        leaf = x509.load_pem_x509_certificate(
            (self.work / "world/tls/server.pem").read_bytes()
        )
        names = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        self.assertEqual(
            names.get_values_for_type(x509.DNSName),
            ["registry.founder.test", world.SERVER_HOST, "registry.colleague.test"],
        )

    def test_the_server_reads_the_organisation_s_own_registry_with_member_standing_off(
        self,
    ):
        env = dict(
            line.split("=", 1)
            for line in (self.work / "private/server.env").read_text().splitlines()
        )
        self.assertEqual(env["AWID_REGISTRY_URL"], SELF_HOSTED)
        self.assertNotIn("AWEB_MEMBER_STANDING", env)

    def test_a_txt_goes_to_the_namespace_zone_never_the_second_registry_s(self):
        world.publish(self.work, "_awid.second-org.test", "awid=v1; x", run=self.docker)
        self.assertIn(
            '_awid.second-org.test. IN TXT "awid=v1; x"',
            (self.work / "world/dns/second-org.test.db").read_text(),
        )
        with self.assertRaises(world.Refused):
            world.publish(self.work, "registry.colleague.test", "x", run=self.docker)

    def test_a_world_without_a_second_registry_starts_none(self):
        docker = Docker()
        state = world.up(
            Path(tempfile.mkdtemp()) / "w",
            AWID,
            CLI,
            ORIGIN,
            NAMESPACES,
            run=docker,
            clock=Clock(),
        )
        self.assertIsNone(state["second"])
        self.assertFalse(
            any(name in docker.compose("up")[0] for name in world.SECOND_SERVICES)
        )


TRUSTED_LOG = (
    "server-1  | WARNING aweb.standing_admission Member standing's clock is trusted: "
    "adjtimex state 0, status 0x2001, maxerror 16000 us\n"
)


class MemberStanding(unittest.TestCase):
    """Case o's server runs member standing, as server/docker-compose.own.yml does, and the world is ready only once
    the server logged that its standing clock is trusted."""

    def up(self, docker, **shape):
        work = Path(tempfile.mkdtemp()) / "w"
        state = world.up(
            work,
            AWID,
            CLI,
            SELF_HOSTED,
            OWN_NAMESPACES,
            run=docker,
            clock=Clock(),
            server_image=SERVER,
            **shape,
        )
        return work, state

    def env(self, work):
        return dict(
            line.split("=", 1)
            for line in (work / "private/server.env").read_text().splitlines()
        )

    def test_the_server_runs_standing_once_its_clock_is_trusted(self):
        docker = Docker(logs=TRUSTED_LOG)
        work, state = self.up(docker, member_standing=True, second=SECOND)
        self.assertEqual(self.env(work)["AWEB_MEMBER_STANDING"], "true")
        self.assertEqual(state["server"]["member_standing"], "on")
        self.assertTrue(state["ready"])
        self.assertEqual(len(docker.compose("logs")), 1)

    def test_a_clock_not_trusted_leaves_the_world_not_ready_with_what_the_server_said(
        self,
    ):
        said = "Member standing's clock is not trusted: adjtimex state 5, status 0x41, maxerror 16000000 us"
        for logs in ("server-1  | WARNING " + said + "\n", "", "server-1  | started\n"):
            with (
                self.subTest(logs=logs),
                self.assertRaises(world.WorldNotReady) as raised,
            ):
                self.up(Docker(logs=logs), member_standing=True)
            if logs.strip().endswith("us"):
                self.assertIn(said, str(raised.exception))

    def test_a_failed_log_read_leaves_the_world_not_ready(self):
        with self.assertRaises(world.WorldNotReady):
            self.up(
                Docker(logs=TRUSTED_LOG, fail={"logs --no-color": 1}),
                member_standing=True,
            )

    def test_without_standing_the_server_has_none_and_its_log_is_not_read(self):
        docker = Docker()
        work, state = self.up(docker)
        self.assertNotIn("AWEB_MEMBER_STANDING", self.env(work))
        self.assertEqual(state["server"]["member_standing"], "off")
        self.assertEqual(docker.compose("logs"), [])

    def test_standing_needs_a_server(self):
        work = Path(tempfile.mkdtemp()) / "w"
        with self.assertRaises(world.Refused):
            world.claim(
                work, AWID, CLI, SELF_HOSTED, OWN_NAMESPACES, member_standing=True
            )
        self.assertFalse(work.exists())


# Values a service could log that are not public: a short password, a numeric code, a split credential.
SHORT_PASSWORD, NUMERIC_CODE, SPLIT_CREDENTIAL = (
    "hunter2",
    "48213907",
    "ab12.cd34-ef56:gh78",
)
REFUSED_503 = (
    'server-1  | {"timestamp": "2026-12-21T12:00:00+00:00", "level": "WARNING", "logger": "aweb.id_chain_auth", '
    '"message": "ID-tree request refused: evidence_unavailable", "function": "f", "line": 179}\n'
    'registry2-1  | INFO:     172.20.0.9:40112 - "POST /v1/id-certificates/status HTTP/1.1" 503 Service Unavailable\n'
    'server-1  | INFO:     172.20.0.5:51000 - "POST /v1/connect HTTP/1.1" 503 Service Unavailable\n'
)
KEPT_503 = [
    'server "ID-tree request refused:" evidence_unavailable',
    "registry2 POST /v1/id-certificates/status 503",
    "server POST /v1/connect 503",
]


class ServiceLogs(unittest.TestCase):
    """What a failed case keeps of its world's services: fixed records only. A known request's method, full
    template (every slot replaced) and status; the server's fixed ID-tree texts, the refusal with its reason only
    when that is a whole code the registry library's source spells."""

    def world(self, docker, **shape):
        work = Path(tempfile.mkdtemp()) / "w"
        return work, world.up(
            work,
            AWID,
            CLI,
            SELF_HOSTED,
            OWN_NAMESPACES,
            run=docker,
            clock=Clock(),
            **shape,
        )

    def read(self, logs="", stderr="", **shape):
        docker = Docker(logs=TRUSTED_LOG + logs, logs_stderr=stderr)
        work, state = self.world(docker, **shape)
        return docker, world.service_logs(
            work, state, run=docker, timeout=17, clock=Clock()
        )

    def test_a_503_keeps_the_refusal_and_which_registry_answered_it(self):
        _, kept = self.read(
            REFUSED_503, server_image=SERVER, member_standing=True, second=SECOND
        )
        lines = kept.splitlines()
        for line in KEPT_503:
            self.assertIn(line, lines)

    def test_values_outside_the_fixed_records_are_withheld_from_every_field_and_stream(
        self,
    ):
        did = "did:aw:" + "W" * 27
        made_up = "zq_secret_value"  # identifier-shaped, absent from the source
        lines_in = [
            f'server-1  | {{"level": "INFO", "logger": "aweb.{made_up}", "message": "password {SHORT_PASSWORD} code {NUMERIC_CODE}"}}',
            f'server-1  | {{"level": "ERROR", "logger": "x.{made_up}", "message": "ID-tree request refused: {SPLIT_CREDENTIAL}", '
            f'"exception": "Traceback\\n{made_up}.HunterError: x"}}',
            f'server-1  | {{"message": "ID-tree request refused: {made_up}"}}',
            f'server-1  | {{"message": "something else evidence_unavailable"}}',
            f'registry-1  | INFO:     1.2.3.4:5 - "GET /v1/did/{did}/key?token={SHORT_PASSWORD} HTTP/1.1" 200 OK',
            'registry-1  | INFO:     1.2.3.4:5 - "GET /v1/namespaces/connect/teams/hunter2 HTTP/1.1" 200 OK',
            f'registry-1  | INFO:     1.2.3.4:5 - "GET /v1/{made_up}/connect HTTP/1.1" 404 Not Found',
            'registry-1  | INFO:     1.2.3.4:5 - "DELETE /v1/connect HTTP/1.1" 405 x',
            f"registry-1  | free text {SPLIT_CREDENTIAL} {NUMERIC_CODE}",
            f"registry2-1  | {made_up}.HunterError: {SHORT_PASSWORD}",
            f'registry2-1  | {{"message": "ID-tree request refused: evidence_unavailable"}}',
            f"elsewhere-1  | {SHORT_PASSWORD}",
        ]
        stderr = f"compose warning {SPLIT_CREDENTIAL}\nserver-1  | {made_up}.HunterError: y\n"
        _, kept = self.read(
            "\n".join(lines_in) + "\n",
            stderr=stderr,
            server_image=SERVER,
            second=SECOND,
        )
        for value in (
            SHORT_PASSWORD,
            NUMERIC_CODE,
            SPLIT_CREDENTIAL,
            did,
            made_up,
            "HunterError",
            "token",
            "1.2.3.4",
            "aweb.",
            "hunter",
        ):
            self.assertNotIn(value, kept)
        self.assertEqual(
            kept.splitlines(),
            [
                'server "ID-tree request refused:" (reason withheld)',
                'server "ID-tree request refused:" (reason withheld)',
                "registry GET /v1/did/{}/key 200",
                "registry GET /v1/namespaces/{}/teams/{} 200",
                "(compose: 2 lines withheld)",
                "(registry: 3 lines withheld)",
                "(registry2: 2 lines withheld)",
                "(server: 4 lines withheld)",
            ],
        )

    def test_a_registry_dns_failure_keeps_its_fixed_text_beside_the_same_status_503(
        self,
    ):
        did_domain = "second-org.test"
        dns = (
            '{"timestamp": "t", "level": "WARNING", "logger": "awid_service.routes.id_certificates", '
            f'"message": "ID-tree DNS authority lookup unavailable for {did_domain}: DnsLookupError", '
            '"function": "_dns_authority", "line": 165}'
        )
        status = '"POST /v1/id-certificates/status HTTP/1.1" 503 Service Unavailable'
        logs = (
            f"registry2-1  | {dns}\n"
            f"registry2-1  | INFO:     172.20.0.9:40112 - {status}\n"
            f"registry-1  | {dns}\n"
            f"server-1  | {dns}\n"
            'server-1  | {"message": "ID-tree cached evidence failed", "exception": "Traceback\\nValueError: x"}\n'
            'registry2-1  | {"message": "ID-tree cached evidence failed"}\n'
        )
        _, kept = self.read(logs, server_image=SERVER, second=SECOND)
        self.assertEqual(
            kept.splitlines(),
            [
                'registry2 "ID-tree DNS authority lookup unavailable for"',
                "registry2 POST /v1/id-certificates/status 503",
                'registry "ID-tree DNS authority lookup unavailable for"',
                'server "ID-tree cached evidence failed"',
                "(registry2: 1 lines withheld)",
                "(server: 2 lines withheld)",
            ],
        )
        for value in (
            did_domain,
            "DnsLookupError",
            "awid_service",
            "ValueError",
            "_dns_authority",
        ):
            self.assertNotIn(value, kept)

    def front(self, ip, method, host, uri, status, **extra):
        record = {
            "level": "info",
            "logger": "http.log.access.log0",
            "msg": "handled request",
            "request": {
                "remote_ip": ip,
                "remote_port": "41000",
                "client_ip": ip,
                "proto": "HTTP/2.0",
                "method": method,
                "host": host,
                "uri": uri,
                "headers": {
                    "Authorization": [f"DIDKey {SHORT_PASSWORD}"],
                    "X-Awid-Id-Chain": [SPLIT_CREDENTIAL],
                },
            },
            "status": status,
            **extra,
        }
        return "world-front-1  | " + json.dumps(record) + "\n"

    def test_the_front_names_each_requests_caller_and_target_and_nothing_else(self):
        docker = Docker(logs="", containers="")
        work, state = self.world(docker, server_image=SERVER, second=SECOND)
        project = state["project"]
        docker.containers = (
            f"{project}-server-1 10.243.17.40/24\n"
            f"{project}-cli 10.243.17.41/24\n"
            f"{project}-bob-machine 10.243.17.42/24\n"
            f"{project}-registry2-1 10.243.17.43/24\n"
            "someone-else 10.243.17.44/24\n"
        )
        did = "did:aw:" + "W" * 27
        docker.logs = (
            self.front(
                "10.243.17.40",
                "GET",
                "registry.founder.test:443",
                f"/v1/did/{did}/key",
                404,
            )
            + self.front(
                "10.243.17.40",
                "POST",
                "registry.colleague.test",
                "/v1/id-certificates/status?x=1",
                200,
            )
            + self.front(
                "10.243.17.41", "POST", f"{world.SERVER_HOST}", "/v1/connect", 503
            )
            + self.front(
                "10.243.17.42",
                "GET",
                "registry.colleague.test",
                f"/v1/did/{did}/full",
                200,
            )
            + self.front(
                "10.243.17.44",
                "GET",
                "registry.founder.test",
                "/v1/registry/signing-key",
                200,
            )
            + self.front(
                "10.243.17.99",
                "GET",
                "registry.founder.test",
                f"/v1/namespaces/{SHORT_PASSWORD}",
                200,
            )
            + self.front("10.243.17.40", "GET", "elsewhere.test", "/v1/connect", 200)
            + self.front(
                "10.243.17.40",
                "GET",
                "registry.founder.test",
                f"/v1/{SHORT_PASSWORD}",
                200,
            )
            + self.front(
                "10.243.17.40", "GET", "registry.founder.test", "/v1/connect", "200"
            )
            + "world-front-1  | not json\n"
        )
        kept = world.service_logs(work, state, run=docker, timeout=17)
        self.assertEqual(
            kept.splitlines(),
            [
                "front server GET registry /v1/did/{}/key 404",
                "front server POST registry2 /v1/id-certificates/status 200",
                "front cli POST server /v1/connect 503",
                "front machine GET registry2 /v1/did/{}/full 200",
                "front other GET registry /v1/registry/signing-key 200",
                "front other GET registry /v1/namespaces/{} 200",
                "(world-front: 4 lines withheld)",
            ],
        )
        for value in (
            SHORT_PASSWORD,
            SPLIT_CREDENTIAL,
            did,
            "10.243",
            "41000",
            "x=1",
            "someone-else",
            "elsewhere",
        ):
            self.assertNotIn(value, kept)

    def test_callers_that_cannot_be_read_are_other_with_a_note(self):
        for docker, note in (
            (Docker(fail={".Containers": 1}), "(callers unknown: exit 1)"),
        ):
            work, state = self.world(docker)
            docker.logs = self.front(
                "10.243.17.40",
                "GET",
                "registry.founder.test",
                "/v1/registry/signing-key",
                200,
            )
            kept = world.service_logs(work, state, run=docker, timeout=17)
            self.assertEqual(
                kept.splitlines(),
                [note, "front other GET registry /v1/registry/signing-key 200"],
            )

    def test_the_servers_status_refresh_failure_keeps_only_a_named_class(self):
        def refresh(text):
            return (
                "server-1  | "
                + json.dumps(
                    {"level": "WARNING", "logger": "awid.registry", "message": text}
                )
                + "\n"
            )

        logs = (
            refresh(
                "AWID identity-tree status refresh failed for second-org.test: DnsVerificationError('_awid.second-org.test names x')"
            )
            + refresh(
                f"AWID identity-tree status refresh failed for second-org.test: RegistryError(503, '{SHORT_PASSWORD}')"
            )
            + refresh(
                f"AWID identity-tree status refresh failed for second-org.test: {SHORT_PASSWORD}Error('x')"
            )
            + refresh("AWID identity-tree status refresh failed for x")
            + refresh(
                "AWID identity-tree status for second-org.test is malformed; no evidence is served"
            )
            + refresh(
                f"AWID identity-tree status for {SHORT_PASSWORD} is not what we said"
            )
            + refresh("Identity binding registry dependency failed")
            + 'registry2-1  | {"message": "AWID identity-tree status refresh failed for d: RegistryError(1)"}\n'
        )
        _, kept = self.read(logs, server_image=SERVER, second=SECOND)
        self.assertEqual(
            [line for line in kept.splitlines() if not line.startswith("(")],
            [
                'server "AWID identity-tree status refresh failed for" DnsVerificationError',
                'server "AWID identity-tree status refresh failed for" RegistryError',
                'server "AWID identity-tree status refresh failed for" (another class)',
                'server "AWID identity-tree status refresh failed for" (another class)',
                'server "AWID identity-tree status is malformed"',
                'server "Identity binding registry dependency failed"',
            ],
        )
        for value in (SHORT_PASSWORD, "second-org.test", "_awid", "503"):
            self.assertNotIn(value, kept)

    def test_the_front_logs_each_site_filtered_and_writes_no_error_log(self):
        caddy = world.caddyfile(ORIGIN, server=True, second=COLLEAGUE)
        self.assertTrue(caddy.startswith(world.FRONT_GLOBAL))
        self.assertIn("exclude http.log.error", world.FRONT_GLOBAL)
        self.assertEqual(caddy.count(world.FRONT_LOG), 3)
        for rule in (
            "request>headers delete",
            'request>uri regexp \\?.*$ ""',
            "request>remote_port delete",
            "request>tls delete",
            "resp_headers delete",
            "user_id delete",
        ):
            self.assertIn(f"            {rule}\n", world.FRONT_LOG)
        self.assertNotIn("format json", caddy)

    def timed(self, seconds, inspect_error=None):
        """A docker whose logs read takes SECONDS of CLOCK and whose callers read raises INSPECT_ERROR."""
        clock, docker = (
            Clock(),
            Docker(
                logs=self.front(
                    "10.0.0.1",
                    "GET",
                    "registry.founder.test",
                    "/v1/registry/signing-key",
                    200,
                )
            ),
        )

        def run(argv, timeout=None, **kwargs):
            if "logs" in argv:
                clock.now += seconds
            if (
                inspect_error is not None
                and argv[1:3] == ["network", "inspect"]
                and ".Containers" in " ".join(argv)
            ):
                docker.calls.append(list(argv))
                docker.timeouts.append(timeout)
                raise inspect_error
            return docker(argv, timeout=timeout, **kwargs)

        work, state = self.world(docker)
        calls = len(docker.calls)
        kept = world.service_logs(work, state, run=run, timeout=3, clock=clock)
        return kept, docker.timeouts[calls:]

    def test_the_logs_and_the_callers_share_one_bound(self):
        kept, timeouts = self.timed(2.5)
        self.assertEqual(timeouts, [3, 0.5])
        self.assertEqual(
            kept.splitlines(), ["front other GET registry /v1/registry/signing-key 200"]
        )

    def test_callers_the_bound_leaves_no_time_for_are_unknown_and_the_logs_are_kept(
        self,
    ):
        kept, timeouts = self.timed(2.8)
        self.assertEqual(timeouts, [3])
        self.assertEqual(
            kept.splitlines(),
            [
                "(callers unknown: the read's bound is spent)",
                "front other GET registry /v1/registry/signing-key 200",
            ],
        )

    def test_a_callers_read_that_times_out_keeps_the_logs(self):
        kept, timeouts = self.timed(1.0, subprocess.TimeoutExpired(["docker"], 2))
        self.assertEqual(timeouts, [3, 2.0])
        self.assertEqual(
            kept.splitlines(),
            [
                "(callers unknown: TimeoutExpired)",
                "front other GET registry /v1/registry/signing-key 200",
            ],
        )

    def test_stderr_goes_through_the_same_records(self):
        _, kept = self.read(
            stderr='registry-1  | INFO:     1.2.3.4:5 - "POST /v1/id-certificates/status HTTP/1.1" 503 x\n'
            f"registry-1  | {SHORT_PASSWORD}\n"
        )
        self.assertIn("registry POST /v1/id-certificates/status 503", kept.splitlines())
        self.assertNotIn(SHORT_PASSWORD, kept)

    def test_each_world_shape_reads_its_own_services_within_the_given_bound(self):
        docker, _ = self.read(server_image=SERVER, member_standing=True, second=SECOND)
        read = docker.compose("logs")[-1]
        self.assertEqual(
            read[read.index("--tail") + 1 :],
            [str(world.LOG_LINES), "registry", "registry2", "server", "world-front"],
        )
        self.assertEqual(docker.timeouts[docker.calls.index(read)], 17)
        inspect = [
            c
            for c in docker.calls
            if c[1:3] == ["network", "inspect"] and ".Containers" in " ".join(c)
        ]
        self.assertEqual(docker.timeouts[docker.calls.index(inspect[-1])], 17)
        docker, _ = self.read()
        read = docker.compose("logs")[-1]
        self.assertEqual(
            read[read.index("--tail") + 1 :],
            [str(world.LOG_LINES), "registry", "world-front"],
        )

    def test_a_read_that_fails_times_out_or_cannot_spawn_says_so_and_no_world_reads_nothing(
        self,
    ):
        for docker, said in (
            (
                Docker(fail={"--tail": 1}),
                "(the services' logs were not read: exit 1)\n",
            ),
            (
                Docker(logs_error=subprocess.TimeoutExpired(["docker"], 17)),
                "(the services' logs were not read within 17s)\n",
            ),
            (
                Docker(logs_error=FileNotFoundError("docker")),
                "(the services' logs were not read: FileNotFoundError)\n",
            ),
        ):
            work, state = self.world(docker)
            self.assertEqual(
                world.service_logs(work, state, run=docker, timeout=17), said
            )
        calls = len(docker.calls)
        self.assertEqual(world.service_logs(work, {}, run=docker), "")
        self.assertEqual(world.service_logs(work, None, run=docker), "")
        self.assertEqual(len(docker.calls), calls)

    def test_the_reasons_are_the_registry_librarys_codes(self):
        reasons = world.reason_codes()
        self.assertIn("evidence_unavailable", reasons)
        self.assertIn("status_expired", reasons)
        for value in (
            SHORT_PASSWORD,
            NUMERIC_CODE,
            SPLIT_CREDENTIAL,
            "zq_secret_value",
        ):
            self.assertNotIn(value, reasons)


class ForwardingDNS(unittest.TestCase):
    """A forwarding world sends every name it does not serve to its DNS container's resolver, unchanged, and never
    serves a live name; the default world forwards nothing."""

    def corefile(self, work):
        return (work / "world" / "dns" / "Corefile").read_text()

    def test_a_forwarding_world_forwards_after_its_own_zones(self):
        work = Path(tempfile.mkdtemp()) / "w"
        state = world.up(
            work,
            AWID,
            CLI,
            SELF_HOSTED,
            ["awebai.org"],
            run=Docker(logs=TRUSTED_LOG),
            clock=Clock(),
            server_image=SERVER,
            member_standing=True,
            forward_dns=True,
        )
        self.assertTrue(state["forward_dns"])
        corefile = self.corefile(work)
        self.assertTrue(
            corefile.endswith(". {\n    forward . /etc/resolv.conf\n    errors\n}\n")
        )
        for zone in state["zones"]:
            self.assertLess(corefile.index(f"{zone} {{"), corefile.index(". {"))

    def test_the_default_world_forwards_nothing(self):
        work = Path(tempfile.mkdtemp()) / "w"
        state = world.up(
            work, AWID, CLI, SELF_HOSTED, ["awebai.org"], run=Docker(), clock=Clock()
        )
        self.assertFalse(state["forward_dns"])
        self.assertNotIn("forward", self.corefile(work))

    def test_a_forwarding_world_refuses_to_serve_a_live_name(self):
        for origin, namespaces in (
            (ORIGIN, ["awebai.org"]),  # the default registry host's zone is awdid.org
            (SELF_HOSTED, ["awebai.org", "pilot.aweb.ai"]),
            (SELF_HOSTED, ["awebai.org", "aweb.ai"]),
            (SELF_HOSTED, ["awebai.org", "ai"]),
        ):
            work = Path(tempfile.mkdtemp()) / "w"
            with self.assertRaises(world.Refused, msg=(origin, namespaces)):
                world.claim(work, AWID, CLI, origin, namespaces, forward_dns=True)
            self.assertFalse(work.exists())
        # The same zones without forwarding are the world's own.
        world.claim(Path(tempfile.mkdtemp()) / "w", AWID, CLI, ORIGIN, ["awebai.org"])


class SecondRegistryRefusals(unittest.TestCase):
    def claim(self, second, origin=SELF_HOSTED, namespaces=OWN_NAMESPACES):
        return world.claim(
            Path(tempfile.mkdtemp()) / "w", AWID, CLI, origin, namespaces, second=second
        )

    def test_its_origin_must_be_https_and_not_the_first_s(self):
        for origin in ("http://registry.colleague.test", SELF_HOSTED, ""):
            with self.subTest(origin=origin), self.assertRaises(world.Refused):
                self.claim({"origin": origin, "namespaces": ["second-org.test"]})

    def test_it_serves_some_but_not_all_of_the_world_s_namespaces(self):
        for namespaces in ([], ["other.test"], OWN_NAMESPACES):
            with self.subTest(namespaces=namespaces), self.assertRaises(world.Refused):
                self.claim({"origin": COLLEAGUE, "namespaces": namespaces})

    def test_its_zone_overlaps_no_other(self):
        for origin in ("https://registry.awebai.org", "https://api.founder.test"):
            with self.subTest(origin=origin), self.assertRaises(world.Refused):
                self.claim({"origin": origin, "namespaces": ["second-org.test"]})

    def test_a_refused_second_registry_leaves_no_work(self):
        work = Path(tempfile.mkdtemp()) / "w"
        with self.assertRaises(world.Refused):
            world.claim(
                work, AWID, CLI, SELF_HOSTED, OWN_NAMESPACES, second={"origin": ""}
            )
        self.assertFalse(work.exists())


class MailboxServices(unittest.TestCase):
    D = "alice-org.test"

    def setUp(self):
        self.work = Path(tempfile.mkdtemp()) / "world"
        self.docker = Docker()
        self.state = world.up(
            self.work,
            AWID,
            CLI,
            ORIGIN,
            ["awebai.org", self.D],
            run=self.docker,
            clock=Clock(),
            services=self.D,
        )

    def test_the_holder_and_verifier_are_behind_the_front_and_mailpit_on_the_network(
        self,
    ):
        hosts = {
            "holder": f"holder.{self.D}",
            "verifier": f"verify.{self.D}",
            "mail": f"mail.{self.D}",
        }
        self.assertEqual(self.state["services"]["hosts"], hosts)
        mail = self.state["services"]["mail"]
        self.assertEqual(
            {name: mail[name] for name in world.MAILPIT_API},
            world.mailpit_api(self.D),
        )
        for name in world.MAILPIT_API:
            self.assertTrue(mail[name].startswith(f"http://mail.{self.D}:8025/"))
        self.assertNotIn("{domain}", "".join(mail[name] for name in world.MAILPIT_API))
        self.assertEqual(self.state["services"]["mail"]["smtp"], f"mail.{self.D}:1025")
        caddyfile = (self.work / "world/front/Caddyfile").read_text()
        self.assertIn(f"https://holder.{self.D} {{", caddyfile)
        self.assertIn("reverse_proxy holder:8081", caddyfile)
        self.assertIn("reverse_proxy verifier:8090", caddyfile)
        zone = (self.work / f"world/dns/{self.D}.db").read_text()
        for name in ("holder", "verify"):
            self.assertIn(f"{name}.{self.D}. IN A {world.FRONT_IP}", zone)
        self.assertNotIn(f"mail.{self.D}", zone)
        smtp = json.loads((self.work / "compose-overlay.json").read_text())["services"][
            "smtp"
        ]
        self.assertEqual(smtp["image"], world.MAILPIT_IMAGE)
        self.assertEqual(smtp["networks"]["services"]["aliases"], [f"mail.{self.D}"])
        self.assertEqual(self.docker.compose("up")[0][-1], "smtp")
        leaf = x509.load_pem_x509_certificate(
            (self.work / "world/tls/server.pem").read_bytes()
        )
        names = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        self.assertEqual(
            names.get_values_for_type(x509.DNSName),
            ["api.awdid.org", f"holder.{self.D}", f"verify.{self.D}", f"mail.{self.D}"],
        )

    def test_mailpit_must_answer_before_the_world_is_ready(self):
        probes = [c for c in self.docker.calls if "ready-probe" in " ".join(c)]
        ready = world.mailpit_api(self.D)["ready"]
        self.assertTrue(any(ready in c for c in probes))

    def test_the_services_need_a_served_namespace_other_than_awebai_org(self):
        for domain in ("awebai.org", "other.test"):
            with self.assertRaises(world.Refused):
                world.claim(
                    Path(tempfile.mkdtemp()) / "w",
                    AWID,
                    CLI,
                    ORIGIN,
                    ["awebai.org", self.D],
                    services=domain,
                )


class CleanupOutcome(unittest.TestCase):
    """held reports its own teardown to the caller that asks: completed with no error, or not, whatever the case
    did and whether or not the receipt could be written."""

    def setUp(self):
        self.work = Path(tempfile.mkdtemp()) / "world"

    def held(self, docker, outcome):
        return world.held(
            self.work,
            AWID,
            CLI,
            ORIGIN,
            NAMESPACES,
            run=docker,
            clock=Clock(),
            outcome=outcome,
        )

    def test_a_clean_teardown_is_reported_clean(self):
        outcome = {}
        with self.held(Docker(), outcome):
            pass
        self.assertEqual(outcome["teardown"], [])

    def test_a_failed_down_with_an_unwritable_receipt_is_reported_failed_for_passed_and_failed_bodies(
        self,
    ):
        for fails in (False, True):
            work = Path(tempfile.mkdtemp()) / "world"
            outcome = {}
            with self.assertRaises((world.WorldFailed, KeyError)):
                with world.held(
                    work,
                    AWID,
                    CLI,
                    ORIGIN,
                    NAMESPACES,
                    run=Docker(fail={"down": 1}),
                    clock=Clock(),
                    outcome=outcome,
                ):
                    (work / "teardown.json").mkdir()
                    if fails:
                        raise KeyError("the case's own failure")
            self.assertTrue(outcome["teardown"])
            self.assertTrue(any("receipt" in error for error in outcome["teardown"]))

    def test_a_world_that_never_claimed_reports_nothing(self):
        self.work.mkdir(parents=True)
        outcome = {}
        with self.assertRaises(FileExistsError):
            with self.held(Docker(), outcome):
                pass
        self.assertNotIn("teardown", outcome)


class Owned(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp()) / "world"

    def test_the_state_tells_a_case_how_to_reach_the_world(self):
        state = world.up(
            self.work, AWID, CLI, ORIGIN, NAMESPACES, run=Docker(), clock=Clock()
        )
        self.assertEqual(state["network"], f"{state['project']}_services")
        self.assertEqual(state["dns_ip"], world.DNS_IP)
        self.assertEqual(state["ca_pem"], str(self.work / "world" / "tls" / "ca.pem"))
        self.assertEqual(state["image"], AWID)
        self.assertEqual(
            world.owner_label(state),
            ["--label", f"aweb.installed.project={state['project']}"],
        )

    def test_a_case_s_own_containers_are_removed_before_the_project_and_read_back(self):
        docker = Docker(owned=["cli", "person"])
        with world.held(
            self.work, AWID, CLI, ORIGIN, NAMESPACES, run=docker, clock=Clock()
        ):
            pass
        removed = next(i for i, c in enumerate(docker.calls) if c[1:3] == ["rm", "-f"])
        self.assertEqual(docker.calls[removed][-2:], ["cli", "person"])
        self.assertLess(removed, docker.calls.index(docker.compose("down")[0]))
        label = f"label=aweb.installed.project={json.loads((self.work / 'state.json').read_text())['project']}"
        self.assertTrue(
            any(c[:3] == ["docker", "ps", "-a"] and label in c for c in docker.calls)
        )

    def test_a_case_s_container_that_cannot_be_removed_fails_teardown(self):
        docker = Docker(owned=["cli"], fail={"rm -f": 1})
        with self.assertRaises(world.WorldFailed) as raised:
            with world.held(
                self.work, AWID, CLI, ORIGIN, NAMESPACES, run=docker, clock=Clock()
            ):
                pass
        self.assertIn("case containers", str(raised.exception))


class Roster(unittest.TestCase):
    ROWS = (
        "domain,name,team_did_key,certificate_id,member_did_key,member_did_aw,alias,identity_scope\n"
        "awebai.org,admin,did:key:zT,c1,did:key:zM,did:aw:m,founder,human\n"
    )

    def test_the_admin_team_s_unrevoked_certificates_are_read_by_column(self):
        work = Path(tempfile.mkdtemp()) / "world"
        docker = Docker(roster=self.ROWS)
        world.up(work, AWID, CLI, ORIGIN, NAMESPACES, run=docker, clock=Clock())
        rows = world.roster(work, "awebai.org", "admin", run=docker)
        self.assertEqual(
            rows,
            [
                {
                    "domain": "awebai.org",
                    "name": "admin",
                    "team_did_key": "did:key:zT",
                    "certificate_id": "c1",
                    "member_did_key": "did:key:zM",
                    "member_did_aw": "did:aw:m",
                    "alias": "founder",
                    "identity_scope": "human",
                }
            ],
        )
        read = next(c for c in docker.calls if "psql" in c)
        self.assertIn("registry-db", read)
        self.assertIn("t.domain='awebai.org' AND t.name='admin'", read[-1])

    def test_a_domain_that_is_not_a_plain_name_is_refused_and_other_columns_are_refused(
        self,
    ):
        for domain in ("awebai.org'; drop", "AWEBAI.org", ""):
            with self.assertRaises(world.Refused):
                world.roster_sql(domain, "admin")
        for team in ("admin'; drop", "Admin", ""):
            with self.assertRaises(world.Refused):
                world.roster_sql("awebai.org", team)
        with self.assertRaises(world.WorldFailed):
            world.roster_rows("domain,name\nawebai.org,admin\n")


class CommandLine(unittest.TestCase):
    """The journey reaches a held world through this file's command line, as one recorded call per change."""

    def setUp(self):
        self.work = Path(tempfile.mkdtemp()) / "world"
        self.docker = Docker(roster=Roster.ROWS)
        world.up(
            self.work, AWID, CLI, ORIGIN, NAMESPACES, run=self.docker, clock=Clock()
        )

    def test_publish_and_replace_change_the_zone(self):
        self.assertEqual(
            world.main(
                ["publish", str(self.work), "_awid.awebai.org", "v=awid1 a"],
                run=self.docker,
            ),
            0,
        )
        self.assertEqual(
            world.main(
                ["replace", str(self.work), "_awid.awebai.org", "v=awid1 b"],
                run=self.docker,
            ),
            0,
        )
        zone = (self.work / "world" / "dns" / "awebai.org.db").read_text()
        self.assertIn('"v=awid1 b"', zone)
        self.assertNotIn('"v=awid1 a"', zone)

    def test_roster_writes_one_domain_s_rows(self):
        out = self.work.parent / "roster.json"
        self.assertEqual(
            world.main(
                ["roster", str(self.work), "awebai.org", "main", str(out)],
                run=self.docker,
            ),
            0,
        )
        self.assertEqual(json.loads(out.read_text())[0]["alias"], "founder")

    def test_anything_else_is_a_usage_error(self):
        for argv in (
            ["publish", str(self.work), "_awid.awebai.org"],
            ["down", str(self.work)],
            [],
        ):
            with self.assertRaises(SystemExit):
                world.main(argv, run=self.docker)


class Clock:
    """A virtual monotonic clock: every sleep advances it, so deadlines are reached without waiting."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


if __name__ == "__main__":
    unittest.main()
