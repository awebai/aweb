"""Controls for scripts/e2e/installed_world.py, the installed journeys' world.

Its renderers are checked against what the world's services read, and its
lifecycle against a scripted Docker that records every call and can fail any
of them: the world never starts a service before its state names the project,
it is always taken down, a failure while it is up stays the first failure,
and a teardown that leaves anything of the project behind is a failure.
"""

import datetime
import json
import stat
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
    """A scripted docker: each call is recorded; FAIL maps an argv fragment to the exit it answers with;
    LEFT lists what a readback after `down` still finds."""

    def __init__(self, fail=None, left=None, ready_after=0):
        self.calls, self.fail, self.left = [], fail or {}, left or {}
        self.probes, self.ready_after = 0, ready_after

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        text = " ".join(argv)
        for fragment, code in self.fail.items():
            if fragment in text:
                return Result(argv, code, "", f"scripted failure: {fragment}")
        if "ready-probe" in text:
            self.probes += 1
            ok = self.probes > self.ready_after
            return Result(
                argv, 0 if ok else 1, "ready\n" if ok else "", "" if ok else "not yet"
            )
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

    def test_the_overlay_pins_the_network_and_gives_the_registry_its_namespaces_and_signer(
        self,
    ):
        overlay = world.overlay(NAMESPACES, Path("/run/private/standing.pem"))
        self.assertEqual(
            overlay["networks"]["services"]["ipam"]["config"],
            [{"subnet": world.SUBNET}],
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
        self.assertLessEqual(
            leaf.not_valid_after_utc - now, datetime.timedelta(hours=12)
        )
        self.assertLessEqual(ca.not_valid_after_utc - now, datetime.timedelta(hours=12))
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
        errors = world.down(self.work_with_state(), run=docker)
        self.assertEqual(len(errors), 2)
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

    def work_with_state(self):
        self.up(Docker())
        return self.work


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
