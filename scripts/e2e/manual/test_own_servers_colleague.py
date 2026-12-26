"""The manual case's driver against scripted Docker and world calls: the hand-off, the recovery line, the
forwarding checks and the owned teardown."""

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import own_servers_colleague as ox

PROJECT = "aweb-installed-0123456789ab"
BUILT = {
    "images": {
        name: {"image_id": f"sha256:{name}"}
        for name in ("awid", "person", "machine", "operator", "server")
    },
    "founder_read": {"path": "/r"},
}
PAIR = {"archive": "/a", "installer": "/i", "receipt": "/c"}
DASHBOARD, REGISTRY = "104.18.0.1", "104.18.0.2"
FRONT = ox.installed_world.FRONT_IP
HANDOFF = {
    "case": "ox",
    "team": "main:awebai.org",
    "team_name": "main",
    "namespace": "awebai.org",
    "founder_id": "did:aw:F",
    "founder_home": "/w/homes/main",
    "founder_terminal": ["bash"],
    "colleague_terminal": ["bash"],
}


def done(argv, code=0, out="", err=""):
    return subprocess.CompletedProcess(argv, code, out, err)


def option(command, name):
    words = command.split()
    return words[words.index(name) + 1] if name in words else None


class Docker:
    """getent and openssl inside the CLI container, and the founder's journey, scripted. CERTS maps an address to
    the certificate it serves: (the name it is for, "public" or "world" for who issued it). A handshake verifies
    only when the dialled address serves a certificate for the -verify_hostname name (also the SNI name), issued
    by a root the command trusts: the public roots, unless it pins the world CA alone."""

    def __init__(
        self,
        addresses=None,
        certs=None,
        journey="passed",
        journey_raises=None,
        handoff=HANDOFF,
    ):
        self.addresses = {
            "dashboard.aweb.ai": [DASHBOARD],
            "api.awdid.org": [REGISTRY],
            "service.awebai.org": [FRONT],
        }
        self.addresses.update(addresses or {})
        self.certs = {
            DASHBOARD: ("dashboard.aweb.ai", "public"),
            REGISTRY: ("api.awdid.org", "public"),
            FRONT: ("service.awebai.org", "world"),
        }
        self.certs.update(certs or {})
        self.journey, self.journey_raises, self.handoff = (
            journey,
            journey_raises,
            handoff,
        )
        self.dialled = []

    def __call__(self, argv, **kwargs):
        if argv[:1] == [ox.sys.executable]:
            if self.journey_raises:
                raise self.journey_raises
            work = Path(argv[2])
            (work / "journey.json").write_text(
                json.dumps({"result": self.journey, "step": 3, "reason": "r"})
            )
            if self.handoff is not None:
                (work / "manual.json").write_text(json.dumps(self.handoff) + "\n")
            return done(argv, 0 if self.journey == "passed" else 1)
        if "getent" in argv:
            found = self.addresses.get(argv[-1], [])
            return done(
                argv,
                0 if found else 2,
                "".join(f"{a} STREAM {argv[-1]}\n" for a in found),
            )
        command = argv[-1]
        address = option(command, "-connect").rsplit(":", 1)[0]
        self.dialled.append(address)
        name, issuer = self.certs.get(address, (None, None))
        world_only = (
            option(command, "-CAfile") == ox.WORLD_CA
            and "-no-CApath" in command.split()
            and "-no-CAstore" in command.split()
        )
        trusted = issuer == ("world" if world_only else "public")
        named = (
            option(command, "-verify_hostname")
            == name
            == option(command, "-servername")
        )
        if name and trusted and named:
            return done(argv, 0, "", "CONNECTION ESTABLISHED\nVerification: OK\n")
        return done(argv, 1, "", "verify error\n")


class World:
    def __init__(self, start_raises=None):
        self.start_raises, self.downs, self.started = start_raises, [], False

    def claim(self, work, awid, cli, **shape):
        work.mkdir(parents=True)
        self.shape = shape
        state = {
            "project": PROJECT,
            "forward_dns": shape["forward_dns"],
            "server": {"host": "service.awebai.org"},
        }
        (work / "state.json").write_text(json.dumps(state))
        return state

    def start(self, work, state, run):
        self.started = True
        if self.start_raises:
            raise self.start_raises
        return state

    def down(self, work, state, run):
        self.downs.append(state["project"])
        return []


class Driver(unittest.TestCase):
    def setUp(self):
        self.out = Path(self.enterContext(tempfile.TemporaryDirectory())) / "out"
        for name, value in (
            ("admitted_pair", lambda d, e: PAIR),
            ("check_source", lambda p, r: None),
        ):
            patcher = mock.patch.object(ox, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def up(self, docker, world):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = ox.up(
                Path("/pair"),
                self.out,
                environ={},
                run=docker,
                build=lambda *a, **k: BUILT,
                world=world,
            )
        return code, stdout.getvalue(), stderr.getvalue()

    def test_a_passing_founder_half_and_checks_hand_off_and_leave_the_world_up(self):
        world, docker = World(), Docker()
        code, stdout, _ = self.up(docker, world)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout), HANDOFF)
        self.assertEqual(world.downs, [])
        self.assertTrue(world.shape["forward_dns"])
        # Each handshake dials an address its name was just checked to resolve to.
        self.assertEqual(docker.dialled, [DASHBOARD, REGISTRY, FRONT])
        checks = json.loads(
            (self.out / "cases" / "ox" / "forwarding-check.json").read_text()
        )
        self.assertEqual(
            checks["api.awdid.org"],
            {
                "addresses": [REGISTRY],
                "dialled": REGISTRY,
                "public": True,
                "tls": "verified",
            },
        )
        self.assertEqual(checks["service.awebai.org"]["addresses"], [FRONT])
        self.assertEqual(
            checks["service.awebai.org"]["tls"], "verified by the world CA"
        )
        owner = json.loads((self.out / ox.OWNER).read_text())
        self.assertEqual(owner["project"], PROJECT)

    def test_every_failure_before_the_hand_off_names_the_down_command_and_hands_nothing_off(
        self,
    ):
        cases = {
            "founder timeout": (
                "TimeoutExpired",
                Docker(journey_raises=subprocess.TimeoutExpired("j", 1800)),
                World(),
            ),
            "founder failed": (
                "the founder half failed at step 3",
                Docker(journey="failed"),
                World(),
            ),
            "world not ready": (
                "WorldNotReady",
                Docker(),
                World(start_raises=ox.installed_world.WorldNotReady("dns")),
            ),
            "a live name answered by the world": (
                "api.awdid.org resolves to non-public addresses",
                Docker(addresses={"api.awdid.org": [FRONT]}),
                World(),
            ),
            "a live name not forwarded": (
                "dashboard.aweb.ai does not resolve",
                Docker(addresses={"dashboard.aweb.ai": []}),
                World(),
            ),
            "public roots missing": (
                "dashboard.aweb.ai: TLS did not verify",
                Docker(certs={DASHBOARD: ("dashboard.aweb.ai", "world")}),
                World(),
            ),
            "trusted, for another name": (
                "dashboard.aweb.ai: TLS did not verify",
                Docker(certs={DASHBOARD: ("other.example", "public")}),
                World(),
            ),
            "the front not by the world CA": (
                "service.awebai.org: TLS did not verify",
                Docker(certs={FRONT: ("service.awebai.org", "public")}),
                World(),
            ),
            "the world's CA, another name": (
                "service.awebai.org: TLS did not verify",
                Docker(certs={FRONT: ("registry.founder.test", "world")}),
                World(),
            ),
            "the own name public": (
                "not its front",
                Docker(addresses={"service.awebai.org": [DASHBOARD]}),
                World(),
            ),
            "private, but not the front": (
                "not its front",
                Docker(addresses={"service.awebai.org": ["10.9.9.9"]}),
                World(),
            ),
            "no hand-off": ("no readable hand-off", Docker(handoff=None), World()),
            "a hand-off removal cannot use": (
                "the hand-off is not the ox case's",
                Docker(handoff={**HANDOFF, "founder_home": ""}),
                World(),
            ),
            "another case's hand-off": (
                "the hand-off is not the ox case's",
                Docker(handoff={**HANDOFF, "case": "o"}),
                World(),
            ),
        }
        for name, (said, docker, world) in cases.items():
            self.out = Path(self.enterContext(tempfile.TemporaryDirectory())) / "out"
            code, stdout, stderr = self.up(docker, world)
            self.assertEqual(code, 1, name)
            self.assertEqual(stdout, "", name)
            self.assertIn(ox.down_command(self.out), stderr, name)
            self.assertIn(PROJECT, stderr, name)
            self.assertIn(said, stderr, name)
            self.assertEqual(world.downs, [], name)
            self.assertTrue((self.out / ox.OWNER).is_file(), name)

    def test_a_failed_owner_record_starts_no_world(self):
        world = World()
        with mock.patch.object(
            ox, "owner_path", lambda out: out / "missing" / ox.OWNER
        ):
            with self.assertRaises(OSError):
                self.up(Docker(), world)
        self.assertFalse(world.started)

    def test_up_refuses_an_out_that_exists(self):
        self.out.mkdir(parents=True)
        with self.assertRaises(SystemExit):
            self.up(Docker(), World())

    def test_down_takes_down_only_the_owned_forwarding_world(self):
        world = World()
        self.up(Docker(), world)
        self.assertEqual(ox.down(self.out, run=None, world=world), 0)
        self.assertEqual(world.downs, [PROJECT])
        self.assertFalse((self.out / "cases" / "ox").exists())
        self.assertFalse((self.out / ox.OWNER).exists())

    def test_down_refuses_a_world_up_did_not_claim(self):
        cases = {
            "no owner": lambda: (self.out / ox.OWNER).unlink(),
            "another project": lambda: (self.out / ox.OWNER).write_text(
                json.dumps(
                    {
                        "project": "aweb-installed-ffffffffffff",
                        "work": str(self.out / "cases" / "ox"),
                    }
                )
            ),
            "not forwarding": lambda: (
                self.out / "cases" / "ox" / "state.json"
            ).write_text(json.dumps({"project": PROJECT, "forward_dns": False})),
            "no state": lambda: (self.out / "cases" / "ox" / "state.json").unlink(),
        }
        for name, spoil in cases.items():
            self.out = Path(self.enterContext(tempfile.TemporaryDirectory())) / "out"
            world = World()
            self.up(Docker(), world)
            spoil()
            with self.assertRaises(SystemExit, msg=name):
                ox.down(self.out, run=None, world=world)
            self.assertEqual(world.downs, [], name)

    def test_the_entry_point_is_executable(self):
        self.assertTrue(Path(ox.__file__).stat().st_mode & 0o111)


if __name__ == "__main__":
    unittest.main()
