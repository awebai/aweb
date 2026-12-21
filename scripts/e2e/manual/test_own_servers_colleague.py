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
LIVE = "104.18.0.1"
FRONT = "10.243.17.3"


def done(argv, code=0, out="", err=""):
    return subprocess.CompletedProcess(argv, code, out, err)


class Docker:
    """getent and openssl inside the CLI container, and the founder's journey, scripted."""

    def __init__(
        self, addresses=None, unverified=(), journey="passed", journey_raises=None
    ):
        self.addresses = {
            "dashboard.aweb.ai": [LIVE],
            "api.awdid.org": [LIVE],
            "service.awebai.org": [FRONT],
        }
        self.addresses.update(addresses or {})
        self.unverified, self.journey, self.journey_raises = (
            set(unverified),
            journey,
            journey_raises,
        )
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[:1] == [ox.sys.executable]:
            if self.journey_raises:
                raise self.journey_raises
            work = Path(argv[2])
            (work / "journey.json").write_text(
                json.dumps({"result": self.journey, "step": 3, "reason": "r"})
            )
            (work / "manual.json").write_text('{"case": "ox"}\n')
            return done(argv, 0 if self.journey == "passed" else 1)
        if "getent" in argv:
            found = self.addresses.get(argv[-1], [])
            return done(
                argv,
                0 if found else 2,
                "".join(f"{a} STREAM {argv[-1]}\n" for a in found),
            )
        host = argv[-1].split(" -connect ")[1].split(":")[0]
        if host in self.unverified:
            return done(
                argv,
                1,
                "",
                "verify error:num=20:unable to get local issuer certificate\n",
            )
        return done(argv, 0, "", "CONNECTION ESTABLISHED\nVerification: OK\n")


class World:
    def __init__(self, start_raises=None, forward=True):
        self.start_raises, self.forward, self.downs = start_raises, forward, []

    def claim(self, work, awid, cli, **shape):
        work.mkdir(parents=True)
        self.shape = shape
        state = {
            "project": PROJECT,
            "forward_dns": shape["forward_dns"] and self.forward,
            "server": {"host": "service.awebai.org"},
        }
        (work / "state.json").write_text(json.dumps(state))
        return state

    def start(self, work, state, run):
        if self.start_raises:
            raise self.start_raises
        return state

    def down(self, work, state, run):
        self.downs.append(state["project"])
        return []


class Driver(unittest.TestCase):
    def setUp(self):
        self.out = Path(tempfile.mkdtemp()) / "out"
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
        world = World()
        code, stdout, _ = self.up(Docker(), world)
        self.assertEqual(code, 0)
        self.assertEqual(stdout, '{"case": "ox"}\n')
        self.assertEqual(world.downs, [])
        self.assertTrue(world.shape["forward_dns"])
        checks = json.loads(
            (self.out / "cases" / "ox" / "forwarding-check.json").read_text()
        )
        self.assertEqual(
            checks["api.awdid.org"],
            {"addresses": [LIVE], "public": True, "tls": "verified"},
        )
        self.assertEqual(checks["service.awebai.org"]["public"], False)
        owner = json.loads((self.out / ox.OWNER).read_text())
        self.assertEqual(owner["project"], PROJECT)

    def test_every_failure_before_the_hand_off_names_the_down_command_and_hands_nothing_off(
        self,
    ):
        for docker, world in (
            (Docker(journey_raises=subprocess.TimeoutExpired("j", 1800)), World()),
            (Docker(journey="failed"), World()),
            (Docker(), World(start_raises=ox.installed_world.WorldNotReady("dns"))),
            (
                Docker(addresses={"api.awdid.org": [FRONT]}),
                World(),
            ),  # the world answered for a live name
            (Docker(addresses={"dashboard.aweb.ai": []}), World()),  # not forwarded
            (
                Docker(unverified={"dashboard.aweb.ai"}),
                World(),
            ),  # the public roots are missing
            (
                Docker(unverified={"service.awebai.org"}),
                World(),
            ),  # the world's CA is missing
            (
                Docker(addresses={"service.awebai.org": [LIVE]}),
                World(),
            ),  # the world's own name is not its own
        ):
            self.out = Path(tempfile.mkdtemp()) / "out"
            code, stdout, stderr = self.up(docker, world)
            self.assertEqual(code, 1, stderr)
            self.assertEqual(stdout, "")
            self.assertIn(ox.down_command(self.out), stderr)
            self.assertIn(PROJECT, stderr)
            self.assertEqual(world.downs, [])
            self.assertTrue((self.out / ox.OWNER).is_file())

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
            self.out = Path(tempfile.mkdtemp()) / "out"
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
