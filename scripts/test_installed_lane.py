"""Controls for scripts/e2e/installed_lane.py: the admitted pair is checked before anything runs; every required
case runs once in its own world; a row passes only with a passed journey and a clean teardown; a teardown that
fails stops the lane, and the cases after it are NOT-RUN; the lane passes only with every required case passed."""

from contextlib import contextmanager, redirect_stdout
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "e2e"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import installed_lane as lane  # noqa: E402
import stage_installed_pair as staging  # noqa: E402
import installed_world  # noqa: E402

BUILT = {
    "commit": "c" * 40,
    "images": {
        name: {"image_id": f"sha256:{n:064x}"}
        for n, name in enumerate(("awid", "server", "person", "operator"), 1)
    },
    "founder_read": {"path": "/out/founder-read", "sha256": "f" * 64},
}


def pair(directory: Path) -> dict:
    archive, installer = (
        directory / "aweb-0.0.0-dev.x-linux-amd64.tar.gz",
        directory / "aweb-release-pair",
    )
    archive.write_bytes(b"archive")
    installer.write_bytes(b"installer")
    digest = {
        p: hashlib.sha256(p.read_bytes()).hexdigest() for p in (archive, installer)
    }
    receipt = {
        "version": "0.0.0-dev.x",
        "archive": archive.name,
        "archive_sha256": digest[archive],
        "installer": installer.name,
        "installer_sha256": digest[installer],
        "target": "linux/amd64",
        "framework": {
            "source_revision": "r" * 40,
            "source_tree": "t" * 40,
            "bundle_sha256": "sha256-b",
        },
        "executable_sha256": "e" * 64,
    }
    (directory / "build-receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
    return {
        "AWEB_GATE_PAIR_ARCHIVE_SHA256": digest[archive],
        "AWEB_GATE_PAIR_INSTALLER_SHA256": digest[installer],
        "AWEB_GATE_PAIR_EXECUTABLE_SHA256": "e" * 64,
        "AWEB_GATE_PAIR_RECEIPT_SHA256": hashlib.sha256(
            (directory / "build-receipt.json").read_bytes()
        ).hexdigest(),
    }


class World:
    """A scripted held world: records each case's shape; TEARDOWN_FAILS names cases whose teardown fails."""

    def __init__(self, teardown_fails=()):
        self.shapes, self.teardown_fails = {}, set(teardown_fails)

    @contextmanager
    def __call__(self, work, awid, cli, **shape):
        work.mkdir(parents=True)
        (work / "private").mkdir()
        self.shapes[work.name] = shape
        errors = ["compose down exited 1"] if work.name in self.teardown_fails else []
        try:
            yield {}
        finally:
            (work / "teardown.json").write_text(
                json.dumps({"errors": errors}), encoding="utf-8"
            )
            if errors:
                raise installed_world.WorldFailed("teardown: " + "; ".join(errors))


class Journeys:
    """A scripted journey runner: FAILS names cases whose journey fails."""

    def __init__(self, fails=(), answers=None):
        self.cases, self.fails, self.answers = [], set(fails), answers or {}

    def __call__(self, argv, **kwargs):
        work, case = Path(argv[2]), argv[3]
        self.cases.append(case)
        self.environment = kwargs["env"]
        if case in self.answers:
            code, result = self.answers[case]
            if result is not None:
                (work / "journey.json").write_text(
                    json.dumps({"result": result}), encoding="utf-8"
                )
            return subprocess.CompletedProcess(argv, code, "", "")
        result = "failed" if case in self.fails else "passed"
        (work / "journey.json").write_text(
            json.dumps({"result": result, "reason": "scripted"}), encoding="utf-8"
        )
        return subprocess.CompletedProcess(argv, 1 if case in self.fails else 0, "", "")


class Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        self.now += 1
        return self.now


class Lane(unittest.TestCase):
    def setUp(self):
        self.pair_dir = Path(tempfile.mkdtemp())
        self.environ = pair(self.pair_dir)
        self.out = Path(tempfile.mkdtemp()) / "lane"

    def run_lane(self, world, journeys):
        printed = io.StringIO()
        with redirect_stdout(printed):
            code = lane.lane(
                self.pair_dir,
                Path("/repo"),
                self.out,
                run=journeys,
                held=world,
                build=lambda repo, out, run: BUILT,
                clock=Clock(),
                environ=self.environ,
            )
        passed = sum(
            r["status"] == "PASSED"
            for r in json.loads((self.out / "rows.json").read_text())
        )
        verdict = "PASSED" if code == 0 else "FAILED"
        self.assertEqual(
            printed.getvalue(),
            f"installed-journeys {verdict}: {passed}/{len(lane.REQUIRED_CASES)} required cases passed\n",
        )
        return code

    def test_every_required_case_passes_once_in_its_own_world(self):
        world, journeys = World(), Journeys()
        self.assertEqual(self.run_lane(world, journeys), 0)
        self.assertEqual(journeys.cases, lane.REQUIRED_CASES)
        record = json.loads((self.out / "lane.json").read_text())
        self.assertEqual(record["verdict"], "PASSED")
        self.assertEqual(
            [r["status"] for r in record["rows"]], ["PASSED"] * len(lane.REQUIRED_CASES)
        )
        self.assertEqual(
            world.shapes["k"]["server_image"], BUILT["images"]["server"]["image_id"]
        )
        self.assertIsNone(world.shapes["j"]["server_image"])
        self.assertEqual(world.shapes["m"]["services"], "alice-org.test")
        self.assertEqual(
            world.shapes["l4"]["loss"], ("POST", "/v1/namespaces/awebai.org/teams")
        )
        self.assertEqual(world.shapes["w4"]["origin"], "https://registry.founder.test")
        self.assertEqual(
            journeys.environment["INSTALLED_PERSON_IMAGE"],
            BUILT["images"]["person"]["image_id"],
        )
        for case in lane.REQUIRED_CASES:
            self.assertFalse((self.out / "cases" / case / "private").exists())

    def test_a_failed_journey_fails_its_row_and_the_lane_but_the_next_cases_run(self):
        journeys = Journeys(fails={"l2"})
        self.assertEqual(self.run_lane(World(), journeys), 1)
        self.assertEqual(journeys.cases, lane.REQUIRED_CASES)
        rows = {r["case"]: r for r in json.loads((self.out / "rows.json").read_text())}
        self.assertEqual(rows["l2"]["status"], "FAILED")
        self.assertEqual(rows["l3"]["status"], "PASSED")

    def test_a_journey_whose_exit_and_verdict_disagree_or_that_wrote_none_is_not_passed(
        self,
    ):
        answers = {"w1": (0, "failed"), "w2": (1, "passed"), "w3": (0, None)}
        self.run_lane(World(), Journeys(answers=answers))
        rows = {r["case"]: r for r in json.loads((self.out / "rows.json").read_text())}
        self.assertEqual(
            [rows[c]["status"] for c in ("w1", "w2", "w3", "w4")],
            ["FAILED", "FAILED", "FAILED", "PASSED"],
        )

    def test_a_failed_teardown_fails_its_row_and_stops_the_lane(self):
        journeys = Journeys()
        self.assertEqual(self.run_lane(World(teardown_fails={"j"}), journeys), 1)
        rows = {r["case"]: r for r in json.loads((self.out / "rows.json").read_text())}
        self.assertEqual(rows["j"]["status"], "FAILED")
        self.assertEqual(
            [rows[c]["status"] for c in ("m", "k")], ["NOT-RUN", "NOT-RUN"]
        )
        self.assertNotIn("m", journeys.cases)

    def test_a_passed_journey_whose_teardown_failed_is_not_passed(self):
        self.run_lane(World(teardown_fails={"w1"}), Journeys())
        rows = {r["case"]: r for r in json.loads((self.out / "rows.json").read_text())}
        self.assertEqual(rows["w1"]["status"], "FAILED")
        self.assertIn("teardown", rows["w1"]["reason"])


class Evidence(unittest.TestCase):
    def test_only_the_public_record_of_each_case_reaches_the_evidence(self):
        out, evidence = (
            Path(tempfile.mkdtemp()) / "lane",
            Path(tempfile.mkdtemp()) / "evidence",
        )
        case = out / "cases" / "k"
        for name in ("calls", "world/tls", "private", "fs/exchange", "loss"):
            (case / name).mkdir(parents=True)
        for name, text in (
            ("journey.json", "{}"),
            ("teardown.json", "{}"),
            ("state.json", "{}"),
            ("calls/01-create.stdout", "answer"),
            ("loss/loss.jsonl", "{}"),
            ("world/tls/server.key", "KEY"),
            ("private/server.env", "TOKEN"),
            ("fs/exchange/k3.out", "private answer"),
            ("compose-overlay.json", "{}"),
        ):
            (case / name).write_text(text, encoding="utf-8")
        for name in ("lane.json", "rows.json"):
            (out / name).write_text("{}", encoding="utf-8")
        lane.publish_evidence(out, evidence)
        kept = sorted(
            str(p.relative_to(evidence)) for p in evidence.rglob("*") if p.is_file()
        )
        self.assertEqual(
            kept,
            [
                "cases/k/calls/01-create.stdout",
                "cases/k/journey.json",
                "cases/k/loss/loss.jsonl",
                "cases/k/state.json",
                "cases/k/teardown.json",
                "lane.json",
                "rows.json",
            ],
        )


class Main(unittest.TestCase):
    def test_a_lane_that_cannot_start_still_leaves_its_verdict_in_the_evidence(self):
        directory = Path(tempfile.mkdtemp())
        environ = pair(directory)
        out, evidence = (
            Path(tempfile.mkdtemp()) / "lane",
            Path(tempfile.mkdtemp()) / "evidence",
        )
        printed = io.StringIO()
        with redirect_stdout(printed):
            code = lane.main(
                [str(directory), str(out), str(evidence)],
                environ={**environ, "AWEB_GATE_PAIR_RECEIPT_SHA256": "0" * 64},
                run=Journeys(),
                held=World(),
                build=lambda *a, **k: BUILT,
            )
        self.assertEqual(code, 1)
        self.assertEqual(
            printed.getvalue(),
            "installed-journeys FAILED: build-receipt.json does not match its pin\n",
        )
        record = json.loads((evidence / "lane.json").read_text())
        self.assertEqual(record["verdict"], "FAILED")
        self.assertIn("pin", record["reason"])

    def test_a_lane_that_runs_publishes_its_evidence(self):
        directory = Path(tempfile.mkdtemp())
        environ = pair(directory)
        out, evidence = (
            Path(tempfile.mkdtemp()) / "lane",
            Path(tempfile.mkdtemp()) / "evidence",
        )
        with redirect_stdout(io.StringIO()):
            code = lane.main(
                [str(directory), str(out), str(evidence)],
                environ=environ,
                run=Journeys(),
                held=World(),
                build=lambda *a, **k: BUILT,
                clock=Clock(),
            )
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads((evidence / "lane.json").read_text())["verdict"], "PASSED"
        )
        self.assertTrue((evidence / "cases" / "a" / "journey.json").exists())

    def test_anything_but_three_paths_is_a_usage_error(self):
        with self.assertRaises(SystemExit):
            lane.main(["only-one"])


class Pair(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())
        self.environ = pair(self.directory)

    def test_the_admitted_pair_matches_every_pin(self):
        admitted = lane.admitted_pair(self.directory, self.environ)
        self.assertEqual(
            admitted["archive"].name, "aweb-0.0.0-dev.x-linux-amd64.tar.gz"
        )
        self.assertEqual(admitted["source_revision"], "r" * 40)

    def test_any_file_off_its_pin_or_a_missing_pin_refuses_the_lane_before_anything_runs(
        self,
    ):
        for variable in staging.PINS.values():
            for value in ("0" * 64, "", "xyz"):
                with self.assertRaises(lane.PairRefused):
                    lane.admitted_pair(
                        self.directory, {**self.environ, variable: value}
                    )
        (self.directory / "aweb-release-pair").write_bytes(b"changed")
        with self.assertRaises(lane.PairRefused):
            lane.admitted_pair(self.directory, self.environ)

    def test_the_receipt_must_name_the_pinned_executable(self):
        with self.assertRaises(lane.PairRefused):
            lane.admitted_pair(
                self.directory,
                {**self.environ, "AWEB_GATE_PAIR_EXECUTABLE_SHA256": "d" * 64},
            )

    def test_a_refused_pair_builds_and_runs_nothing(self):
        built = []
        with self.assertRaises(lane.PairRefused):
            lane.lane(
                self.directory,
                Path("/repo"),
                Path(tempfile.mkdtemp()) / "lane",
                run=Journeys(),
                held=World(),
                build=lambda *a, **k: built.append(1),
                clock=Clock(),
                environ={**self.environ, "AWEB_GATE_PAIR_RECEIPT_SHA256": "0" * 64},
            )
        self.assertEqual(built, [])


if __name__ == "__main__":
    unittest.main()
