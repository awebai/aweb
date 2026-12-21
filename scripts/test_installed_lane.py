"""Controls for scripts/e2e/installed_lane.py: the admitted pair is checked before anything runs; every required
case runs once in its own world; a row passes only with a passed journey, a teardown its world reported clean and
its runtime removed; a cleanup that is not established stops the lane, and the cases after it are NOT-RUN; only a
case's public record reaches the evidence; the lane is bounded by its deadline; the lane passes only with every
required case passed. The crossed controls run the driver through the world's real held and down, with a scripted
Docker."""

from contextlib import contextmanager, redirect_stdout
import functools
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "e2e"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import installed_lane as lane  # noqa: E402
import installed_world  # noqa: E402
from test_installed_world import Clock as WorldClock, Docker  # noqa: E402

BUILT = {
    "commit": "c" * 40,
    "images": {
        name: {"image_id": f"sha256:{n:064x}"}
        for n, name in enumerate(("awid", "server", "person", "operator", "machine"), 1)
    },
    "founder_read": {"path": "/out/founder-read", "sha256": "f" * 64},
}


REPO = Path(__file__).resolve().parents[1]
# The candidate's own commit: a pair built from it is the candidate's.
HEAD = subprocess.run(
    ["git", "rev-parse", "HEAD"], cwd=REPO, check=True, capture_output=True, text=True
).stdout.strip()


def pair(directory: Path, source_revision: str = HEAD) -> dict:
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
            "source_revision": source_revision,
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
    """A scripted held world: records each case's shape and reports its teardown through OUTCOME, as held does;
    TEARDOWN_FAILS names cases whose teardown fails. The case's runtime holds a world and private directory and a
    CLI file system with an answer and an invitation, as a real case's does."""

    def __init__(self, teardown_fails=(), not_ready=(), start_hangs=()):
        self.shapes, self.teardown_fails = {}, set(teardown_fails)
        self.not_ready, self.start_hangs = set(not_ready), set(start_hangs)

    @contextmanager
    def __call__(self, work, awid, cli, outcome=None, **shape):
        for directory in ("world/tls", "private", "fs/exchange"):
            (work / directory).mkdir(parents=True)
        (work / "world/tls/server.key").write_text("KEY", encoding="utf-8")
        (work / "private/server.env").write_text("TOKEN", encoding="utf-8")
        (work / "fs/exchange/bob-join.out").write_text(
            '{"status": "joined"}', encoding="utf-8"
        )
        (work / "fs/exchange/bob-join.invitation").write_text(
            "PRIVATE", encoding="utf-8"
        )
        self.shapes[work.name] = shape
        errors = ["compose down exited 1"] if work.name in self.teardown_fails else []
        failed = None
        try:
            if work.name in self.start_hangs:
                raise subprocess.TimeoutExpired(["docker", "compose", "up", "-d"], 300)
            if work.name in self.not_ready:
                (work / "services.json").write_text(
                    '{"services": [{"service": "dns", "state": "exited"}]}',
                    encoding="utf-8",
                )
                raise installed_world.WorldNotReady(
                    "https://api.awdid.org/health did not answer through the front within 120s"
                )
            yield {}
        except BaseException as error:
            failed = error
            raise
        finally:
            outcome["teardown"] = errors
            if errors and failed is None:
                raise installed_world.WorldFailed("teardown: " + "; ".join(errors))


class Journeys:
    """A scripted journey runner: FAILS names cases whose journey fails; ANSWERS maps a case to (exit, result)."""

    def __init__(self, fails=(), answers=None, hangs=()):
        self.cases, self.fails, self.answers, self.hangs = (
            [],
            set(fails),
            answers or {},
            set(hangs),
        )
        self.timeouts = []

    def __call__(self, argv, **kwargs):
        work, case = Path(argv[2]), argv[3]
        self.cases.append(case)
        self.timeouts.append(kwargs["timeout"])
        self.environment = kwargs["env"]
        if case in self.hangs:
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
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
    def __init__(self, step=1.0):
        self.now, self.step = 0.0, step

    def monotonic(self):
        self.now += self.step
        return self.now


def build(repo, out, run, deadline=None, clock=None, environ=None):
    return BUILT


class Base(unittest.TestCase):
    def setUp(self):
        self.pair_dir = Path(tempfile.mkdtemp())
        self.environ = pair(self.pair_dir)
        self.out = Path(tempfile.mkdtemp()) / "lane"
        self.evidence = Path(tempfile.mkdtemp()) / "evidence"

    def run_lane(self, world, journeys, clock=None, logs=None):
        printed = io.StringIO()
        with redirect_stdout(printed):
            code = lane.lane(
                self.pair_dir,
                REPO,
                self.out,
                self.evidence,
                run=journeys,
                held=world,
                build=build,
                clock=clock or Clock(),
                environ=self.environ,
                logs=logs or (lambda work, world, timeout: ""),
            )
        rows = json.loads((self.evidence / "rows.json").read_text())
        passed = sum(r["status"] == "PASSED" for r in rows)
        verdict = "PASSED" if code == 0 else "FAILED"
        self.assertEqual(
            printed.getvalue(),
            f"installed-journeys {verdict}: {passed}/{len(lane.REQUIRED_CASES)} required cases passed\n",
        )
        return code

    def rows(self):
        return {
            r["case"]: r for r in json.loads((self.evidence / "rows.json").read_text())
        }


class Lane(Base):
    def test_every_required_case_passes_once_in_its_own_world(self):
        world, journeys = World(), Journeys()
        self.assertEqual(self.run_lane(world, journeys), 0)
        self.assertEqual(journeys.cases, lane.REQUIRED_CASES)
        record = json.loads((self.evidence / "lane.json").read_text())
        self.assertEqual(record["verdict"], "PASSED")
        self.assertEqual(record["pair"]["executable_sha256"], "e" * 64)
        for case in ("w1", "l1", "j", "k", "s", "a", "c", "o"):
            self.assertEqual(
                world.shapes[case]["server_image"],
                BUILT["images"]["server"]["image_id"],
            )
        for case in ("w3", "w4", "m"):
            self.assertIsNone(world.shapes[case]["server_image"])
        self.assertEqual(world.shapes["m"]["services"], "alice-org.test")
        self.assertEqual(world.shapes["c"]["services"], "alice-org.test")
        self.assertEqual(
            world.shapes["c"]["namespaces"], ["awebai.org", "alice-org.test"]
        )
        self.assertEqual(
            world.shapes["l4"]["loss"], ("POST", "/v1/namespaces/awebai.org/teams")
        )
        self.assertEqual(world.shapes["w4"]["origin"], "https://registry.founder.test")
        self.assertEqual(world.shapes["o"]["origin"], "https://registry.founder.test")
        # The colleague's ID is at the same registry: a second registry is the manual case's.
        self.assertIsNone(world.shapes["o"]["second"])
        self.assertEqual(
            world.shapes["o"]["namespaces"], ["awebai.org", "second-org.test"]
        )
        self.assertIsNone(world.shapes["w4"]["second"])
        self.assertTrue(world.shapes["o"]["member_standing"])
        for case in lane.REQUIRED_CASES:
            if case != "o":
                self.assertFalse(world.shapes[case]["member_standing"])
        self.assertEqual(
            journeys.environment["INSTALLED_PERSON_IMAGE"],
            BUILT["images"]["person"]["image_id"],
        )
        self.assertEqual(
            journeys.environment["INSTALLED_MACHINE_IMAGE"],
            BUILT["images"]["machine"]["image_id"],
        )

    def test_a_failed_journey_keeps_its_services_screened_logs_and_a_passed_one_none(
        self,
    ):
        asked = []

        def logs(work, world, timeout):
            asked.append((work.name, timeout))
            return "registry2 POST /v1/id-certificates/status 503\n"

        self.assertEqual(self.run_lane(World(), Journeys(fails={"l2"}), logs=logs), 1)
        self.assertEqual(asked, [("l2", lane.LOG_READ_BOUND)])
        self.assertEqual(
            (self.evidence / "cases/l2/service-logs.txt").read_text(),
            "registry2 POST /v1/id-certificates/status 503\n",
        )
        self.assertEqual(self.rows()["l2"]["reason"], "scripted")
        self.assertFalse((self.evidence / "cases/l1/service-logs.txt").exists())

    def test_a_timed_out_journey_whose_log_file_cannot_be_written_keeps_its_own_reason(
        self,
    ):
        write = Path.write_text

        def refusing(path, *args, **kwargs):
            if path.name == "service-logs.txt":
                raise PermissionError("read-only")
            return write(path, *args, **kwargs)

        with mock.patch.object(Path, "write_text", refusing):
            code = self.run_lane(
                World(),
                Journeys(hangs={"l2"}),
                logs=lambda work, world, timeout: "server POST /v1/connect 503\n",
            )
        self.assertEqual(code, 1)
        row = self.rows()["l2"]
        self.assertIn("did not finish", row["reason"])
        self.assertEqual(row["cleanup"], [])
        self.assertFalse((self.evidence / "cases/l2/service-logs.txt").exists())

    def test_a_journey_that_times_out_keeps_its_services_logs_and_its_own_reason(self):
        asked = []

        def logs(work, world, timeout):
            asked.append(work.name)
            return "server POST /v1/connect 503\n"

        self.assertEqual(self.run_lane(World(), Journeys(hangs={"l2"}), logs=logs), 1)
        self.assertEqual(asked, ["l2"])
        self.assertTrue((self.evidence / "cases/l2/service-logs.txt").exists())
        self.assertIn("did not finish", self.rows()["l2"]["reason"])

    def test_a_failed_journey_with_no_logs_keeps_no_file(self):
        self.assertEqual(self.run_lane(World(), Journeys(fails={"l2"})), 1)
        self.assertFalse((self.evidence / "cases/l2/service-logs.txt").exists())

    def test_a_failed_journey_fails_its_row_and_the_lane_but_the_next_cases_run(self):
        journeys = Journeys(fails={"l2"})
        self.assertEqual(self.run_lane(World(), journeys), 1)
        self.assertEqual(journeys.cases, lane.REQUIRED_CASES)
        self.assertEqual(self.rows()["l2"]["status"], "FAILED")
        self.assertEqual(self.rows()["l3"]["status"], "PASSED")

    def test_a_first_world_that_is_not_ready_keeps_its_failure_and_leaves_the_others_unrun(
        self,
    ):
        journeys = Journeys()
        self.assertEqual(self.run_lane(World(not_ready={"w1"}), journeys), 1)
        rows = self.rows()
        self.assertEqual(rows["w1"]["status"], "FAILED")
        self.assertIn("WorldNotReady", rows["w1"]["reason"])
        self.assertEqual(rows["w1"]["cleanup"], [])
        for case in lane.REQUIRED_CASES[1:]:
            self.assertEqual(rows[case]["status"], "NOT-RUN", case)
            self.assertIn("w1", rows[case]["reason"])
        self.assertEqual(journeys.cases, [])
        self.assertTrue((self.evidence / "cases" / "w1" / "services.json").exists())

    def test_a_first_world_whose_startup_has_no_answer_leaves_the_others_unrun(self):
        journeys = Journeys()
        self.run_lane(World(start_hangs={"w1"}), journeys)
        rows = self.rows()
        self.assertEqual(rows["w1"]["status"], "FAILED")
        self.assertFalse(rows["w1"]["world_ready"])
        for case in lane.REQUIRED_CASES[1:]:
            self.assertEqual(rows[case]["status"], "NOT-RUN", case)
        self.assertEqual(journeys.cases, [])

    def test_a_ready_first_world_whose_journey_fails_lets_the_others_run(self):
        journeys = Journeys(fails={"w1"})
        self.run_lane(World(), journeys)
        rows = self.rows()
        self.assertEqual(rows["w1"]["status"], "FAILED")
        self.assertTrue(rows["w1"]["world_ready"])
        self.assertEqual(rows["w2"]["status"], "PASSED")
        self.assertEqual(journeys.cases, lane.REQUIRED_CASES)

    def test_a_later_world_that_is_not_ready_fails_only_its_own_case(self):
        journeys = Journeys()
        self.run_lane(World(not_ready={"k"}), journeys)
        rows = self.rows()
        self.assertEqual(rows["k"]["status"], "FAILED")
        self.assertEqual([rows[c]["status"] for c in ("a", "c")], ["PASSED", "PASSED"])

    def test_a_journey_whose_exit_and_verdict_disagree_or_that_wrote_none_is_not_passed(
        self,
    ):
        answers = {"w1": (0, "failed"), "w2": (1, "passed"), "w3": (0, None)}
        self.run_lane(World(), Journeys(answers=answers))
        self.assertEqual(
            [self.rows()[c]["status"] for c in ("w1", "w2", "w3", "w4")],
            ["FAILED", "FAILED", "FAILED", "PASSED"],
        )

    def test_a_failed_teardown_fails_its_row_keeps_it_apart_from_the_case_and_stops_the_lane(
        self,
    ):
        journeys = Journeys(fails={"j"})
        self.assertEqual(self.run_lane(World(teardown_fails={"j"}), journeys), 1)
        rows = self.rows()
        self.assertEqual(rows["j"]["status"], "FAILED")
        self.assertEqual(rows["j"]["cleanup"], ["compose down exited 1"])
        self.assertEqual([rows[c]["status"] for c in ("m", "k", "a")], ["NOT-RUN"] * 3)
        self.assertNotIn("m", journeys.cases)

    def test_a_passed_journey_whose_teardown_failed_is_not_passed(self):
        self.run_lane(World(teardown_fails={"w1"}), Journeys())
        self.assertEqual(self.rows()["w1"]["status"], "FAILED")
        self.assertEqual(self.rows()["w2"]["status"], "NOT-RUN")

    def test_a_journey_that_does_not_finish_fails_its_row_and_the_lane_goes_on(self):
        self.run_lane(World(), Journeys(hangs={"w2"}))
        self.assertIn("did not finish", self.rows()["w2"]["reason"])
        self.assertEqual(self.rows()["w3"]["status"], "PASSED")


class Evidence(Base):
    def test_only_the_public_record_of_each_case_reaches_the_evidence_and_its_runtime_is_gone(
        self,
    ):
        self.run_lane(World(), Journeys())
        kept = sorted(
            str(p.relative_to(self.evidence / "cases" / "k"))
            for p in (self.evidence / "cases" / "k").rglob("*")
            if p.is_file()
        )
        self.assertEqual(kept, ["exchange/bob-join.out", "journey.json"])
        everything = "".join(
            p.read_text(encoding="utf-8")
            for p in self.evidence.rglob("*")
            if p.is_file()
        )
        for secret in ("KEY", "TOKEN", "PRIVATE"):
            self.assertNotIn(secret, everything)
        for case in lane.REQUIRED_CASES:
            self.assertFalse((self.out / "cases" / case).exists())

    def test_a_runtime_that_cannot_be_removed_is_a_cleanup_failure_that_stops_the_lane(
        self,
    ):
        original = lane.remove_runtime

        def stuck(work):
            return (
                original(work)
                if work.name != "w1"
                else [f"the case's runtime {work} still exists"]
            )

        lane.remove_runtime = stuck
        try:
            self.run_lane(World(), Journeys())
        finally:
            lane.remove_runtime = original
        self.assertEqual(self.rows()["w1"]["status"], "FAILED")
        self.assertIn("still exists", self.rows()["w1"]["cleanup"][0])
        self.assertEqual(self.rows()["w2"]["status"], "NOT-RUN")


class Removal(Base):
    def test_a_removal_that_leaves_the_runtime_in_place_is_read_back_as_a_cleanup_failure(
        self,
    ):
        work = Path(tempfile.mkdtemp()) / "case"
        (work / "private").mkdir(parents=True)
        original = lane.shutil.rmtree
        lane.shutil.rmtree = lambda path: None
        try:
            errors = lane.remove_runtime(work)
        finally:
            lane.shutil.rmtree = original
        self.assertEqual(errors, [f"the case's runtime {work} still exists"])
        self.assertEqual(lane.remove_runtime(work), [])
        self.assertFalse(work.exists())


class BuildRecord(Base):
    def test_the_images_record_and_every_build_log_reach_the_evidence_even_when_a_build_fails(
        self,
    ):
        def failing(repo, out, run, deadline=None, clock=None, environ=None):
            out.mkdir(parents=True)
            (out / "awid.build.log").write_text("argv: []\nexit: 0\n", encoding="utf-8")
            (out / "server.build.log").write_text(
                "argv: []\nexit: 1\n", encoding="utf-8"
            )
            raise lane.installed_images.BuildFailed("the server image build exited 1")

        printed = io.StringIO()
        with redirect_stdout(printed):
            code = lane.main(
                [str(self.pair_dir), str(self.out), str(self.evidence)],
                environ=self.environ,
                run=Journeys(),
                held=World(),
                build=failing,
                clock=Clock(),
            )
        self.assertEqual(code, 1)
        self.assertEqual(
            sorted(p.name for p in (self.evidence / "images").iterdir()),
            ["awid.build.log", "server.build.log"],
        )
        self.assertIn(
            "server image build",
            json.loads((self.evidence / "lane.json").read_text())["reason"],
        )

    def test_the_lane_hands_its_environment_to_the_image_builds(self):
        seen = []

        def capturing(repo, out, run, deadline=None, clock=None, environ=None):
            seen.append(environ)
            return build(repo, out, run, deadline, clock)

        with redirect_stdout(io.StringIO()):
            lane.main(
                [str(self.pair_dir), str(self.out), str(self.evidence)],
                environ=self.environ,
                run=Journeys(),
                held=World(),
                build=capturing,
                clock=Clock(),
            )
        self.assertEqual(seen, [self.environ])

    def test_an_unexpected_reader_failure_still_leaves_the_lane_s_failed_verdict(self):
        from test_installed_images import RUN_LABEL, Docker as ImageDocker

        engine = ImageDocker(raises={"cp": OSError("broken pipe")})

        def reading(repo, out, run, deadline=None, clock=None, environ=None):
            return lane.installed_images.build_all(
                repo,
                out,
                run=engine,
                environ={"AWEB_CANDIDATE_RESOURCE_LABEL": RUN_LABEL},
            )

        with redirect_stdout(io.StringIO()):
            code = lane.main(
                [str(self.pair_dir), str(self.out), str(self.evidence)],
                environ=self.environ,
                run=Journeys(),
                held=World(),
                build=reading,
                clock=Clock(),
            )
        self.assertEqual(code, 1)
        verdict = json.loads((self.evidence / "lane.json").read_text())
        self.assertEqual(verdict["verdict"], "FAILED")
        self.assertIn("person", verdict["reason"])
        self.assertEqual(
            [
                c[1]
                for c in engine.calls
                if c[:2] in (["docker", "rm"], ["docker", "ps"])
            ],
            ["rm", "ps"],
        )
        self.assertTrue(
            (self.evidence / "images" / "person-packages.owner.json").exists()
        )

    def test_the_person_package_table_and_its_reader_logs_reach_the_evidence_when_a_later_build_fails(
        self,
    ):
        reader = (
            "person-packages.owner.json",
            "person-packages.tsv",
            "person-packages.create.log",
            "person-packages.cp.log",
            "person-packages.rm.log",
            "person-packages.absence.log",
        )

        def failing(repo, out, run, deadline=None, clock=None, environ=None):
            out.mkdir(parents=True)
            for name in reader:
                (out / name).write_text(name, encoding="utf-8")
            (out / "operator.build.log").write_text("exit: 1\n", encoding="utf-8")
            raise lane.installed_images.BuildFailed("the operator image build exited 1")

        with redirect_stdout(io.StringIO()):
            code = lane.main(
                [str(self.pair_dir), str(self.out), str(self.evidence)],
                environ=self.environ,
                run=Journeys(),
                held=World(),
                build=failing,
                clock=Clock(),
            )
        self.assertEqual(code, 1)
        self.assertEqual(
            sorted(p.name for p in (self.evidence / "images").iterdir()),
            sorted([*reader, "operator.build.log"]),
        )


class Deadline(Base):
    def test_cases_start_only_with_room_left_and_each_journey_gets_no_more_than_what_is_left(
        self,
    ):
        journeys = Journeys()
        self.run_lane(World(), journeys, clock=Clock(step=1000))
        rows = self.rows()
        self.assertIn("deadline", rows["a"]["reason"])
        self.assertEqual(rows["a"]["status"], "NOT-RUN")
        self.assertTrue(
            all(timeout <= lane.JOURNEY_TIMEOUT for timeout in journeys.timeouts)
        )
        self.assertTrue(
            all(timeout <= lane.LANE_DEADLINE for timeout in journeys.timeouts)
        )


class Crossed(Base):
    """The driver through installed_world's real held and down, with a scripted Docker."""

    def world(self, docker):
        return functools.partial(installed_world.held, run=docker, clock=WorldClock())

    def test_a_healthy_world_passes_and_is_removed(self):
        self.run_lane(self.world(Docker()), Journeys())
        self.assertEqual(self.rows()["w1"]["status"], "PASSED")
        self.assertEqual(self.rows()["w1"]["cleanup"], [])
        self.assertFalse((self.out / "cases" / "w1").exists())

    def test_a_failed_down_with_an_unwritable_receipt_is_not_clean_for_passed_and_failed_journeys(
        self,
    ):
        for fails in (set(), {"w1"}):
            self.setUp()

            class Receiptless(Journeys):
                def __call__(self, argv, **kwargs):
                    answer = super().__call__(argv, **kwargs)
                    (Path(argv[2]) / "teardown.json").mkdir()
                    return answer

            self.run_lane(
                self.world(Docker(fail={"down": 1})), Receiptless(fails=fails)
            )
            rows = self.rows()
            self.assertEqual(rows["w1"]["status"], "FAILED")
            self.assertTrue(any("receipt" in error for error in rows["w1"]["cleanup"]))
            self.assertTrue(
                any("compose down" in error for error in rows["w1"]["cleanup"])
            )
            self.assertEqual(rows["w2"]["status"], "NOT-RUN")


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
                build=build,
            )
        self.assertEqual(code, 1)
        self.assertEqual(
            printed.getvalue(),
            "installed-journeys FAILED: build-receipt.json does not match its pin\n",
        )
        record = json.loads((evidence / "lane.json").read_text())
        self.assertEqual(record["verdict"], "FAILED")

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

    def test_a_refused_pair_builds_and_runs_nothing(self):
        built = []
        with self.assertRaises(lane.PairRefused):
            lane.lane(
                self.directory,
                REPO,
                Path(tempfile.mkdtemp()) / "lane",
                Path(tempfile.mkdtemp()) / "evidence",
                run=Journeys(),
                held=World(),
                build=lambda *a, **k: built.append(1),
                clock=Clock(),
                environ={**self.environ, "AWEB_GATE_PAIR_RECEIPT_SHA256": "0" * 64},
            )
        self.assertEqual(built, [])


if __name__ == "__main__":
    unittest.main()


class CompletionBound(Base):
    """One absolute completion bound carries through world startup and the journey: the journey gets only what
    is left after startup, and a success after the bound is not a pass. Crossed through the world's real held with
    a scripted Docker, both on one virtual clock."""

    def run_one(self, startup, journey_seconds, deadline=601, reserve=0):
        clock = WorldClock()
        docker = Docker(clock=clock, probe_seconds=startup)
        timeouts = []

        def journey(argv, **kwargs):
            timeouts.append(kwargs["timeout"])
            clock.now += journey_seconds
            (Path(argv[2]) / "journey.json").write_text(
                json.dumps({"result": "passed"}), encoding="utf-8"
            )
            return subprocess.CompletedProcess(argv, 0, "", "")

        saved = (
            lane.REQUIRED_CASES,
            lane.LANE_DEADLINE,
            lane.CASE_MINIMUM,
            lane.TEARDOWN_RESERVE,
        )
        (
            lane.REQUIRED_CASES,
            lane.LANE_DEADLINE,
            lane.CASE_MINIMUM,
            lane.TEARDOWN_RESERVE,
        ) = ["w1"], deadline, 1, reserve
        try:
            with redirect_stdout(io.StringIO()):
                code = lane.lane(
                    self.pair_dir,
                    REPO,
                    self.out,
                    self.evidence,
                    run=journey,
                    held=functools.partial(
                        installed_world.held, run=docker, clock=clock
                    ),
                    build=build,
                    clock=clock,
                    environ=self.environ,
                )
        finally:
            (
                lane.REQUIRED_CASES,
                lane.LANE_DEADLINE,
                lane.CASE_MINIMUM,
                lane.TEARDOWN_RESERVE,
            ) = saved
        return code, timeouts, self.rows()["w1"]

    def test_a_slow_start_leaves_the_journey_only_what_is_left_and_a_late_success_fails(
        self,
    ):
        code, timeouts, row = self.run_one(startup=120, journey_seconds=500)
        self.assertEqual(timeouts, [481])
        self.assertEqual(code, 1)
        self.assertEqual(row["status"], "FAILED")
        self.assertIn("completion bound", row["reason"])

    def test_the_teardown_reserve_is_held_back_from_the_journey(self):
        code, timeouts, row = self.run_one(
            startup=0, journey_seconds=450, deadline=601, reserve=200
        )
        self.assertEqual(timeouts, [401])
        self.assertEqual(row["status"], "FAILED")

    def test_a_timely_journey_passes(self):
        code, timeouts, row = self.run_one(startup=0, journey_seconds=500)
        self.assertEqual(timeouts, [601])
        self.assertEqual((code, row["status"]), (0, "PASSED"))

    def test_a_world_that_starts_after_the_bound_runs_no_journey(self):
        # startup within the world's own readiness limit, but past the lane's bound
        code, timeouts, row = self.run_one(startup=110, journey_seconds=1, deadline=100)
        self.assertEqual(timeouts, [])
        self.assertEqual(row["status"], "FAILED")


class FixedClock:
    def __init__(self, now):
        self.now = now

    def monotonic(self):
        return self.now


class ServiceLogKeeping(unittest.TestCase):
    """A failed case's service-log read: bounded by the lane's time left, optional, never the case's verdict."""

    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.asked = []

    def keep(self, left, logs=None):
        def answer(work, world, timeout):
            self.asked.append(timeout)
            return "server POST /v1/connect 503\n"

        lane.keep_service_logs(
            self.work, {}, logs or answer, FixedClock(1000.0), 1000.0 + left
        )
        path = self.work / "service-logs.txt"
        return path.read_text() if path.exists() else None

    def test_the_read_gets_the_lanes_time_left_up_to_its_own_bound(self):
        self.assertEqual(self.keep(30.0), "server POST /v1/connect 503\n")
        self.keep(5000.0)
        self.assertEqual(self.asked, [30.0, lane.LOG_READ_BOUND])

    def test_with_the_bound_spent_nothing_is_read_and_a_sentence_says_so(self):
        self.assertEqual(
            self.keep(0.25),
            "(the services' logs were not read: the lane's completion bound is spent)\n",
        )
        self.assertEqual(self.asked, [])

    def test_a_read_that_raises_leaves_a_sentence_not_an_error(self):
        def broken(work, world, timeout):
            raise PermissionError("docker.sock")

        self.assertEqual(
            self.keep(30.0, broken),
            "(the services' logs were not read: PermissionError)\n",
        )

    def test_nothing_read_keeps_no_file(self):
        self.assertIsNone(self.keep(30.0, lambda work, world, timeout: ""))


class TimedOutBuildEvidence(Base):
    def test_a_timed_out_build_leaves_a_failed_lane_with_its_partial_output_in_the_evidence(
        self,
    ):
        from test_installed_images import Docker as Builder

        builder = Builder()

        def run(argv, **kwargs):
            if argv[:2] == ["docker", "build"] and "server/Dockerfile" in " ".join(
                argv
            ):
                raise subprocess.TimeoutExpired(
                    argv, kwargs["timeout"], output="partial out", stderr="partial err"
                )
            return builder(argv, **kwargs)

        printed = io.StringIO()
        with redirect_stdout(printed):
            code = lane.main(
                [str(self.pair_dir), str(self.out), str(self.evidence)],
                environ=self.environ,
                run=run,
                held=World(),
                clock=Clock(),
            )
        self.assertEqual(code, 1)
        record = json.loads((self.evidence / "lane.json").read_text())
        self.assertEqual(record["verdict"], "FAILED")
        self.assertIn("completion is unknown", record["reason"])
        log = (self.evidence / "images" / "server.build.log").read_text()
        self.assertIn("partial out", log)
        self.assertIn("completion: unknown", log)
        self.assertTrue((self.evidence / "images" / "awid.build.log").exists())
        self.assertIn(
            "installed-journeys FAILED: the server image build gave no answer",
            printed.getvalue(),
        )


class SlowDocker(Docker):
    """A scripted Docker on a virtual clock whose teardown calls each take CLEANUP seconds, and whose compose up
    can time out."""

    def __init__(self, clock, cleanup=0, up_times_out=False, **kwargs):
        super().__init__(clock=clock, **kwargs)
        self.cleanup, self.up_times_out = cleanup, up_times_out

    def __call__(self, argv, timeout=None, **kwargs):
        text = " ".join(argv)
        if (
            self.up_times_out
            and argv[:2] == ["docker", "compose"]
            and " up " in f" {text} "
        ):
            self.calls.append(list(argv))
            raise subprocess.TimeoutExpired(argv, timeout, output="partial", stderr="")
        teardown = (
            " down " in f" {text} "
            or argv[1:3] in (["ps", "-aq"], ["rm", "-f"], ["ps", "-a"])
            or (
                argv[1:3] in (["volume", "ls"], ["network", "ls"])
                and "--filter" in argv
            )
        )
        if teardown:
            self.clock.now += self.cleanup
        return super().__call__(argv, timeout=timeout, **kwargs)


class CleanupBound(Base):
    """The lane's deadline holds through the world's whole teardown and runtime removal."""

    def run_one(self, docker, clock, deadline, reserve=None, journey_seconds=0):
        def journey(argv, **kwargs):
            clock.now += journey_seconds
            (Path(argv[2]) / "journey.json").write_text(
                json.dumps({"result": "passed"}), encoding="utf-8"
            )
            return subprocess.CompletedProcess(argv, 0, "", "")

        saved = (
            lane.REQUIRED_CASES,
            lane.LANE_DEADLINE,
            lane.CASE_MINIMUM,
            lane.TEARDOWN_RESERVE,
        )
        lane.REQUIRED_CASES, lane.LANE_DEADLINE, lane.CASE_MINIMUM = ["w1"], deadline, 1
        if reserve is not None:
            lane.TEARDOWN_RESERVE = reserve
        try:
            with redirect_stdout(io.StringIO()):
                code = lane.lane(
                    self.pair_dir,
                    REPO,
                    self.out,
                    self.evidence,
                    run=journey,
                    held=functools.partial(
                        installed_world.held, run=docker, clock=clock
                    ),
                    build=build,
                    clock=clock,
                    environ=self.environ,
                )
        finally:
            (
                lane.REQUIRED_CASES,
                lane.LANE_DEADLINE,
                lane.CASE_MINIMUM,
                lane.TEARDOWN_RESERVE,
            ) = saved
        return code, self.rows()["w1"]

    def test_the_reserve_covers_every_teardown_call_at_its_bound(self):
        self.assertGreater(
            lane.TEARDOWN_RESERVE,
            installed_world.TEARDOWN_CALLS * installed_world.COMMAND_TIMEOUT,
        )

    def test_a_slow_teardown_within_the_reserve_still_passes(self):
        clock = WorldClock()
        docker = SlowDocker(clock, cleanup=299, owned=["cli"])
        code, row = self.run_one(
            docker, clock, deadline=lane.TEARDOWN_RESERVE + 300, journey_seconds=250
        )
        self.assertEqual((code, row["status"]), (0, "PASSED"))

    def test_a_teardown_that_ends_after_the_deadline_is_not_a_pass_and_every_cleanup_call_still_runs(
        self,
    ):
        clock = WorldClock()
        docker = SlowDocker(clock, cleanup=299, owned=["cli"])
        code, row = self.run_one(
            docker, clock, deadline=3000, reserve=1800, journey_seconds=1100
        )
        self.assertEqual(code, 1)
        self.assertEqual(row["status"], "FAILED")
        self.assertIn("deadline", row["reason"])
        teardown = [
            c
            for c in docker.calls
            if " down " in f" {' '.join(c)} "
            or c[1:3] in (["ps", "-aq"], ["rm", "-f"], ["ps", "-a"])
            or (c[1:3] in (["volume", "ls"], ["network", "ls"]) and "--filter" in c)
        ]
        self.assertEqual(len(teardown), installed_world.TEARDOWN_CALLS)
        self.assertFalse((self.out / "cases" / "w1").exists())

    def test_a_world_whose_start_times_out_is_a_failed_row_with_its_cleanup(self):
        clock = WorldClock()
        docker = SlowDocker(clock, up_times_out=True)
        code, row = self.run_one(docker, clock, deadline=lane.TEARDOWN_RESERVE + 3600)
        self.assertEqual(code, 1)
        self.assertEqual(row["status"], "FAILED")
        self.assertIn("did not start", row["reason"])
        self.assertIn("completion is unknown", row["reason"])
        self.assertTrue((self.evidence / "lane.json").exists())
        self.assertFalse((self.out / "cases" / "w1").exists())


class PairSource(Base):
    """The whole lane judges a pair built from the candidate's own source; one selected case may take another."""

    def run_main(self):
        self.built, self.journeys = [], Journeys()
        with redirect_stdout(io.StringIO()):
            code = lane.main(
                [str(self.pair_dir), str(self.out), str(self.evidence)],
                environ=self.environ,
                run=self.journeys,
                held=World(),
                build=lambda *a, **k: self.built.append(1) or BUILT,
                clock=Clock(),
            )
        return code, json.loads((self.evidence / "lane.json").read_text())

    def test_a_pair_from_source_this_checkout_lacks_is_refused_before_any_build(self):
        self.environ = pair(self.pair_dir, "0" * 40)
        code, record = self.run_main()
        self.assertEqual((code, self.built, self.journeys.cases), (1, [], []))
        self.assertEqual(record["verdict"], "FAILED")
        self.assertIn("0" * 40, record["reason"])

    def test_one_selected_case_takes_a_pair_from_other_source(self):
        self.environ = pair(self.pair_dir, "0" * 40)
        self.environ["AWEB_GATE_INSTALLED_CASE"] = "k"
        code, record = self.run_main()
        self.assertEqual((code, self.journeys.cases), (0, ["k"]))
        self.assertEqual(record["verdict"], "SELECTED-PASSED")


class SelectedCase(Base):
    """AWEB_GATE_INSTALLED_CASE runs one case alone: its row decides the exit, the others are NOT-SELECTED, and
    nothing it leaves reads as the lane passing."""

    def run_selected(self, case, world=None, journeys=None):
        self.environ["AWEB_GATE_INSTALLED_CASE"] = case
        self.journeys = journeys or Journeys()
        self.built = []
        printed = io.StringIO()
        with redirect_stdout(printed):
            code = lane.main(
                [str(self.pair_dir), str(self.out), str(self.evidence)],
                environ=self.environ,
                run=self.journeys,
                held=world or World(),
                build=lambda *a, **k: self.built.append(1) or BUILT,
                clock=Clock(),
            )
        self.record = json.loads((self.evidence / "lane.json").read_text())
        return code, printed.getvalue()

    def test_only_the_selected_case_runs_and_its_pass_is_not_the_lanes(self):
        code, printed = self.run_selected("k")
        self.assertEqual(code, 0)
        self.assertEqual(self.journeys.cases, ["k"])
        rows = self.rows()
        self.assertEqual(list(rows), lane.REQUIRED_CASES)
        self.assertEqual(rows["k"]["status"], "PASSED")
        for case in lane.REQUIRED_CASES:
            if case != "k":
                self.assertEqual(rows[case]["status"], "NOT-SELECTED", case)
        self.assertEqual(self.record["verdict"], "SELECTED-PASSED")
        self.assertEqual(self.record["selected"], "k")
        self.assertEqual(self.record["rows"], list(rows.values()))
        self.assertNotIn("installed-journeys PASSED", printed)
        self.assertIn("case k alone", printed)

    def test_the_selected_cases_failure_is_the_exit(self):
        code, _ = self.run_selected("k", journeys=Journeys(fails={"k"}))
        self.assertEqual(code, 1)
        self.assertEqual(self.rows()["k"]["status"], "FAILED")
        self.assertEqual(self.record["verdict"], "FAILED")
        self.assertEqual(self.record["selected"], "k")

    def test_a_teardown_failure_of_the_selected_case_is_not_a_pass(self):
        code, _ = self.run_selected("k", world=World(teardown_fails={"k"}))
        self.assertEqual(code, 1)
        self.assertEqual(self.record["verdict"], "FAILED")
        self.assertEqual(self.rows()["c"]["status"], "NOT-SELECTED")

    def test_an_unknown_or_empty_case_is_refused_before_any_build(self):
        for case in ("", "z", "k c", "K"):
            with self.subTest(case=case):
                code, _ = self.run_selected(case)
                self.assertEqual(code, 1)
                self.assertEqual((self.built, self.journeys.cases), ([], []))
                self.assertEqual(self.record["verdict"], "FAILED")
                self.assertIn("AWEB_GATE_INSTALLED_CASE", self.record["reason"])

    def test_without_a_selection_the_record_names_none(self):
        self.assertEqual(self.run_lane(World(), Journeys()), 0)
        record = json.loads((self.evidence / "lane.json").read_text())
        self.assertNotIn("selected", record)
        self.assertEqual(record["verdict"], "PASSED")
