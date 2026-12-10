"""Controls for the attended customer-stack run's own verdict: a hold no one
releases ends as not attended, a release credits only rows whose readback
names the run's own identities, pair and seat, a stage that fails is the
run's first failure, and the pinned pair is taken only at the bundle and
source the run names."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_user_paths_gate import ROOT, load

SOURCE = subprocess.run(
    ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
    capture_output=True,
    text=True,
    check=True,
).stdout.strip()
BUNDLE = "sha256-" + "b" * 64


def pair_fixture(directory, **receipt):
    """A build receipt with an archive and installer whose bytes it names."""
    pair = Path(directory) / "pair"
    pair.mkdir()
    files = {"aweb.tar.gz": b"archive bytes", "aweb-release-pair": b"installer bytes"}
    for name, data in files.items():
        (pair / name).write_bytes(data)
    (pair / "build-receipt.json").write_text(
        json.dumps(
            dict(
                dict(
                    version="0.0.0-dev.run",
                    framework=dict(bundle_sha256=BUNDLE, source_revision=SOURCE),
                    executable_sha256="e" * 64,
                    archive="aweb.tar.gz",
                    archive_sha256=hashlib.sha256(files["aweb.tar.gz"]).hexdigest(),
                    installer="aweb-release-pair",
                    installer_sha256=hashlib.sha256(
                        files["aweb-release-pair"]
                    ).hexdigest(),
                ),
                **receipt,
            )
        )
    )
    return pair


def load_stage(directory, **receipt):
    """The attended entry as a run imports it, over its own evidence and a
    pair fixture."""
    env = dict(
        USER_PATHS_EVIDENCE=str(Path(directory) / "evidence"),
        AWEB_DOCKER_BIND_ROOT=directory,
        USER_PATHS_ATTENDED_IMAGE="aweb-user-paths-attended:control",
        USER_PATHS_ATTENDED_PAIR=str(pair_fixture(directory, **receipt)),
        USER_PATHS_ATTENDED_PAIR_BUNDLE=BUNDLE,
        USER_PATHS_ATTENDED_PAIR_SOURCE=SOURCE,
    )
    with mock.patch.dict(os.environ, env):
        sys.modules.pop("user_paths_stack", None)
        try:
            return load("user_paths_attended_stack")
        finally:
            sys.modules.pop("user_paths_stack", None)


def own_run():
    """This run's keeps, its readback and its seat stages' answers, as the
    container scripts write them."""
    keeps = dict(
        person="did:aw:run",
        machine="did:aw:run-machine",
        certificate_id="cert-run",
        team_id="crew:run.test",
    )
    readback = dict(
        server_person=dict(
            did_aw="did:aw:run", certificate_id="cert-run", verified_human="true"
        ),
        preflight_machine=dict(id="did:aw:run-machine", immediate_parent="did:aw:run"),
        preflight_membership=dict(
            team_id="crew:run.test", certificate_id="cert-run", verified="true"
        ),
        preflight_team=dict(id="crew:run.test", verified="true"),
    )
    stages = dict(
        install=dict(
            ok=True,
            answer=dict(
                aweb_sha256="e" * 64, bundle_sha256=BUNDLE, source_revision=SOURCE
            ),
        ),
        workspace=dict(ok=True, answer={}),
        counterpart=dict(ok=True, answer={}),
        spawn=dict(
            ok=True,
            answer=dict(
                seat_did="did:key:seat",
                files={
                    "09-result.json": dict(status="connected", team_id="crew:run.test"),
                },
                launch=dict(
                    hooks=dict(
                        env=dict(AWEB_DELIVERY="channel"),
                        launch=dict(
                            claude="--plugin-dir /p --dangerously-load-development-channels plugin:aweb-channel-standing@inline"
                        ),
                    )
                ),
            ),
        ),
        exchange=dict(
            ok=True,
            answer=dict(
                who=dict(human_id="did:aw:run", identity_valid=True),
                sent=dict(message_id="m1", conversation_id="c1"),
                received=dict(
                    from_did="did:key:seat",
                    verification_status="verified",
                    sender_membership=dict(team_id="crew:run.test", state="active"),
                ),
                verified=dict(
                    id="did:key:seat",
                    outcome="nearest_human",
                    human_id="did:aw:run",
                    identity_valid=True,
                    kind="human",
                ),
                reply=dict(message_id="m2", conversation_id="c1"),
            ),
        ),
    )
    return keeps, readback, stages


class AttendedStage(unittest.TestCase):
    def stage(self, directory, **receipt):
        return load_stage(directory, **receipt)

    def concluded(self, stage, keeps, readback, stages, failure=None):
        seat, keeps = stage.seat_readback(stages, keeps)
        return stage.conclude(
            "released",
            keeps=keeps,
            readback={**readback, **seat},
            failure=failure,
        )


class AttendedStageVerdict(AttendedStage):
    def test_a_hold_no_one_releases_ends_not_attended(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            stage.begin()
            started = time.monotonic()
            outcome = stage.hold(timeout=1, poll=0.1)
            self.assertLess(time.monotonic() - started, 5)
            self.assertEqual(outcome, "not attended")
            verdict = stage.conclude(outcome, keeps={}, readback={})
            self.assertEqual(verdict["status"], "NOT ATTENDED")
            self.assertEqual(verdict["credited"], [])
            summary = (stage.stack.EVIDENCE / "attended/summary.txt").read_text()
            self.assertTrue(summary.startswith("user-paths-attended NOT ATTENDED"))

    def test_a_run_that_never_reached_its_hold_fails_rather_than_unattended(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            stage.begin()
            verdict = stage.conclude("not concluded", keeps={}, readback={})
            self.assertEqual(verdict["status"], "FAILED")
            self.assertEqual(verdict["credited"], [])

    def test_a_release_credits_only_rows_the_run_itself_produced(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            stage.begin()
            stage.RELEASE.write_text("released by the run owner\n")
            self.assertEqual(stage.hold(timeout=5, poll=0.1), "released")
            # Released, but no person step and no seat stage ran.
            nothing = self.concluded(stage, {}, {}, {})
            self.assertEqual(nothing["credited"], [])
            self.assertEqual(nothing["status"], "FAILED")
            keeps, readback, stages = own_run()
            credited = self.concluded(stage, keeps, readback, stages)
            self.assertEqual(len(credited["credited"]), len(stage.ROWS))
            self.assertEqual(credited["status"], "PASSED")
            # The same answers naming identities this run did not produce.
            foreign = json.loads(
                json.dumps(dict(readback=readback, stages=stages))
                .replace("did:aw:run-machine", "did:aw:other-machine")
                .replace("did:aw:run", "did:aw:other")
                .replace("cert-run", "cert-other")
                .replace("crew:run.test", "crew:other.test")
                .replace("did:key:seat", "did:key:other")
                .replace('"c1"', '"c-other"')
                .replace("e" * 64, "f" * 64)
            )
            mismatched = self.concluded(
                stage, keeps, foreign["readback"], foreign["stages"]
            )
            # Every row naming the person, the machine, a team or the pair's
            # executable is refused. Two rows compare values within the seat
            # stages' own answers, so they hold within any one consistent
            # set: the signature row (the mail's sender is the seat the spawn
            # recorded) and the reply row (the reply's conversation is the
            # one the same send kept).
            signature = stage.ROWS[6][0]
            self.assertIn("signature verified", signature)
            self.assertEqual(mismatched["credited"], [signature, stage.ROWS[-1][0]])
            self.assertEqual(mismatched["status"], "FAILED")
            recorded = json.loads(
                (stage.stack.EVIDENCE / "attended/verdict.json").read_text()
            )
            self.assertEqual(recorded, mismatched)

    def test_each_seat_row_is_credited_only_on_its_own_facts(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            stage.begin()

            def received(answers):
                return answers["exchange"]["answer"]["received"]

            def verified(answers):
                return answers["exchange"]["answer"]["verified"]

            changes = {
                "pair": lambda a: a["install"]["answer"].update(aweb_sha256="f" * 64),
                "seat start": lambda a: a["spawn"]["answer"]["files"][
                    "09-result.json"
                ].update(status="refused"),
                "channel not loaded": lambda a: a["spawn"]["answer"]["launch"]["hooks"][
                    "launch"
                ].update(claude="--plugin-dir /p"),
                "another delivery": lambda a: a["spawn"]["answer"]["launch"]["hooks"][
                    "env"
                ].update(AWEB_DELIVERY="session"),
                "who": lambda a: a["exchange"]["answer"]["who"].update(
                    human_id="did:aw:other"
                ),
                "signature": lambda a: received(a).update(
                    verification_status="unverified"
                ),
                "membership": lambda a: received(a)["sender_membership"].update(
                    state="inactive"
                ),
                "person: unknown": lambda a: verified(a).update(outcome="unknown"),
                "person: another human": lambda a: verified(a).update(
                    human_id="did:aw:other"
                ),
                "person: invalid identity": lambda a: verified(a).update(
                    identity_valid=False
                ),
                "person: another sender": lambda a: verified(a).update(
                    id="did:key:other"
                ),
                "reply": lambda a: a["exchange"]["answer"]["reply"].update(
                    conversation_id="c-other"
                ),
            }
            refused = {}
            for label, change in changes.items():
                with self.subTest(label):
                    keeps, readback, stages = own_run()
                    change(stages)
                    verdict = self.concluded(stage, keeps, readback, stages)
                    self.assertEqual(len(verdict["credited"]), len(stage.ROWS) - 1)
                    self.assertEqual(verdict["status"], "FAILED")
                    refused[label] = [
                        name
                        for name, _checks in stage.ROWS
                        if name not in verdict["credited"]
                    ]
            # The signature, the team membership and the nearest responsible
            # human are distinct rows.
            rows = {
                label: refused[label][0]
                for label in ("signature", "membership", "person: unknown")
            }
            self.assertEqual(len(set(rows.values())), 3, rows)
            for label in (
                "person: another human",
                "person: invalid identity",
                "person: another sender",
            ):
                self.assertEqual(refused[label][0], rows["person: unknown"])

    def test_a_stage_that_failed_is_the_first_failure_and_fails_the_run(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            stage.begin()
            keeps, readback, stages = own_run()
            failed = dict(
                command="oats spawn --no-launch", exit=1, stdout="", stderr="no"
            )
            stages["spawn"] = dict(ok=False, failed=failed)
            del stages["exchange"]
            verdict = self.concluded(
                stage, keeps, readback, stages, failure=dict(stage="spawn", **failed)
            )
            self.assertEqual(verdict["status"], "FAILED")
            self.assertEqual(verdict["first_failure"]["stage"], "spawn")
            self.assertEqual(
                verdict["first_failure"]["command"], "oats spawn --no-launch"
            )
            summary = (stage.stack.EVIDENCE / "attended/summary.txt").read_text()
            self.assertIn(
                "first failure: spawn (oats spawn --no-launch, exit 1)", summary
            )


class AttendedPair(AttendedStage):
    def test_the_pair_is_taken_at_the_bundle_and_source_the_run_names(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            self.assertEqual(stage.pair_receipt()["version"], "0.0.0-dev.run")
            self.assertEqual(
                stage.installed_aweb(), "/work/pair-installed/0.0.0-dev.run/aweb"
            )
        for label, receipt in (
            (
                "another bundle",
                dict(
                    framework=dict(
                        bundle_sha256="sha256-" + "c" * 64, source_revision=SOURCE
                    )
                ),
            ),
            (
                "another source",
                dict(framework=dict(bundle_sha256=BUNDLE, source_revision="0" * 40)),
            ),
            ("other archive bytes", dict(archive_sha256="0" * 64)),
            ("other installer bytes", dict(installer_sha256="0" * 64)),
        ):
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                stage = self.stage(directory, **receipt)
                with self.assertRaises(RuntimeError):
                    stage.pair_receipt()

    def test_the_package_is_the_source_revisions_own_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            # Git's own trace of every command the package's preparation runs.
            trace = Path(directory) / "git-trace.txt"
            with mock.patch.dict(os.environ, GIT_TRACE=str(trace)):
                package = stage.prepare_pair()
            # No Git process outlives the preparation: a detached maintenance
            # run would still be writing the package repository while the
            # run's cleanup removes it.
            self.assertIn("commit", trace.read_text())
            self.assertNotIn("maintenance run", trace.read_text())
            source_tree = subprocess.run(
                [
                    "git",
                    "-C",
                    str(ROOT),
                    "rev-parse",
                    f"{SOURCE}:framework/oats-package",
                ],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(package["tree"], source_tree)
            for name in ("build-receipt.json", "aweb.tar.gz", "aweb-release-pair"):
                self.assertTrue((stage.stack.WORK / "pair" / name).is_file())

    def test_the_workspace_maps_the_customers_team_and_composes_the_package(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            stage.begin()
            (stage.stack.WORK / "attended-world.json").write_text(
                json.dumps(dict(inputs=dict(team_id="crew:run.test")))
            )
            stage.write_workspace(dict(commit="1" * 40))
            host = stage.stack.WORK / "oats/host"
            workspace = (host / "oats-workspace.yaml").read_text()
            self.assertIn('crew: { team: "crew:run.test"', workspace)
            self.assertIn("defaultTeam: crew", workspace)
            self.assertIn(
                "oats.framework: git:file:///work/oats/package@" + "1" * 40, workspace
            )
            self.assertIn(
                "aweb.messaging: { from: package }",
                (host / "souls/seat/soul.yaml").read_text(),
            )
            status = subprocess.run(
                ["git", "-C", str(host), "status", "--porcelain"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertEqual(status, "")


class AttendedMain(AttendedStage):
    def run_main(self, stage, cleanup_errors, fail=None, hold="released"):
        """The entry's main over this run's own answers, with the stack's
        infrastructure (images, compose, git) answered in place. fail maps a
        phase run in the client to how it fails: "report" (its stage answer
        says it failed, and its process exits 1), "green" (its answer says
        ok, written before its process exits 137), "exit" (its process exits
        23 with no answer) or "timeout". -> (the raised failure, the phases
        run in the client)."""
        keeps, readback, stages = own_run()
        fail = fail or {}
        ran = []

        def in_client(name, *argv, timeout):
            ran.append(name)
            work = stage.stack.WORK
            (work / "attended").mkdir(parents=True, exist_ok=True)
            how = fail.get(name)
            command = ["docker", "compose", "exec", "-T", "cli", *argv]
            if how == "exit":
                raise subprocess.CalledProcessError(23, command, "out", "refused")
            if how == "timeout":
                raise subprocess.TimeoutExpired(command, timeout, b"partial", b"")
            if name == "world":
                (work / "attended-world.json").write_text(
                    json.dumps(dict(inputs=dict(team_id="crew:run.test")))
                )
            elif name == "readback":
                (work / "attended/readback.json").write_text(
                    json.dumps(dict(keeps=keeps, readback=readback))
                )
            elif name in stages:
                answer = stages[name]
                if how == "report":
                    answer = dict(ok=False, failed=dict(command="oats spawn", exit=1))
                (work / f"attended/{name}.json").write_text(json.dumps(answer))
                if how == "report":
                    raise subprocess.CalledProcessError(1, command, "", "")
                if how == "green":
                    raise subprocess.CalledProcessError(137, command, "", "killed")
            return ""

        def owned_cleanup(evidence):
            for _description, action in evidence:
                action()
            return list(cleanup_errors)

        with (
            mock.patch.object(stage.stack, "admit_local_images"),
            mock.patch.object(stage.stack, "prepare_container_inputs"),
            mock.patch.object(stage.stack, "start_stack"),
            mock.patch.object(stage.stack, "configuration", return_value={}),
            mock.patch.object(stage.stack, "owned_cleanup", owned_cleanup),
            mock.patch.object(stage, "in_client", in_client),
            mock.patch.object(stage, "prepare_inputs"),
            mock.patch.object(stage, "hold", return_value=hold),
            mock.patch("sys.stdout"),
        ):
            stage.stack.WORK.mkdir(parents=True, exist_ok=True)
            try:
                stage.main()
            except (AssertionError, RuntimeError) as failed:
                return failed, ran
        return None, ran

    def verdict(self, stage):
        return json.loads((stage.stack.EVIDENCE / "attended/verdict.json").read_text())

    EVERY_PHASE = [
        "install",
        "world",
        "workspace",
        "counterpart",
        "readback",
        "spawn",
        "exchange",
    ]

    def test_main_passes_a_released_run_whose_cleanup_is_clean(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            failed, ran = self.run_main(stage, cleanup_errors=[])
            self.assertIsNone(failed)
            self.assertEqual(ran, self.EVERY_PHASE)
            verdict = self.verdict(stage)
            self.assertEqual(verdict["status"], "PASSED")
            self.assertNotIn("first_failure", verdict)

    def test_a_hold_no_one_releases_is_not_attended_with_no_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            failed, ran = self.run_main(stage, cleanup_errors=[], hold="not attended")
            self.assertIsNotNone(failed)
            self.assertEqual(ran, ["install", "world", "workspace", "counterpart"])
            verdict = self.verdict(stage)
            self.assertEqual(verdict["status"], "NOT ATTENDED")
            self.assertNotIn("first_failure", verdict)

    def test_a_failed_seat_stage_ends_the_run_there_and_fails_it(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            failed, ran = self.run_main(
                stage, cleanup_errors=[], fail=dict(spawn="report")
            )
            self.assertIsNotNone(failed)
            self.assertEqual(ran, self.EVERY_PHASE[:-1])
            verdict = self.verdict(stage)
            self.assertEqual(verdict["status"], "FAILED")
            self.assertEqual(
                (
                    verdict["first_failure"]["stage"],
                    verdict["first_failure"]["command"],
                ),
                ("spawn", "oats spawn"),
            )

    def test_a_failed_install_runs_nothing_after_it(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            failed, ran = self.run_main(
                stage, cleanup_errors=[], fail=dict(install="report")
            )
            self.assertIsNotNone(failed)
            self.assertEqual(ran, ["install"])
            verdict = self.verdict(stage)
            self.assertEqual(verdict["first_failure"]["stage"], "install")
            self.assertEqual(verdict["credited"], [])

    def test_a_stage_whose_process_failed_fails_though_its_answer_says_ok(self):
        # Each stage with the row its answer would credit.
        for name, row in (("install", 3), ("spawn", 4)):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                stage = self.stage(directory)
                failed, ran = self.run_main(
                    stage, cleanup_errors=[], fail={name: "green"}
                )
                self.assertIsNotNone(failed)
                self.assertEqual(ran[-1], name)
                verdict = self.verdict(stage)
                self.assertEqual(verdict["status"], "FAILED")
                failure = verdict["first_failure"]
                self.assertEqual(
                    (failure["stage"], failure["outcome"], failure["exit"]),
                    (name, "exited", 137),
                )
                self.assertEqual(failure["stderr"], "killed")
                self.assertIn("user_paths_attended_seat.py", failure["command"])
                # The answer the stage wrote is kept as it was, and credits
                # nothing.
                kept = json.loads(
                    (stage.stack.WORK / f"attended/{name}.json").read_text()
                )
                self.assertTrue(kept["ok"])
                self.assertNotIn(stage.ROWS[row][0], verdict["credited"])

    def test_a_failed_world_or_readback_is_the_first_failure_and_ends_the_run(self):
        for name, how in (
            ("world", "exit"),
            ("world", "timeout"),
            ("readback", "exit"),
            ("readback", "timeout"),
        ):
            with (
                self.subTest(f"{name} {how}"),
                tempfile.TemporaryDirectory() as directory,
            ):
                stage = self.stage(directory)
                failed, ran = self.run_main(stage, cleanup_errors=[], fail={name: how})
                self.assertIsNotNone(failed)
                self.assertEqual(
                    ran, self.EVERY_PHASE[: self.EVERY_PHASE.index(name) + 1]
                )
                verdict = self.verdict(stage)
                self.assertEqual(verdict["status"], "FAILED")
                failure = verdict["first_failure"]
                self.assertEqual(failure["stage"], name)
                self.assertIn(f"user_paths_attended_{name}.py", failure["command"])
                if how == "exit":
                    self.assertEqual(
                        (failure["outcome"], failure["exit"], failure["stderr"]),
                        ("exited", 23, "refused"),
                    )
                else:
                    self.assertEqual(
                        (failure["outcome"], failure["exit"], failure["stdout"]),
                        ("timeout", None, "partial"),
                    )

    def test_a_cleanup_failure_fails_the_run_and_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            failed, _ran = self.run_main(stage, cleanup_errors=["compose down: failed"])
            self.assertIsNotNone(failed)
            verdict = self.verdict(stage)
            self.assertEqual(verdict["status"], "FAILED")
            self.assertEqual(verdict["cleanup_errors"], ["compose down: failed"])
            # The readback's own facts stay recorded beside the failure.
            self.assertEqual(len(verdict["credited"]), len(stage.ROWS))
            summary = (stage.stack.EVIDENCE / "attended/summary.txt").read_text()
            self.assertTrue(summary.startswith("user-paths-attended FAILED"))
            self.assertIn("compose down: failed", summary)


if __name__ == "__main__":
    unittest.main()
