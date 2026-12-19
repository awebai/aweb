"""Controls for the attended run's seat stages (user_paths_attended_seat.py)
that need no person and no stack: a later stage reads the records the stage
runner itself writes, and a spawn that does not finish keeps what it left."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_user_paths_gate import load


def seat_module():
    with mock.patch.dict(os.environ, dict(AWEB_BIN="/unused")):
        return load("user_paths_attended_seat")


def completed(stdout):
    return subprocess.CompletedProcess([], 0, stdout=json.dumps(stdout), stderr="")


class SeatStages(unittest.TestCase):
    def setUp(self):
        self.seat = seat_module()
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.files = root / "attended"
        self.world = root / "attended-world.json"
        self.state = self.files / "state.json"
        self.deployment = root / "oats/deployment"
        self.deployment.mkdir(parents=True)
        membership = root / "membership.json"
        membership.write_text("{}\n")
        self.world.write_text(
            json.dumps(
                dict(
                    inputs=dict(
                        team_id="crew:run.test", membership_file=str(membership)
                    ),
                    env=dict(AWID_REGISTRY_URL="http://awid:8010"),
                )
            )
        )
        for name, value in dict(
            FILES=self.files,
            WORLD=self.world,
            STATE=self.state,
            DEPLOYMENT=self.deployment,
        ).items():
            patcher = mock.patch.object(self.seat, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self.directory.cleanup)

    def run_stage(self, name, result):
        """The stage runner's own main() over a stage that answers result.
        -> its exit."""
        with (
            mock.patch.dict(self.seat.STAGES, {name: lambda: result}),
            mock.patch("sys.stdout"),
        ):
            return self.seat.main(name)

    def test_the_exchange_reads_the_spawn_and_counterpart_records_main_writes(self):
        seat_home, counter_home = "/work/oats/seat-home", "/work/aweb/counterpart"
        self.assertEqual(
            self.run_stage(
                "spawn",
                dict(
                    instance="seat-1",
                    seat_home=seat_home,
                    seat_did="did:key:seat",
                    files={},
                ),
            ),
            0,
        )
        self.assertEqual(
            self.run_stage(
                "counterpart",
                dict(home=counter_home, alias="counterpart", did="did:key:counter"),
            ),
            0,
        )
        homes = []
        verified = dict(
            id="did:key:seat",
            outcome="nearest_human",
            human_id="did:aw:run",
            identity_valid=True,
        )

        def aweb(*args, env=None, **_kwargs):
            if "verify" in args:
                envelope = Path(args[args.index("verify") + 1])
                registry = args[args.index("--registry") + 1]
                homes.append(("verify", envelope.read_text(), registry))
                return completed(verified)
            home = args[args.index("--identity-home") + 1]
            if "--envelope" in args:
                homes.append(("envelope", home, args[args.index("--message-id") + 1]))
                return subprocess.CompletedProcess([], 0, stdout="signed m1", stderr="")
            homes.append(("aweb", home))
            return completed(dict(human_id="did:aw:run", identity_valid=True))

        def mail(member, command, *args):
            homes.append((command, member["home"]))
            if command == "send":
                return completed(dict(message_id="m1", conversation_id="c1"))
            if command == "inbox":
                return completed(dict(messages=[dict(message_id="m1")]))
            return completed(dict(message_id="m2", conversation_id="c1"))

        lane = self.seat.lane
        with (
            mock.patch.object(lane, "aweb", aweb),
            mock.patch.object(lane, "mail", mail),
            mock.patch.object(lane, "exact_read"),
            mock.patch.object(lane, "message_row", return_value={}),
            mock.patch.object(lane, "body_file", return_value="/work/body.md"),
        ):
            answer = self.seat.exchange()
        self.assertEqual(
            homes,
            [
                ("aweb", seat_home),
                ("send", seat_home),
                ("inbox", counter_home),
                ("envelope", counter_home, "m1"),
                ("verify", "signed m1", "http://awid:8010"),
                ("reply", counter_home),
            ],
        )
        self.assertEqual(answer["sent"]["conversation_id"], "c1")
        self.assertEqual(answer["verified"], verified)

    def test_a_verify_that_refuses_the_first_mail_fails_the_exchange_before_the_reply(
        self,
    ):
        for refusal in (1, 2):
            with self.subTest(exit=refusal):
                self.run_stage(
                    "spawn",
                    dict(
                        instance="seat-1",
                        seat_home="/s",
                        seat_did="did:key:seat",
                        files={},
                    ),
                )
                self.run_stage(
                    "counterpart", dict(home="/c", alias="counterpart", did="did:k")
                )
                replies = []

                def aweb(*args, env=None, **_kwargs):
                    if "verify" in args:
                        return subprocess.CompletedProcess(
                            [], refusal, stdout='{"outcome":"invalid"}', stderr="no"
                        )
                    if "--envelope" in args:
                        return subprocess.CompletedProcess([], 0, stdout="e", stderr="")
                    return completed(dict(human_id="did:aw:run"))

                def mail(member, command, *args):
                    replies.append(command)
                    if command == "send":
                        return completed(dict(message_id="m1", conversation_id="c1"))
                    return completed(dict(messages=[dict(message_id="m1")]))

                lane = self.seat.lane
                with (
                    mock.patch.object(lane, "aweb", aweb),
                    mock.patch.object(lane, "mail", mail),
                    mock.patch.object(lane, "exact_read"),
                    mock.patch.object(lane, "body_file", return_value="/work/b.md"),
                    mock.patch("sys.stdout"),
                ):
                    self.assertEqual(self.seat.main("exchange"), 1)
                self.assertNotIn("reply", replies)
                failed = json.loads((self.files / "exchange.json").read_text())[
                    "failed"
                ]
                self.assertEqual(
                    (failed["command"], failed["outcome"], failed["exit"]),
                    ("aweb verify (counterpart)", "exited", refusal),
                )
                self.assertEqual(failed["stderr"], "no")

    def test_the_exchange_refuses_an_earlier_stage_that_failed_and_runs_nothing(self):
        self.run_stage(
            "spawn",
            dict(instance="seat-1", seat_home="/s", seat_did="did:key:seat", files={}),
        )
        # The record main() writes for a stage whose command failed.
        (self.files / "counterpart.json").write_text(
            json.dumps(dict(stage="counterpart", ok=False, failed=dict(error="no")))
        )
        lane = self.seat.lane
        with (
            mock.patch.object(lane, "aweb") as aweb,
            mock.patch.object(lane, "mail") as mail,
            mock.patch("sys.stdout"),
        ):
            self.assertEqual(self.seat.main("exchange"), 1)
        aweb.assert_not_called()
        mail.assert_not_called()
        failed = json.loads((self.files / "exchange.json").read_text())["failed"]
        self.assertIn("the counterpart stage did not succeed", failed["error"])

    def test_a_spawn_that_times_out_keeps_its_step_files_and_partial_output(self):
        instance = self.deployment / "agents/seat/instances/seat-1"
        artifacts = instance / ".aweb-seat-binding-v1"
        # A framework that leaves the first step's result, says something, and
        # then does not finish.
        bundle = Path(self.directory.name)
        (bundle / "bin").mkdir()
        (bundle / "bin" / "oats.mjs").write_text(
            f"mkdir -p '{artifacts}'\n"
            f'printf \'{{"seat":{{"did_key":"did:key:seat"}}}}\' > \'{artifacts}/01-result.json\'\n'
            "printf 'partial answer'\n"
            "exec sleep 30\n"
        )
        self.files.mkdir()
        self.state.write_text(
            json.dumps(
                dict(
                    keeps=dict(person="did:aw:run"),
                    steps=[dict(name=self.seat.MACHINE_IMPORT, stdout="{}\n")],
                )
            )
        )
        with (
            mock.patch.object(self.seat, "SPAWN_TIMEOUT", 2),
            mock.patch.object(self.seat, "settings_set"),
            mock.patch.object(self.seat, "NODE", "/bin/sh"),
            mock.patch.object(
                self.seat, "installed", return_value=dict(framework=bundle)
            ),
            mock.patch("sys.stdout"),
        ):
            self.assertEqual(self.seat.main("spawn"), 1)
        failed = json.loads((self.files / "spawn.json").read_text())["failed"]
        self.assertEqual(failed["command"], "oats spawn --no-launch")
        self.assertEqual(failed["outcome"], "timeout")
        self.assertIn("partial answer", failed["stdout"])
        self.assertEqual(
            failed["seat"]["files"]["01-result.json"]["seat"]["did_key"], "did:key:seat"
        )
        self.assertEqual(failed["seat"]["seat_did"], "did:key:seat")

    def test_a_spawn_that_exits_nonzero_keeps_its_step_files(self):
        instance = self.deployment / "agents/seat/instances/seat-1"
        artifacts = instance / ".aweb-seat-binding-v1"
        bundle = Path(self.directory.name)
        (bundle / "bin").mkdir()
        (bundle / "bin" / "oats.mjs").write_text(
            f"mkdir -p '{artifacts}'\n"
            f"printf '{{}}' > '{artifacts}/01-intent.json'\n"
            "printf 'refused'\n"
            "exit 1\n"
        )
        self.files.mkdir()
        self.state.write_text(
            json.dumps(
                dict(
                    keeps=dict(person="did:aw:run"),
                    steps=[dict(name=self.seat.MACHINE_IMPORT, stdout="{}\n")],
                )
            )
        )
        with (
            mock.patch.object(self.seat, "settings_set"),
            mock.patch.object(self.seat, "NODE", "/bin/sh"),
            mock.patch.object(
                self.seat, "installed", return_value=dict(framework=bundle)
            ),
            mock.patch("sys.stdout"),
        ):
            self.assertEqual(self.seat.main("spawn"), 1)
        failed = json.loads((self.files / "spawn.json").read_text())["failed"]
        self.assertEqual((failed["outcome"], failed["exit"]), ("exited", 1))
        self.assertEqual(failed["stdout"], "refused")
        self.assertIn("01-intent.json", failed["seat"]["files"])


if __name__ == "__main__":
    unittest.main()
