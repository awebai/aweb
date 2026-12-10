"""Controls for seat_case.py's step 5 judges: each accepts the shape the client and the seat start write
(aweb id_team_admit_guarded.go guardedAdmitOutput, admitEffectArguments; id_team_fetch_guarded.go
guardedFetchOutput; aweb.messaging lib/receipt.mjs STEPS) and refuses each way it can be wrong.
Run: python3 -B test_seat_case.py"""

import copy
import hashlib
import json
import shlex
import unittest
import unittest.mock

import seat_case as sc

TEAM, NAMESPACE, REGISTRY = (
    "admin:awebai.org",
    "awebai.org",
    "https://registry.awebai.org",
)
BINDING, ATTEMPT = (
    "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10",
    "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d",
)
SEAT, ALIAS = "did:key:z6MkSeat", "seat-1"


def request() -> bytes:
    return (
        json.dumps(
            {
                "surface": {"name": "standing-seat-binding", "version": 1},
                "mode": "effect",
                "binding": {
                    "binding_id": BINDING,
                    "team": {
                        "id": TEAM,
                        "admission": "handoff",
                        "admission_home": None,
                    },
                },
                "seat": {"did_key": SEAT},
                "call": {
                    "operation": "admit",
                    "attempt_key": ATTEMPT,
                    "arguments": {
                        "team": "admin",
                        "namespace": NAMESPACE,
                        "did": SEAT,
                        "name": ALIAS,
                        "registry_url": REGISTRY,
                    },
                },
                "prior": None,
                "membership": {"path": "/m.json", "sha256": "a" * 64},
            },
            indent=2,
        )
        + "\n"
    ).encode()


def answer(raw: bytes, status="admitted") -> dict:
    return {
        "surface": {"name": "standing-seat-binding", "version": 1},
        "mode": "effect",
        "operation": "admit",
        "binding_id": BINDING,
        "attempt_key": ATTEMPT,
        "intent_sha256": hashlib.sha256(raw).hexdigest(),
        "status": status,
        "admission": {
            "team_id": TEAM,
            "registry_url": REGISTRY,
            "member_did_key": SEAT,
            "certificate_id": "cert-1",
            "certificate_sha256": "b" * 64,
        },
        "registration": "current",
    }


class Handoff(unittest.TestCase):
    def test_the_request_is_this_binding_s_admit_of_the_seat_and_the_copy_is_its_bytes(
        self,
    ):
        raw = request()
        self.assertEqual(
            sc.check_handoff_request(raw, raw, TEAM),
            dict(
                binding_id=BINDING,
                attempt_key=ATTEMPT,
                seat=SEAT,
                alias=ALIAS,
                sha256=hashlib.sha256(raw).hexdigest(),
                team="admin",
                namespace=NAMESPACE,
            ),
        )
        with self.assertRaises(sc.Refused):
            sc.check_handoff_request(raw, raw + b" ", TEAM)
        for change in (
            lambda r: r["binding"]["team"].update(admission="controller"),
            lambda r: r["binding"]["team"].update(id="admin:other.test"),
            lambda r: r["call"].update(operation="fetch"),
            lambda r: r["call"]["arguments"].update(did="did:key:z6MkOther"),
            lambda r: r.update(mode="check"),
        ):
            changed = json.loads(request())
            change(changed)
            data = json.dumps(changed).encode()
            with self.assertRaises(sc.Refused):
                sc.check_handoff_request(data, data, TEAM)

    def test_only_pending_or_unavailable_is_run_again(self):
        raw = request()
        self.assertFalse(sc.run_again(answer(raw)))
        self.assertTrue(sc.run_again(answer(raw, "pending")))
        self.assertTrue(
            sc.run_again(
                {"error": {"code": "seat_binding_unavailable", "message": "busy"}}
            )
        )
        self.assertFalse(
            sc.run_again({"error": {"code": "seat_binding_mismatch", "message": "no"}})
        )

    def test_the_admission_answers_the_handed_off_request_settled_and_current(self):
        raw = request()
        facts = sc.check_handoff_request(raw, raw, TEAM)
        for status in ("admitted", "recovered", "already_admitted"):
            self.assertEqual(
                sc.check_admitted(answer(raw, status), 0, facts, TEAM),
                answer(raw)["admission"],
            )
        good = answer(raw)
        for change in (
            lambda a: a.update(status="pending"),
            lambda a: a.update(registration="unknown"),
            lambda a: a.update(binding_id="other"),
            lambda a: a.update(attempt_key="other"),
            lambda a: a.update(intent_sha256="c" * 64),
            lambda a: a["admission"].update(member_did_key="did:key:z6MkOther"),
            lambda a: a["admission"].update(team_id="admin:other.test"),
        ):
            changed = copy.deepcopy(good)
            change(changed)
            with self.assertRaises(sc.Refused):
                sc.check_admitted(changed, 0, facts, TEAM)
        with self.assertRaises(sc.Refused):
            sc.check_admitted(good, 1, facts, TEAM)


class Started(unittest.TestCase):
    def results(self):
        raw = request()
        admitted = answer(raw)
        files = {
            f"{i:02d}-result.json": {"step": step} for i, step in enumerate(sc.STEPS, 1)
        }
        files["01-result.json"] = {"status": "created", "seat": {"did_key": SEAT}}
        files["07-result.json"] = admitted
        files["08-result.json"] = {
            "status": "installed",
            "team_id": TEAM,
            "alias": ALIAS,
            "certificate_id": "cert-1",
            "binding_id": BINDING,
        }
        return files, admitted["admission"]

    def test_every_step_has_its_result_the_admit_is_the_answer_and_the_fetch_its_certificate(
        self,
    ):
        files, admission = self.results()
        sc.check_started(files, admission, BINDING, TEAM)
        for change in (
            lambda f: f.pop("10-result.json"),
            lambda f: f["01-result.json"]["seat"].update(did_key="did:key:z6MkOther"),
            lambda f: f["07-result.json"].update(status="pending"),
            lambda f: f["08-result.json"].update(certificate_id="cert-2"),
            lambda f: f["08-result.json"].update(binding_id="other"),
            lambda f: f["08-result.json"].update(team_id="admin:other.test"),
        ):
            changed = copy.deepcopy(files)
            change(changed)
            with self.assertRaises(sc.Refused):
                sc.check_started(changed, admission, BINDING, TEAM)


class Package(unittest.TestCase):
    def test_the_package_is_the_source_s_framework_package_and_the_workspace_names_its_commit(
        self,
    ):
        import subprocess
        import tempfile
        from pathlib import Path

        repo = Path(__file__).resolve().parents[3]
        revision = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        with tempfile.TemporaryDirectory() as root:
            package = sc.staged_tree(repo, revision, Path(root), TEAM, "/home/machine")
            source = subprocess.run(
                ["git", "rev-parse", f"{revision}:framework/oats-package"],
                cwd=repo,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            self.assertEqual(package["tree"], source)
            workspace = (Path(root) / "host" / "oats-workspace.yaml").read_text()
            self.assertIn(
                f"oats.framework: git:file:///home/machine/oats/package@{package['commit']}",
                workspace,
            )
            self.assertIn(f'team: "{TEAM}"', workspace)
            self.assertIn(
                "aweb.messaging: { from: package }",
                (Path(root) / "host" / "souls" / "seat" / "soul.yaml").read_text(),
            )


class Umask(unittest.TestCase):
    def test_the_staged_tree_is_readable_by_the_machine_user_whatever_the_umask(self):
        import os
        import stat
        import subprocess
        import tempfile
        from pathlib import Path

        repo = Path(__file__).resolve().parents[3]
        revision = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        with tempfile.TemporaryDirectory() as root:
            staged = Path(root) / "k8-seat"
            previous = os.umask(0o077)
            try:
                sc.staged_tree(repo, revision, staged, TEAM, "/home/machine")
            finally:
                os.umask(previous)
            entries = [staged, *staged.rglob("*")]
            self.assertGreater(len(entries), 10)
            for entry in entries:
                mode = entry.lstat().st_mode
                if stat.S_ISLNK(mode):
                    continue
                with self.subTest(entry=str(entry.relative_to(root))):
                    self.assertTrue(mode & stat.S_IROTH)
                    if stat.S_ISDIR(mode):
                        self.assertTrue(mode & stat.S_IXOTH)


class NoTeamKey(unittest.TestCase):
    def test_a_home_holding_a_team_key_is_refused(self):
        sc.check_holds_no_team_key(
            ["cert.json", "signing.key", "admissions"], "the seat home"
        )
        sc.check_holds_no_team_key([], "the machine home")
        for where in ("the seat home", "the machine home"):
            with self.subTest(where=where), self.assertRaises(sc.Refused):
                sc.check_holds_no_team_key(["signing.key", "team-keys"], where)


class Maintenance(unittest.TestCase):
    def test_staging_starts_no_git_maintenance_that_could_repack_the_tree_later(self):
        import os
        import subprocess
        import tempfile
        from pathlib import Path
        from unittest import mock

        repo = Path(__file__).resolve().parents[3]
        revision = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        with tempfile.TemporaryDirectory() as root:
            trace = Path(root) / "trace2"
            with mock.patch.dict(os.environ, {"GIT_TRACE2": str(trace)}):
                sc.staged_tree(
                    repo, revision, Path(root) / "k8-seat", TEAM, "/home/machine"
                )
            commands = []
            for line in trace.read_text().splitlines():
                parts = line.split(None, 3)
                if len(parts) < 4 or not (
                    parts[2] == "start" or parts[2].startswith("child_start")
                ):
                    continue
                argv = shlex.split(parts[3])
                while argv and not argv[0].endswith("git"):
                    argv.pop(0)
                argv = argv[1:]
                while argv[:1] == ["-c"]:
                    argv = argv[2:]
                commands.append(argv[0] if argv else "")
            self.assertIn("commit", commands)
            self.assertEqual(
                [
                    c
                    for c in commands
                    if c in {"maintenance", "repack", "gc", "pack-objects"}
                ],
                [],
            )


HOME = "/home/machine/oats/deployment/agents/seat/instances/seat-1"
SEAT_HOME = f"{HOME}/.aweb-standing-seat"


def registered() -> dict:
    return {
        "status": "registered",
        "home": HOME,
        "identity_home": SEAT_HOME,
        "team_id": TEAM,
        "delivery": "channel",
        "runtime_delivery": "external",
    }


def wake_status() -> dict:
    return {
        "updated_at": "2026-12-09T10:00:00Z",
        "state_dir": "/home/machine/.config/aweb-standing/wake",
        "daemon_running": False,
        "max_streams": 64,
        "streams": [],
        "instances": [
            {
                "home": HOME,
                "identity_home": SEAT_HOME,
                "delivery": "channel",
                "phase": "pending",
                "paused": False,
                "receive_identities": [
                    {
                        "identity_home": SEAT_HOME,
                        "team_id": TEAM,
                        "stream_admitted": False,
                    }
                ],
            }
        ],
        "readiness": {
            "home": HOME,
            "ready": False,
            "code": "daemon_not_running",
            "reason": "Start the wake service.",
        },
        "control_error": "no standing wake store",
    }


class Wake(unittest.TestCase):
    def test_the_seat_s_home_is_registered_for_its_own_identity_in_the_team(self):
        self.assertEqual(
            sc.check_registered(registered(), wake_status(), HOME, TEAM),
            wake_status()["instances"][0],
        )
        for change in (
            lambda r, w: r.update(status="pending"),
            lambda r, w: r.update(home="/elsewhere"),
            lambda r, w: r.update(identity_home=HOME),
            lambda r, w: r.update(team_id="admin:other.test"),
            lambda r, w: w["readiness"].update(code="home_not_registered"),
            lambda r, w: w["readiness"].update(home="/elsewhere"),
            lambda r, w: w.update(daemon_running=True),
            lambda r, w: w.update(instances=[]),
            lambda r, w: w.update(instances=w["instances"] * 2),
            lambda r, w: w["instances"][0].update(identity_home=HOME),
            lambda r, w: w["instances"][0].update(receive_identities=[]),
            lambda r, w: w["instances"][0]["receive_identities"][0].update(
                team_id="admin:other.test"
            ),
            lambda r, w: w.update(registration_faults=[{"path": "x", "reason": "bad"}]),
        ):
            result, status = registered(), wake_status()
            change(result, status)
            with self.assertRaises(sc.Refused):
                sc.check_registered(result, status, HOME, TEAM)


SENT, CONVERSATION = (
    "11111111-1111-4111-8111-111111111111",
    "22222222-2222-4222-8222-222222222222",
)


def delivered() -> dict:
    return {
        "status": "delivered",
        "message_id": SENT,
        "conversation_id": CONVERSATION,
        "recipient_did": SEAT,
        "recipient_stable_id": "",
        "delivered_at": "2026-12-09T10:00:00Z",
    }


def inbox(*messages) -> dict:
    return {"messages": list(messages), "has_more": False}


def reply(**change) -> dict:
    return {
        "message_id": "33333333-3333-4333-8333-333333333333",
        "conversation_id": CONVERSATION,
        "from_alias": ALIAS,
        "from_did": SEAT,
        "subject": "Re: Hello agent",
        "body": "No inference provider is configured.",
        "verification_status": "verified",
        **change,
    }


class Reply(unittest.TestCase):
    def test_bob_s_mail_is_delivered_to_the_seat_s_own_key(self):
        self.assertEqual(sc.check_delivered(delivered(), 0, SEAT), (SENT, CONVERSATION))
        for change in (
            lambda a: a.update(status="queued"),
            lambda a: a.update(recipient_did="did:key:z6MkOther"),
            lambda a: a.pop("conversation_id"),
            lambda a: a.pop("message_id"),
        ):
            answer = delivered()
            change(answer)
            with self.assertRaises(sc.Refused):
                sc.check_delivered(answer, 0, SEAT)
        with self.assertRaises(sc.Refused):
            sc.check_delivered(delivered(), 1, SEAT)

    def test_a_reply_is_any_other_message_in_the_conversation(self):
        self.assertFalse(sc.replied(inbox(), CONVERSATION, SENT))
        self.assertFalse(sc.replied(inbox(reply(message_id=SENT)), CONVERSATION, SENT))
        self.assertFalse(
            sc.replied(inbox(reply(conversation_id="other")), CONVERSATION, SENT)
        )
        self.assertTrue(sc.replied(inbox(reply()), CONVERSATION, SENT))

    def test_the_seat_replies_once_in_the_same_conversation_verified(self):
        self.assertEqual(
            sc.check_replied(inbox(reply()), 0, CONVERSATION, SENT, ALIAS, SEAT),
            reply(),
        )
        for answer in (
            inbox(),
            inbox(reply(), reply(message_id="44444444-4444-4444-8444-444444444444")),
            inbox(reply(from_alias="founder")),
            inbox(reply(from_did="did:key:z6MkOther")),
            inbox(reply(verification_status="unverified")),
            inbox(reply(body="  ")),
        ):
            with self.subTest(answer=answer), self.assertRaises(sc.Refused):
                sc.check_replied(answer, 0, CONVERSATION, SENT, ALIAS, SEAT)
        with self.assertRaises(sc.Refused):
            sc.check_replied(inbox(reply()), 1, CONVERSATION, SENT, ALIAS, SEAT)


class Gateway(unittest.TestCase):
    def test_the_stream_is_connected_only_when_the_platform_s_state_says_so(self):
        connected = {
            "gateway_state": "running",
            "platforms": {"aweb_standing": {"state": "connected"}},
        }
        self.assertTrue(sc.stream_connected(connected))
        for state in (
            {},
            {"platforms": {}},
            {"platforms": {"aweb_standing": {"state": "retrying"}}},
            {"platforms": {"aweb": {"state": "connected"}}},
            {"platforms": {"aweb_standing": "connected"}},
        ):
            with self.subTest(state=state):
                self.assertFalse(sc.stream_connected(state))

    def test_the_stop_report_says_whether_it_ran_and_how_it_ended(self):
        self.assertEqual(
            sc.stop_report("running\nexit 143\n--- output\nlast lines\n"),
            dict(running_at_stop=True, exit=143, output="last lines\n"),
        )
        self.assertEqual(
            sc.stop_report("exited\nexit none\n--- output\n"),
            dict(running_at_stop=False, exit=None, output=""),
        )


class Seat(unittest.TestCase):
    """A seat whose container is this machine: each exec runs its command here."""

    def seat(self):
        seat = sc.Seat(None, "c", "/home/machine", "/pair")
        seat.exec = lambda *argv, **_: list(argv)
        return seat

    def home(self, seat, pid, log=""):
        """Hermes's home, holding its own gateway.pid, and SEAT's own record of a gateway whose process is PID."""
        import tempfile
        from pathlib import Path

        home = Path(tempfile.mkdtemp())
        (home / "logs").mkdir()
        (home / "logs" / "gateway.log").write_text(log)
        (home / "gateway.pid").write_text('{"pid": 1, "kind": "hermes-gateway"}')
        seat.gateway = tempfile.mkdtemp()
        (Path(seat.gateway) / "pid").write_text(f"{pid}\n")
        (Path(seat.gateway) / "out").write_text("the last thing it printed\n")
        return home

    def test_a_gateway_started_read_and_stopped_keeps_out_of_hermes_s_own_files(self):
        import subprocess
        import tempfile
        import time
        from pathlib import Path

        seat = self.seat()
        seat.call = lambda name, argv, stdin=None, **_: subprocess.run(
            argv, capture_output=True, text=True
        )
        home, seat.gateway = Path(tempfile.mkdtemp()), tempfile.mkdtemp() + "/gateway"
        # What Hermes does at startup: the file it finds at gateway.pid is not its own, and it writes its own.
        hermes = home / "hermes"
        hermes.write_text(
            '#!/bin/sh\nrm -f "$HERMES_HOME/gateway.pid"\n'
            'echo \'{"pid": 1}\' > "$HERMES_HOME/gateway.pid"\necho "ran $*"\nexec sleep 30\n'
        )
        hermes.chmod(0o700)
        with unittest.mock.patch.object(sc, "HERMES", str(hermes)):
            seat.start_gateway(str(home))
            deadline = time.monotonic() + 10
            while not (home / "gateway.pid").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            alive, state, tail = seat.gateway_state(str(home))
            (home / "logs").mkdir()
            (home / "logs" / "gateway.log").write_text("why the stream was refused\n")
            report = seat.stop_gateway(str(home))
        self.assertEqual((alive, state, tail), (True, {}, "ran gateway run\n"))
        self.assertEqual(
            report,
            dict(
                running_at_stop=True,
                exit=143,
                output="ran gateway run\n--- log\nwhy the stream was refused\n",
            ),
        )
        self.assertEqual(
            sorted(p.name for p in home.iterdir()), ["gateway.pid", "hermes", "logs"]
        )

    def test_the_gateway_s_output_is_read_wherever_its_end_starts(self):
        import os
        import subprocess
        from pathlib import Path

        for shift in range(3):
            seat = self.seat()
            seat.call = lambda name, argv, stdin=None, **_: subprocess.run(
                argv, capture_output=True, text=True
            )
            home = self.home(seat, os.getpid())
            lines = ("\u2500" * 60 + "\n") * 100 + "x" * shift + "the end\n"
            (Path(seat.gateway) / "out").write_text(lines, encoding="utf-8")
            with self.subTest(shift=shift):
                self.assertTrue(seat.gateway_state(str(home))[2].endswith("the end\n"))
                (Path(seat.gateway) / "pid").unlink()
                (Path(seat.gateway) / "exit").write_text("0\n")
                report = seat.stop_gateway(str(home))["output"]
                self.assertIn("the end\n", report)
                self.assertNotIn("\ufffd", report)

    def test_a_failed_call_says_what_it_printed_on_either_stream(self):
        import subprocess

        for streams in (("the error", ""), ("", "the error")):
            seat = self.seat()
            seat.call = lambda *a, streams=streams, **k: subprocess.CompletedProcess(
                [], 1, *streams
            )
            with self.subTest(streams=streams):
                with self.assertRaisesRegex(sc.Refused, "n: exited 1: .*the error"):
                    seat.ok("n", [])

    def test_a_reply_is_sent_once_hermes_sends_its_response_and_the_service_has_it(
        self,
    ):
        import json
        import os

        sending = (
            "INFO base: [Aweb (standing)] Sending response (285 chars) to mail:{}\n"
        )
        sent = {"message_id": "m-1", "conversation_id": "c-1"}
        reply = {"message_id": "m-2", "conversation_id": "c-1"}
        for log, messages, replies in (
            (sending.format("c-1"), [sent, reply], True),
            (sending.format("c-1"), [sent], False),
            (sending.format("c-2"), [sent, reply], False),
            ("", [sent, reply], False),
        ):
            with self.subTest(log=log, messages=messages):
                seat = self.seat()
                home = self.home(seat, os.getpid(), log)
                answer = home / "answer.json"
                answer.write_text(json.dumps({"messages": messages}))
                client = home / "aweb"
                client.write_text(
                    f'#!/bin/sh\necho "$@" > {home}/asked\ncat {answer}\n'
                )
                client.chmod(0o700)
                seat.aweb = str(client)
                if replies:
                    seat.wait_replied(str(home), "/seat", "c-1", "m-1", 0.1)
                    self.assertEqual(
                        (home / "asked").read_text().split(),
                        "--identity-home /seat mail show --conversation-id c-1 --json".split(),
                    )
                else:
                    with self.assertRaisesRegex(
                        sc.Refused, "the last thing it printed"
                    ):
                        seat.wait_replied(str(home), "/seat", "c-1", "m-1", 0.1)

    def test_a_gateway_that_died_before_replying_is_not_waited_for(self):
        import subprocess
        import time

        ended = subprocess.Popen(["true"])
        ended.wait()
        seat = self.seat()
        home = self.home(seat, ended.pid)
        began = time.monotonic()
        with self.assertRaisesRegex(sc.Refused, "exited before it replied"):
            seat.wait_replied(str(home), "/seat", "c-1", "m-1", 60)
        self.assertLess(time.monotonic() - began, 30)


class Platform(unittest.TestCase):
    def test_the_platform_is_the_source_s_plugin_and_license_committed_and_readable(
        self,
    ):
        import os
        import stat
        import subprocess
        import tempfile
        from pathlib import Path

        repo = Path(__file__).resolve().parents[3]
        revision = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        with tempfile.TemporaryDirectory() as root:
            dest = Path(root) / "platform"
            previous = os.umask(0o077)
            try:
                staged = sc.stage_platform(repo, revision, dest)
            finally:
                os.umask(previous)
            self.assertEqual(
                (dest / "plugin.yaml").read_bytes(),
                subprocess.run(
                    ["git", "show", f"{revision}:{sc.PLATFORM}/plugin.yaml"],
                    cwd=repo,
                    check=True,
                    capture_output=True,
                ).stdout,
            )
            self.assertTrue((dest / "LICENSE").is_file())
            self.assertEqual(
                staged["source_tree"],
                subprocess.run(
                    ["git", "rev-parse", f"{revision}:{sc.PLATFORM}"],
                    cwd=repo,
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip(),
            )
            self.assertTrue(staged["commit"])
            self.assertTrue(
                dest.stat().st_mode & stat.S_IROTH
                and (dest / "plugin.yaml").stat().st_mode & stat.S_IROTH
            )


if __name__ == "__main__":
    unittest.main()
