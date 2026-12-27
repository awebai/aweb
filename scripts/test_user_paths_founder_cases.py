"""The founder user-path cases' own oracles, driven by scripted aweb answers.

Each test runs a case function from scripts/e2e/user_paths_aweb.py with its aweb, registry read and TXT publication
replaced by a script, so that a case's judgement of each answer, and whether it runs another command after a wrong
one, is checked without the stack. The stack's own run is the evidence for the real commands.
"""

import importlib.util
import json
import os
import subprocess
import tempfile
import time
import types
import unittest
from pathlib import Path

CASES_FILE = Path(__file__).resolve().parent / "e2e" / "user_paths_aweb.py"


def load_cases():
    os.environ.setdefault("AWEB_BIN", "/nonexistent/aweb")
    spec = importlib.util.spec_from_file_location(
        "user_paths_aweb_under_test", CASES_FILE
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ScriptedAweb:
    """`org prepare` answers the prepared founder for the domain and home it was given; each `org create` takes the
    next scripted (exit, answer) and records that it ran."""

    def __init__(self, creates):
        self.creates = list(creates)
        self.calls = []

    def __call__(self, *args, timeout=60, cwd=None, env=None):
        args = list(args)
        self.calls.append(args)
        if args[1:3] == ["org", "prepare"]:
            domain = args[args.index("--root-domain") + 1]
            home = args[args.index("--home") + 1]
            prepared = {
                "status": "pending",
                "code": "dns_pending",
                "registry_url": "http://awid:8010",
                "dns": {
                    "name": f"_awid.{domain}",
                    "value": "awid=v1; controller=did:key:zC; registry=http://awid:8010;",
                },
                "finish_command": f"aweb org create --root-domain {domain} NAME --home '{home}'",
                "proof_requested": False,
                "creation_grade": "unproved",
            }
            return subprocess.CompletedProcess(args, 0, json.dumps(prepared), "")
        if not self.creates:
            raise AssertionError(
                f"a command ran after the scripted answers ended: {args}"
            )
        exit_code, answer = self.creates.pop(0)
        return subprocess.CompletedProcess(args, exit_code, json.dumps(answer), "")


PENDING = {
    "status": "pending",
    "code": "dns_pending",
    "proof_requested": True,
    "creation_grade": "unproved",
}
REFUSED = {
    "status": "pending",
    "code": "proof_unavailable",
    "proof_requested": True,
    "creation_grade": "unproved",
}


class ProofRequestedRefused(unittest.TestCase):
    def run_case(self, creates, namespace=None):
        cases = load_cases()
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        scripted = ScriptedAweb(creates)
        cases.WORK, cases.aweb = work, scripted
        cases.publish_txt = lambda name, value: None
        cases.registry_get = lambda path: namespace
        # The case's own clock, waiting no real time; the process's time module is left as it is.
        cases.time = types.SimpleNamespace(
            monotonic=time.monotonic, sleep=lambda seconds: None
        )
        return cases.org_proof_requested_refused, scripted

    def creates_run(self, scripted):
        return [call for call in scripted.calls if call[1:3] == ["org", "create"]]

    def test_a_pending_answer_is_waited_out_and_both_refusals_are_judged(self):
        case, scripted = self.run_case([(0, PENDING), (2, REFUSED), (2, REFUSED)])
        evidence = case()
        self.assertEqual(
            [r["answer"]["code"] for r in evidence["refusals"]],
            ["proof_unavailable"] * 2,
        )
        self.assertEqual(len(self.creates_run(scripted)), 3)

    def test_a_pending_code_with_a_failed_exit_stops_without_another_command(self):
        case, scripted = self.run_case([(1, PENDING), (2, REFUSED), (2, REFUSED)])
        with self.assertRaises(AssertionError):
            case()
        self.assertEqual(len(self.creates_run(scripted)), 1)

    def test_a_pending_code_with_another_status_stops_without_another_command(self):
        case, scripted = self.run_case(
            [(0, {**PENDING, "status": "failed"}), (2, REFUSED), (2, REFUSED)]
        )
        with self.assertRaises(AssertionError):
            case()
        self.assertEqual(len(self.creates_run(scripted)), 1)

    def test_a_pending_answer_that_dropped_the_proof_request_stops(self):
        case, scripted = self.run_case(
            [(0, {**PENDING, "proof_requested": False}), (2, REFUSED), (2, REFUSED)]
        )
        with self.assertRaises(AssertionError):
            case()
        self.assertEqual(len(self.creates_run(scripted)), 1)

    def test_a_pending_answer_with_the_namespace_registered_stops(self):
        case, scripted = self.run_case(
            [(0, PENDING), (2, REFUSED), (2, REFUSED)], namespace={"domain": "x"}
        )
        with self.assertRaises(AssertionError):
            case()
        self.assertEqual(len(self.creates_run(scripted)), 1)

    def test_a_refusal_that_exits_zero_is_not_the_proof_refusal(self):
        case, scripted = self.run_case([(0, REFUSED), (2, REFUSED)])
        with self.assertRaises(AssertionError):
            case()
        self.assertEqual(len(self.creates_run(scripted)), 1)


class LanePerson(unittest.TestCase):
    def test_a_failed_founding_is_tried_afresh_and_a_made_person_is_kept(self):
        cases = load_cases()
        cases.WORK = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cases.publish_txt = lambda name, value: None
        created = {"status": "created", "founder_id": "did:aw:person"}
        scripted = ScriptedAweb([(1, {}), (0, created)])
        cases.aweb = scripted
        with self.assertRaisesRegex(AssertionError, "aweb org create exited 1"):
            cases.person()
        person = cases.person()
        self.assertEqual(person["id"], "did:aw:person")
        self.assertIs(cases.person(), person)
        prepares = [call for call in scripted.calls if call[1:3] == ["org", "prepare"]]
        self.assertEqual(len(prepares), 2)
        self.assertEqual(Path(person["env"]["HOME"]).stat().st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
