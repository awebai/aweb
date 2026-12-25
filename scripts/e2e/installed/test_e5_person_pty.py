"""Operator-side PTY controls only. These do not qualify native enrollment."""

import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "adapter", Path(__file__).with_name("e5-person-pty.py")
)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class Terminal(unittest.TestCase):
    def child(self, text, prompts=(), timeout=3):
        return adapter.terminal([sys.executable, "-c", text], prompts, timeout)

    def test_real_controlling_terminal_and_hidden_input(self):
        secret = "synthetic test-only secret"
        result = self.child(
            "import getpass,json,os\nassert os.isatty(0)\n"
            'value=getpass.getpass("Exact password: ")\n'
            'print(json.dumps({"ok":value=="synthetic test-only secret"}))',
            [("unlock", re.escape("Exact password: "), secret)],
        )
        self.assertEqual(result["exit"], 0)
        self.assertIsNone(result["error"])
        self.assertEqual(result["prompts"], ["unlock"])
        self.assertNotIn(secret, result["stdout"])
        self.assertEqual(adapter.json_answer(result), {"ok": True})

    def test_wrong_prompt_receives_no_answer(self):
        result = self.child(
            'import getpass\ngetpass.getpass("Unexpected password: ")',
            [("unlock", re.escape("Exact password: "), "do not send")],
            timeout=0.3,
        )
        self.assertEqual(result["prompts"], [])
        self.assertIn("deadline", result["error"])

    def test_terminal_eof_does_not_remove_the_deadline(self):
        result = self.child(
            "import os,time\nos.close(0)\nos.close(1)\nos.close(2)\ntime.sleep(30)",
            timeout=0.3,
        )
        self.assertIn("deadline", result["error"])

    def test_fingerprint_mismatch_receives_no_approval(self):
        result = self.child(
            'input("Fingerprint wrong. Match? [y/N] ")',
            [("fingerprint", re.escape("Fingerprint expected. Match? [y/N] "), "y")],
            timeout=0.3,
        )
        self.assertEqual(result["prompts"], [])
        self.assertIn("deadline", result["error"])

    def test_decline_and_actual_exit_preserved(self):
        result = self.child(
            'import sys\na=input("Exact approval [y/N] ")\n'
            'print("human_approval_required")\nsys.exit(2 if a=="n" else 0)',
            [("fingerprint", re.escape("Exact approval [y/N] "), "n")],
        )
        self.assertEqual(result["exit"], 2)
        self.assertIsNone(result["error"])
        self.assertIn("human_approval_required", result["stdout"])

    def test_missing_repeat_fails_even_with_zero_exit(self):
        result = self.child(
            'print("done")', [("repeat", re.escape("Repeat: "), "secret")]
        )
        self.assertEqual(result["exit"], 0)
        self.assertEqual(result["error"], "expected prompt sequence not completed")

    def test_secret_echo_is_discarded(self):
        result = self.child(
            'import getpass\nv=getpass.getpass("Exact password: ")\nprint(v)',
            [("unlock", re.escape("Exact password: "), "fixture-only-secret")],
        )
        self.assertEqual(result["stdout"], "")
        self.assertIn("secret", result["error"])

    def test_json_with_public_progress_and_no_second_document(self):
        self.assertEqual(
            adapter.json_answer({"stdout": 'public progress\n{"ok":true}\n'}),
            {"ok": True},
        )
        self.assertEqual(
            adapter.json_answer(
                {"stdout": '{\r\n  "ok": true\r\n}\r\nnext:\r\n  cd acme\r\n'}
            ),
            {"ok": True},
        )
        for second in ("\n", ""):
            with self.assertRaises(RuntimeError):
                adapter.json_answer(
                    {"stdout": '{"ok":true}' + second + '{"ok":false}\n'}
                )

    def test_host_environment_is_inherited_not_sanitized(self):
        # A scripted child proves only adapter inheritance. The real native
        # marker refusals are required steps of the not-yet-run journey.
        import os

        with patch.dict(os.environ, {"OATS_INSTANCE": "fixture-marker"}):
            result = self.child(
                'import os,json\nprint(json.dumps({"marker":os.getenv("OATS_INSTANCE")}))'
            )
        self.assertEqual(adapter.json_answer(result), {"marker": "fixture-marker"})


class RoleGuard(unittest.TestCase):
    def metadata(self, env):
        return {
            "Id": "fixture-container-id",
            "Name": "/e5p-person-fixture",
            "Image": adapter.IMAGE,
            "State": {"Running": True},
            "HostConfig": {"Privileged": False},
            "Config": {"Env": env},
            "Mounts": [
                {"Destination": "/exchange", "Source": "/fixture/exchange"},
                {"Destination": "/usr/local/bin/aweb", "RW": False},
            ],
        }

    def test_each_recorded_runtime_marker_refuses_before_role_exec(self):
        journey = object.__new__(adapter.Journey)
        journey.exchange = Path("/fixture/exchange")
        journey.plain = lambda *_: self.fail("executed marked role")
        for marker in (
            *adapter.MARKERS,
            "AWEB_IDENTITY_HOME",
            "AWEB_STANDING_IDENTITY_HOME",
        ):
            info = self.metadata([marker + "=fixture-value"])
            with (
                self.subTest(marker=marker),
                patch.object(
                    adapter.subprocess,
                    "run",
                    return_value=SimpleNamespace(
                        returncode=0, stdout=json.dumps([info])
                    ),
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "do not clear"):
                    journey.inspect("e5p-person-fixture")

    def test_clean_role_keeps_the_native_hash_read(self):
        journey = object.__new__(adapter.Journey)
        journey.exchange = Path("/fixture/exchange")
        for env in (
            [],
            ["AWEB_IDENTITY_HOME=", "AWEB_STANDING_IDENTITY_HOME="],
            ["AWEB_IDENTITY_HOME=  ", "AWEB_STANDING_IDENTITY_HOME=  "],
        ):
            calls = []

            def plain(role, args):
                calls.append((role, args))
                return adapter.NATIVE_SHA + "  /usr/local/bin/aweb\n"

            journey.plain = plain
            with (
                self.subTest(env=env),
                patch.object(
                    adapter.subprocess,
                    "run",
                    return_value=SimpleNamespace(
                        returncode=0, stdout=json.dumps([self.metadata(env)])
                    ),
                ),
            ):
                self.assertEqual(
                    journey.inspect("e5p-person-fixture"), "fixture-container-id"
                )
            self.assertEqual(
                calls, [("e5p-person-fixture", ["sha256sum", "/usr/local/bin/aweb"])]
            )

    def test_nonzero_native_exit_is_saved_and_stops_the_call(self):
        journey = object.__new__(adapter.Journey)
        journey.options = SimpleNamespace(
            person="e5p-person-fixture", root="e5p-root-fixture"
        )
        journey.events = []
        answer = {"exit": 7, "stdout": "native refusal", "prompts": [], "error": None}
        with tempfile.TemporaryDirectory() as tmp:
            journey.out = Path(tmp)
            with patch.object(adapter, "terminal", return_value=answer):
                with self.assertRaisesRegex(RuntimeError, "command failed"):
                    journey.call("request", "person", ["id", "parent", "request"])
            self.assertEqual(
                json.loads((journey.out / "request.json").read_text()), answer
            )


if __name__ == "__main__":
    unittest.main()
