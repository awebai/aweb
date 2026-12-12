import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


verify_export = runpy.run_path(
    str(Path(__file__).with_name("apply-own-domain-permanent-agent.py"))
)["verify_export"]


class TestMembershipExportReceipt(unittest.TestCase):
    def test_uses_exact_nested_person_and_certificate(self):
        expected = {
            "status": "exported",
            "team_id": "crew:example.test",
            "certificate_id": "certificate",
            "person": {"did_aw": "owner", "domain": "issuer.test"},
        }

        def check(raw):
            verify_export(
                raw, "crew:example.test", "certificate", ("owner", "issuer.test")
            )

        check(json.dumps(expected).encode())
        for bad in (
            b"broken",
            b"[]",
            b'{"status":"exported","status":"exported"}',
            json.dumps({**expected, "person": ["owner", "issuer.test"]}).encode(),
            json.dumps(
                {
                    **expected,
                    "person": {"did_aw": "other", "domain": "issuer.test"},
                    "description": expected["person"],
                }
            ).encode(),
            json.dumps(
                {**expected, "person": {"did_aw": "owner", "domain": "other.test"}}
            ).encode(),
            json.dumps({**expected, "status": "pending"}).encode(),
            json.dumps({**expected, "team_id": "other:example.test"}).encode(),
            json.dumps({**expected, "certificate_id": "other"}).encode(),
            json.dumps({**expected, "extra": float("nan")}).encode(),
            json.dumps({**expected, "extra": float("inf")}).encode(),
            json.dumps({**expected, "extra": float("-inf")}).encode(),
        ):
            with self.subTest(receipt=bad), self.assertRaises(ValueError):
                check(bad)

    def test_late_child_reads_both_bounded_handbacks_and_eof(self):
        script = Path(__file__).with_name("apply-own-domain-permanent-agent.py")
        payload = bytes(range(256)) * 128
        # Use real subprocess pipes, with an outer watchdog so an EOF
        # regression fails even on runtimes that stall on a second communicate.
        program = """
import runpy
import sys
setup = runpy.run_path(sys.argv[1])["Setup"]()
child = "import sys,time; time.sleep(1.2); sys.stdout.buffer.write(sys.stdin.buffer.read())"
sys.stdout.buffer.write(setup.run([sys.executable, "-c", child], capture=True, evidence=sys.stdin.buffer.read()))
"""
        run = subprocess.run(
            [sys.executable, "-c", program, str(script)],
            input=payload,
            stdout=subprocess.PIPE,
            check=True,
            timeout=6,
        )
        self.assertEqual(run.stdout, payload)


if __name__ == "__main__":
    unittest.main()
