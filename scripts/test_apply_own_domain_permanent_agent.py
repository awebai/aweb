import json
from pathlib import Path
import runpy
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
        ):
            with self.subTest(receipt=bad), self.assertRaises(ValueError):
                check(bad)


if __name__ == "__main__":
    unittest.main()
