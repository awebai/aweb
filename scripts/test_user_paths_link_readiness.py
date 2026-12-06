"""Controls for the link entry's in-client readiness judgments: each piece
is judged from what the service, the sink and the store answered, and only
public counts, statuses and addresses are kept."""

import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest import mock

from test_user_paths_gate import load

ADDRESS = "readiness@example.test"
SHA = "6a7bdda1e8969e62e952f46b8643865c821d11ba"


def load_readiness():
    with mock.patch.dict(os.environ, dict(AWEB_BIN="/unused")):
        sys.modules.pop("user_paths_aweb", None)
        try:
            return load("user_paths_link_readiness")
        finally:
            sys.modules.pop("user_paths_aweb", None)


class Origin(unittest.TestCase):
    def setUp(self):
        self.readiness = load_readiness()

    def test_ready_at_the_service_commit_with_no_origin_fault_works(self):
        check = self.readiness.origin_check(
            200, {"git_sha": SHA, "version": "1"}, SHA, []
        )
        self.assertTrue(check["ok"])
        self.assertEqual(check["detail"], dict(ready=200, git_sha=SHA, faults=[]))

    def test_another_commit_fails(self):
        self.assertFalse(
            self.readiness.origin_check(200, {"git_sha": "0" * 40}, SHA, [])["ok"]
        )

    def test_not_ready_fails(self):
        self.assertFalse(self.readiness.origin_check(503, {}, SHA, [])["ok"])

    def test_an_origin_fault_fails_and_is_named(self):
        check = self.readiness.origin_check(
            200, {"git_sha": SHA}, SHA, ["unsigned link answered 200"]
        )
        self.assertFalse(check["ok"])
        self.assertEqual(check["detail"]["faults"], ["unsigned link answered 200"])


class OriginThroughMain(unittest.TestCase):
    """readiness.main's origin piece through registry-proof's real
    origin_faults: one unsigned POST over verified TLS (the default context,
    which here also trusts the test CA) to a stand-in link service. Only
    /ready and the later pieces, which other controls judge, are stand-ins."""

    @classmethod
    def setUpClass(cls):
        import test_user_paths_link as fixtures

        cls.fixtures = fixtures
        cls.directory = tempfile.TemporaryDirectory()
        cls.server, cls.ca = fixtures.serve(
            cls.directory.name, "localhost", "127.0.0.1"
        )
        cls.origin = f"https://localhost:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.directory.cleanup()

    def run_main(self):
        readiness = load_readiness()
        real = ssl.create_default_context
        output = Path(self.directory.name) / "readiness.json"

        def trusting_default(*args, **kwargs):
            context = real(*args, **kwargs)
            context.load_verify_locations(cafile=str(self.ca))
            return context

        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("SSL_CERT_FILE", "SSL_CERT_DIR")
        }
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch("ssl.create_default_context", trusting_default),
            mock.patch.object(
                readiness, "ready", lambda origin, deadline: (200, {"git_sha": SHA})
            ),
            mock.patch.object(readiness, "request", lambda url, **kw: (202, None)),
            mock.patch.object(readiness, "sink_listing", lambda address, deadline: []),
            mock.patch.object(readiness, "store_row", lambda deadline: None),
            mock.patch.object(
                readiness,
                "link_reads",
                lambda: dict(ok=True, kind="behaviour", detail={}),
            ),
        ):
            readiness.main([self.origin, SHA, ADDRESS, str(output)])
        return json.loads(output.read_text())["origin"]

    def test_the_origin_piece_runs_the_real_check_over_verified_tls(self):
        self.fixtures.Service.answer = dict(
            status=401,
            body=b'{"code":"request_unauthenticated"}',
            headers={"Cache-Control": "no-store"},
        )
        origin = self.run_main()
        self.assertTrue(origin["ok"], origin)
        self.assertEqual(origin["detail"]["faults"], [])

    def test_a_service_that_accepts_the_unsigned_link_fails_the_piece(self):
        self.fixtures.Service.answer = dict(
            status=202,
            body=b'{"code":"confirm_in_browser"}',
            headers={"Cache-Control": "no-store"},
        )
        origin = self.run_main()
        self.assertFalse(origin["ok"])
        self.assertTrue(origin["detail"]["faults"])


class WorkerAndSink(unittest.TestCase):
    def setUp(self):
        self.readiness = load_readiness()

    def listing(self, *recipients):
        return [
            dict(to=to, subject="Sign in", body="code 12345678 and a link")
            for to in recipients
        ]

    def test_one_mail_to_the_address_after_202_works_and_keeps_no_body(self):
        check = self.readiness.mail_check(202, self.listing(ADDRESS), ADDRESS)
        self.assertTrue(check["ok"])
        self.assertEqual(check["detail"], dict(start=202, messages=1, to=[ADDRESS]))
        self.assertNotIn("12345678", json.dumps(check))
        self.assertNotIn("Sign in", json.dumps(check))

    def test_no_mail_fails(self):
        self.assertFalse(self.readiness.mail_check(202, [], ADDRESS)["ok"])

    def test_a_mail_to_another_address_fails(self):
        self.assertFalse(
            self.readiness.mail_check(202, self.listing("other@example.test"), ADDRESS)[
                "ok"
            ]
        )

    def test_two_mails_fail(self):
        self.assertFalse(
            self.readiness.mail_check(202, self.listing(ADDRESS, ADDRESS), ADDRESS)[
                "ok"
            ]
        )

    def test_a_start_that_was_not_accepted_fails(self):
        self.assertFalse(
            self.readiness.mail_check(429, self.listing(ADDRESS), ADDRESS)["ok"]
        )

    def test_a_listing_that_is_not_a_list_fails(self):
        self.assertFalse(self.readiness.mail_check(202, {"to": ADDRESS}, ADDRESS)["ok"])


class Store(unittest.TestCase):
    def setUp(self):
        self.readiness = load_readiness()

    ROW = dict(sign_in_attempts=1, sent=1, refused=0, accounts=0, sessions=0)

    def test_one_queued_and_sent_mail_and_no_account_or_session_works(self):
        check = self.readiness.store_check(dict(self.ROW))
        self.assertTrue(check["ok"])
        self.assertEqual(check["detail"], self.ROW)

    def test_each_departure_fails(self):
        for name, value in (
            ("sign_in_attempts", 0),
            ("sent", 0),
            ("refused", 1),
            ("accounts", 1),
            ("sessions", 1),
        ):
            with self.subTest(name=name):
                self.assertFalse(
                    self.readiness.store_check(dict(self.ROW, **{name: value}))["ok"]
                )

    def test_no_row_fails(self):
        self.assertFalse(self.readiness.store_check(None)["ok"])

    def test_the_read_names_only_counts(self):
        sql = self.readiness.STORE_READ
        for never in (
            "sealed_recipient",
            "address",
            "code",
            "challenge_hash",
            "candidate_chain",
        ):
            self.assertNotIn(never, sql)


class LinkReads(unittest.TestCase):
    """Registry Proof's link reads, run once before any attendance: the
    judge's faults are kept as they are, and a read that raises fails the
    piece with its error, never stopping the rest of readiness."""

    def setUp(self):
        self.readiness = load_readiness()

    def test_no_faults_works(self):
        check = self.readiness.link_reads_check(lambda: [])
        self.assertIs(check["ok"], True)
        self.assertEqual(check["kind"], "behaviour")
        self.assertEqual(check["detail"]["faults"], [])

    def test_a_fault_fails_and_is_kept(self):
        check = self.readiness.link_reads_check(lambda: ["challenge row for the probe"])
        self.assertIs(check["ok"], False)
        self.assertEqual(check["detail"]["faults"], ["challenge row for the probe"])

    def test_a_read_that_raises_fails_with_its_error(self):
        def raising():
            raise AssertionError('server read-back exited 1: column "x" does not exist')

        check = self.readiness.link_reads_check(raising)
        self.assertIs(check["ok"], False)
        self.assertEqual(
            check["detail"]["faults"],
            ['a read failed: server read-back exited 1: column "x" does not exist'],
        )

    def store(self, **answers):
        """A link database as an unlinked ID finds it, unless told otherwise."""
        reads = self.readiness.link_steps.link.READS
        found = {
            reads["linked"]: dict(linked="0"),
            reads["membership"]: dict(membership="[]"),
            reads["assignments"]: dict(assignments="3"),
            reads["challenge"]: None,
            reads["person"]: None,
        }
        found.update({reads[name]: row for name, row in answers.items()})
        asked = []

        def read(sql, *args):
            asked.append(sql)
            return found[sql]

        return read, asked

    def test_readiness_runs_registry_proofs_judge_on_the_attended_reader(self):
        read, asked = self.store()
        with mock.patch.object(self.readiness, "LINK_READ", read):
            check = self.readiness.link_reads()
        self.assertIs(check["ok"], True)
        self.assertEqual(
            sorted(asked), sorted(self.readiness.link_steps.link.READS.values())
        )
        read, _ = self.store(person=dict(account_id="a", did_aw="d"))
        with mock.patch.object(self.readiness, "LINK_READ", read):
            self.assertIs(self.readiness.link_reads()["ok"], False)

    def test_the_reads_are_the_attended_paths_own(self):
        # The link step's reader: the same function, so the same database
        # and parameters as the attended path.
        self.assertIs(self.readiness.LINK_READ, self.readiness.link_steps.read)


if __name__ == "__main__":
    unittest.main()
