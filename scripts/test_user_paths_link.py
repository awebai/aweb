"""The ID-link journey's pieces on the link entry's stack
(scripts/e2e/user_paths_link.py): the native link step a person runs after the
attended person steps, how its answer is judged, and the client container's
checks of the service origin before anyone attends.

The step is held to the native client exactly as the person steps are
(test_user_paths_person.py). The origin checks run against a real local https
server under a CA made for the test.
"""

import http.server
import json
import os
import socket
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import test_user_paths_person as person

ROOT = person.ROOT


def load_link():
    saved = os.environ.get("AWEB_BIN")
    os.environ["AWEB_BIN"] = "/unused"
    try:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "user_paths_link", ROOT / "scripts/e2e/user_paths_link.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if saved is None:
            del os.environ["AWEB_BIN"]
        else:
            os.environ["AWEB_BIN"] = saved


link = load_link()
lane = link.lane

PERSON = "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w"
ORIGIN = "https://link.localhost:8443"


def link_values():
    values = person.example_values()
    values.update(person=PERSON)
    return values


class LinkStepTests(unittest.TestCase):
    def test_the_person_steps_end_with_the_registered_person(self):
        names = [step["name"] for step in link.LINK_PERSON_STEPS]
        self.assertEqual(
            names,
            [step["name"] for step in lane.PERSON_STEPS[: len(names)]],
        )
        self.assertEqual(names[-1], "person imports and registers their certificate")

    def test_the_link_step_is_the_persons_own_native_command(self):
        step = link.LINK_STEP
        self.assertEqual(step["actor"], "person")
        self.assertTrue(step["attended"])
        self.assertEqual(step["argv"][:3], ["id", "human", "link"])
        self.assertIn("--json", step["argv"])
        self.assertNotIn("passphrase", " ".join(step["argv"]).lower())

    def test_every_placeholder_is_known_before_the_link_step(self):
        known = set(lane.PERSON_STEP_INPUTS)
        for step in link.LINK_PERSON_STEPS:
            known |= set(step["keep"])
        step = link.LINK_STEP
        used = set()
        for part in step["argv"] + step["sees"] + [step["signs"]["operation"]]:
            used |= person.placeholders(part)
        self.assertEqual(used - known, set())

    def test_the_link_step_keeps_fields_of_the_native_link_output(self):
        fields = person.output_fields(link.LINK_STEP["output"])
        self.assertEqual(fields, {"status", "service", "account", "address", "did_aw"})
        self.assertEqual(set(link.LINK_STEP["keep"].values()), fields)

    def test_what_the_person_sees_is_the_native_clients_text(self):
        source = person.native_source()
        step = link.LINK_STEP
        for text in step["sees"] + [step["signs"]["operation"]]:
            for literal in person.PLACEHOLDER.split(text)[::2]:
                literal = literal.strip(" .")
                if literal:
                    self.assertIn(literal, source, text)

    def test_the_filled_link_step_parses_against_the_heads_aweb(self):
        filled = lane.filled_person_step(link.LINK_STEP, link_values())
        with tempfile.TemporaryDirectory() as directory:
            aweb = Path(directory) / "aweb"
            subprocess.run(
                ["go", "build", "-o", str(aweb), "./cmd/aweb"],
                cwd=ROOT / "cli/go/aweb",
                check=True,
                capture_output=True,
                timeout=600,
            )
            result = subprocess.run(
                [str(aweb), *filled["argv"], "--help"],
                env={"PATH": os.environ["PATH"], "HOME": directory},
                capture_output=True,
                text=True,
                timeout=30,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Propose the self-held person", result.stdout)


class LinkAnswerTests(unittest.TestCase):
    def pending(self, **changed):
        answer = dict(
            status="pending",
            service=ORIGIN,
            account="acct_example",
            address="person@example.test",
            did_aw=PERSON,
        )
        answer.update(changed)
        return json.dumps(answer)

    def faults(self, stdout):
        return link.pending_faults(stdout, ORIGIN, PERSON, "acct_example")

    def test_the_pending_proposal_of_this_person_to_this_account(self):
        self.assertEqual(self.faults(self.pending()), [])

    def test_any_other_pending_answer_is_a_fault(self):
        for field, other in [
            ("status", "linked"),
            ("service", "https://other.localhost:8443"),
            ("account", "acct_other"),
            ("address", ""),
            ("address", None),
            ("did_aw", "did:aw:other"),
        ]:
            with self.subTest(field=field, other=other):
                self.assertNotEqual(self.faults(self.pending(**{field: other})), [])

    def test_a_pending_answer_with_another_or_a_missing_field_is_a_fault(self):
        answer = json.loads(self.pending())
        answer["linked"] = True
        self.assertNotEqual(self.faults(json.dumps(answer)), [])
        answer = json.loads(self.pending())
        del answer["address"]
        self.assertNotEqual(self.faults(json.dumps(answer)), [])

    def test_a_refusal_is_not_pending(self):
        refused = json.dumps(dict(error=dict(code="challenge_unknown", message="m")))
        self.assertNotEqual(self.faults(refused), [])
        self.assertNotEqual(self.faults(""), [])


PERSON_KEY = "did:key:z6Mkp2o8wPSdEFHyxnFbci7jjoK5LEFcQNF8Tv7gCs2uy1pm"
ACCOUNT = "0b6f6c1e-9a52-4c39-9d3e-1f0f8f9c2a11"


def unlinked(**changed):
    state = dict(
        linked="0",
        membership='[["crew:x.test", "k", "d", "human", null]]',
        assignments="3",
    )
    state.update(changed)
    return state


def challenge(**changed):
    row = dict(
        account_id=ACCOUNT,
        candidate_did_key=PERSON_KEY,
        arrived_at="2026-12-06 10:00:00+00",
        decided_at=None,
    )
    row.update(changed)
    return row


class LinkReadbackTests(unittest.TestCase):
    def test_no_read_selects_the_code_hash_or_the_carried_chain(self):
        for sql in link.READS.values():
            self.assertNotIn("challenge_hash", sql)
            self.assertNotIn("candidate_chain", sql)
            self.assertNotIn("*", sql.replace("count(*)", ""))

    def test_the_reads_are_one_row_each_keyed_by_the_person(self):
        calls = []

        def read(sql, *args):
            calls.append((sql, args))
            return dict(linked="0", membership="[]", assignments="0")

        state = link.unlinked_state(read, PERSON, PERSON_KEY)
        self.assertEqual(set(state), {"linked", "membership", "assignments"})
        for sql, args in calls:
            if "$1" in sql:
                self.assertEqual(args[0], PERSON)
            if "$2" in sql:
                self.assertEqual(args[1], PERSON_KEY)

    def test_before_the_link_the_person_is_linked_nowhere(self):
        self.assertEqual(link.before_faults(unlinked()), [])
        self.assertNotEqual(link.before_faults(unlinked(linked="1")), [])

    def test_the_arrival_is_this_persons_key_for_the_issuing_account(self):
        self.assertEqual(link.arrival_faults(challenge(), ACCOUNT, PERSON_KEY), [])
        for row in [
            None,
            challenge(account_id="another"),
            challenge(candidate_did_key="did:key:another"),
            challenge(arrived_at=None),
            challenge(decided_at="2026-12-06 10:01:00+00"),
        ]:
            with self.subTest(row=row):
                self.assertNotEqual(link.arrival_faults(row, ACCOUNT, PERSON_KEY), [])

    def test_a_confirmed_link_is_this_person_at_the_proposed_account_and_adds_no_membership(
        self,
    ):
        decided = challenge(decided_at="2026-12-06 10:01:00+00")
        person = dict(
            account_id=ACCOUNT,
            did_aw=PERSON,
            issuer_domain="x.test",
            linked_at="2026-12-06 10:01:00+00",
        )
        before, after = unlinked(), unlinked(linked="1")
        self.assertEqual(
            link.confirmed_faults(decided, person, before, after, PERSON, ACCOUNT), []
        )
        for args in [
            (challenge(), person, before, after),
            (decided, None, before, after),
            (decided, dict(person, account_id="another"), before, after),
            (decided, dict(person, did_aw="did:aw:another"), before, after),
            (decided, person, before, unlinked(linked="1", membership="[]")),
            (decided, person, before, unlinked(linked="1", assignments="4")),
            # The decided challenge names another account than the proposal.
            (dict(decided, account_id="another"), person, before, after),
            # Both final rows moved together to an account nobody proposed.
            (
                dict(decided, account_id="another"),
                dict(person, account_id="another"),
                before,
                after,
            ),
        ]:
            with self.subTest(args=args):
                self.assertNotEqual(link.confirmed_faults(*args, PERSON, ACCOUNT), [])


class LinkReadinessTests(unittest.TestCase):
    """ready_faults runs every link read once, before anyone attends, for an
    ID nobody linked: the statements execute against the real schema."""

    def reader(self, **answers):
        calls = []
        rows = dict(
            linked=dict(linked="0"),
            membership=dict(membership="[]"),
            assignments=dict(assignments="0"),
            challenge=None,
            person=None,
        )
        rows.update(answers)
        by_sql = {sql: name for name, sql in link.READS.items()}

        def read(sql, *args):
            calls.append((by_sql[sql], args))
            return rows[by_sql[sql]]

        return read, calls

    def test_every_read_runs_once_for_a_fresh_unlinked_id(self):
        read, calls = self.reader()
        self.assertEqual(link.ready_faults(read), [])
        self.assertEqual(sorted(name for name, _ in calls), sorted(link.READS))
        probes = {args[0] for _, args in calls if args}
        self.assertEqual(len(probes), 1)
        probe = probes.pop()
        self.assertRegex(probe, r"^did:aw:[1-9A-HJ-NP-Za-km-z]+$")
        for name, args in calls:
            if name == "membership":
                self.assertRegex(args[1], r"^did:key:z[1-9A-HJ-NP-Za-km-z]+$")
        again, later = self.reader()
        link.ready_faults(again)
        self.assertNotIn(probe, {args[0] for _, args in later if args})

    def test_an_answer_an_unlinked_id_cannot_have_is_a_fault(self):
        for name, row in [
            ("linked", dict(linked="1")),
            ("membership", dict(membership='[["t", "k", "d", "human", null]]')),
            ("assignments", dict(assignments="many")),
            ("challenge", dict(account_id="a")),
            ("person", dict(account_id="a")),
        ]:
            with self.subTest(name=name):
                read, _ = self.reader(**{name: row})
                self.assertNotEqual(link.ready_faults(read), [])

    def test_a_read_that_raises_reaches_the_caller(self):
        def read(sql, *args):
            if sql == link.READS["person"]:
                raise RuntimeError("column does not exist")
            return self.reader()[0](sql, *args)

        with self.assertRaisesRegex(RuntimeError, "column does not exist"):
            link.ready_faults(read)


def mint(directory, name):
    """A CA made for the test and a leaf for name, as files in directory."""
    d = Path(directory)

    def run(*args):
        subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)

    run(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=link test CA",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign",
    )
    run(
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        f"/CN={name}",
        "-keyout",
        "leaf.key",
        "-out",
        "leaf.csr",
    )
    (d / "leaf.ext").write_text(
        f"subjectAltName=DNS:{name}\nextendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
    )
    run(
        "x509",
        "-req",
        "-in",
        "leaf.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        "leaf.ext",
        "-out",
        "leaf.pem",
    )
    return d / "ca.pem", d / "leaf.pem", d / "leaf.key"


class Service(http.server.BaseHTTPRequestHandler):
    """Answers as the test tells it: GET / with 200, POST /auth/id-link with
    the status, body and headers in `answer`."""

    answer = dict(
        status=401,
        body=b'{"code":"request_unauthenticated"}',
        headers={"Cache-Control": "no-store"},
    )

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        answer = type(self).answer
        if self.path != "/auth/id-link":
            answer = dict(status=404, body=b"{}", headers={})
        self.send_response(answer["status"])
        for name, value in answer["headers"].items():
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer["body"])))
        self.end_headers()
        self.wfile.write(answer["body"])

    def log_message(self, *args):
        pass


def outward_address():
    """This machine's own non-loopback IPv4 address, or None."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
        except OSError:
            return None
        address = probe.getsockname()[0]
    return None if address.startswith("127.") else address


def serve(directory, name, bind):
    """An https stand-in for the link service under a CA made for the test,
    with a leaf for name, listening on bind. -> server, CA path."""
    ca, leaf, key = mint(directory, name)
    server = http.server.ThreadingHTTPServer((bind, 0), Service)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(leaf, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, ca


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class OriginCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.server, cls.ca = serve(cls.directory.name, "localhost", "127.0.0.1")
        cls.origin = f"https://localhost:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.directory.cleanup()

    def setUp(self):
        Service.answer = dict(
            status=401,
            body=b'{"code":"request_unauthenticated"}',
            headers={"Cache-Control": "no-store"},
        )

    def trusting(self):
        """The run's trust as the client container holds it: the run CA in
        the store the check verifies with. Here that store is the test CA."""
        return ssl.create_default_context(cafile=str(self.ca))

    def test_a_trusted_origin_that_refuses_an_unsigned_link_passes(self):
        faults = link.origin_faults(self.origin, context=self.trusting())
        self.assertEqual(faults, [])

    def test_an_origin_outside_the_trust_store_fails(self):
        faults = link.origin_faults(self.origin)
        self.assertTrue(any("TLS" in fault for fault in faults), faults)

    def test_an_unsigned_link_that_is_not_refused_exactly_fails(self):
        for answer in [
            dict(
                status=202,
                body=b'{"code":"confirm_in_browser"}',
                headers={"Cache-Control": "no-store"},
            ),
            dict(
                status=401,
                body=b'{"code":"request_unauthenticated","x":1}',
                headers={"Cache-Control": "no-store"},
            ),
            dict(status=401, body=b'{"code":"request_unauthenticated"}', headers={}),
            dict(
                status=403,
                body=b'{"code":"not_a_person"}',
                headers={"Cache-Control": "no-store"},
            ),
            dict(
                status=200,
                body=b'{"code":"request_unauthenticated"}',
                headers={"Cache-Control": "no-store"},
            ),
        ]:
            with self.subTest(answer=answer):
                Service.answer = answer
                self.assertNotEqual(
                    link.origin_faults(self.origin, context=self.trusting()), []
                )

    def test_the_check_refuses_a_trust_override_in_the_container(self):
        for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
            with self.subTest(name=name):
                with self.assertRaises(SystemExit):
                    link.system_store_only({name: "/x", "PATH": "/bin"})
        link.system_store_only({"PATH": "/bin"})


@unittest.skipUnless(
    shutil.which("openssl") and outward_address(),
    "needs openssl and a non-loopback address",
)
class OriginResolutionTests(unittest.TestCase):
    """The stack names its service link.localhost, which its DNS gives the
    service container's address. The check must reach the name where the
    system resolver puts it, as the native client does (Go's resolver asks
    DNS for *.localhost), not shortcut it to its own loopback as curl does
    (readiness run-2's first failure)."""

    NAME = "link-check.localhost"

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.address = outward_address()
        cls.server, cls.ca = serve(cls.directory.name, cls.NAME, cls.address)
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.directory.cleanup()

    def setUp(self):
        Service.answer = dict(
            status=401,
            body=b'{"code":"request_unauthenticated"}',
            headers={"Cache-Control": "no-store"},
        )

    def test_the_origin_is_reached_where_the_system_resolver_puts_its_name(self):
        real = socket.getaddrinfo

        def resolver(host, *args, **kwargs):
            if host == self.NAME:
                host = self.address
            return real(host, *args, **kwargs)

        with mock.patch("socket.getaddrinfo", resolver):
            faults = link.origin_faults(
                f"https://{self.NAME}:{self.port}",
                context=ssl.create_default_context(cafile=str(self.ca)),
            )
        self.assertEqual(faults, [])


if __name__ == "__main__":
    unittest.main()
