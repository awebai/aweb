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
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest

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
    values.update(
        person=PERSON,
        origin=ORIGIN,
        account="acct_example",
        address="person@example.test",
    )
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
        known = set(lane.PERSON_STEP_INPUTS) | set(link.LINK_STEP_INPUTS)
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
        for field in link.LINK_STEP["keep"].values():
            self.assertIn(field, fields)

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

    def test_the_pending_proposal_of_this_person_to_this_account(self):
        self.assertEqual(link.pending_faults(self.pending(), link_values()), [])

    def test_any_other_pending_answer_is_a_fault(self):
        for field, other in [
            ("status", "linked"),
            ("service", "https://other.localhost:8443"),
            ("account", "acct_other"),
            ("address", "other@example.test"),
            ("did_aw", "did:aw:other"),
        ]:
            with self.subTest(field=field):
                self.assertNotEqual(
                    link.pending_faults(self.pending(**{field: other}), link_values()),
                    [],
                )

    def test_a_pending_answer_with_another_field_is_a_fault(self):
        answer = json.loads(self.pending())
        answer["linked"] = True
        self.assertNotEqual(link.pending_faults(json.dumps(answer), link_values()), [])

    def test_a_refusal_is_not_pending(self):
        refused = json.dumps(dict(error=dict(code="challenge_unknown", message="m")))
        self.assertNotEqual(link.pending_faults(refused, link_values()), [])
        self.assertNotEqual(link.pending_faults("", link_values()), [])

    def test_the_refusal_named_and_no_other(self):
        refused = json.dumps(dict(error=dict(code="challenge_unknown", message="m")))
        self.assertTrue(link.refused_as(refused, "challenge_unknown"))
        self.assertFalse(link.refused_as(refused, "not_a_person"))
        self.assertFalse(link.refused_as(self.pending(), "challenge_unknown"))
        self.assertFalse(link.refused_as("not json", "challenge_unknown"))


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


@unittest.skipUnless(
    shutil.which("openssl") and shutil.which("curl"), "needs openssl and curl"
)
class OriginCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.ca, leaf, key = mint(cls.directory.name, "localhost")
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Service)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(leaf, key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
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
        """The run's trust as the client container holds it: the CA in the
        store curl reads. Here that store is the test CA's file."""
        return dict(os.environ, CURL_CA_BUNDLE=str(self.ca))

    def test_a_trusted_origin_that_refuses_an_unsigned_link_passes(self):
        faults = link.origin_faults(self.origin, env=self.trusting())
        self.assertEqual(faults, [])

    def test_an_origin_outside_the_trust_store_fails(self):
        with tempfile.NamedTemporaryFile() as empty:
            env = dict(os.environ, CURL_CA_BUNDLE=empty.name)
            faults = link.origin_faults(self.origin, env=env)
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
                    link.origin_faults(self.origin, env=self.trusting()), []
                )

    def test_the_check_refuses_a_trust_override_in_the_container(self):
        for name in ("CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR"):
            with self.subTest(name=name):
                with self.assertRaises(SystemExit):
                    link.system_store_only({name: "/x", "PATH": "/bin"})
        link.system_store_only({"PATH": "/bin"})


if __name__ == "__main__":
    unittest.main()
