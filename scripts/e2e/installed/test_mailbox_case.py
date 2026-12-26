"""Controls for mailbox_case.py's judges and its mail read. The samples are Registry Proof's shapes (ce0f38cc) and
the verifier's own mail template (mailbox-verifier/src/aweb_mailbox_verifier/mail.py:41-46 at aweb 90dab1b3,
copied below), never the journey's output.

    python3 -B controls_mailbox_case.py
"""

import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

import mailbox_case as m

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import installed_world as world  # noqa: E402

KV = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
PERSON = "did:aw:7Hx2kQe9Lm3PzR"
FP = "0123abcd-4567ef01-89abcdef-01234567"  # id_certificate_request.py:218-225: 4 x 8 lower-case hex
INV_ID = "inv_01"


def mail_text(issuer: str, code: str, fingerprint: str) -> str:
    # mail.py:41-46 at 90dab1b3, unchanged.
    return (
        f"Your code for {issuer} is {code}\n\n"
        f"It confirms this address for the key with fingerprint {fingerprint}.\n"
        "Enter it only in your own terminal, and only if that fingerprint is the\n"
        "one your client shows. If you did not ask for it, ignore this mail.\n"
    )


def invitation(**over):
    answer = {
        "status": "invited",
        "invitation": "aweb_id_invitation_v1_x",
        "issuer": m.H,
        "invitation_id": INV_ID,
        "domain": m.D,
        "recipient": "bob@bob-mail.test",
        "policy": "verified_email",
        "verifier": m.B,
        "expires_at": "2026-12-09T00:00:00Z",
        "name": "bob",
        "show_command": "aweb id invite show i-1",
    }
    answer.update(over)
    return answer


def enrolled(**over):
    answer = {
        "status": "registered",
        "id": PERSON,
        "did_key": KV,
        "fingerprint": FP,
        "domain": m.D,
        "issuer": m.H,
        "invitation_id": INV_ID,
        "request_id": "req_1",
        "registration": "registered",
        "registered_at": "2026-12-08T11:00:00Z",
        "address": f"{m.D}/bob",
    }
    answer.update(over)
    return answer


class Judges(unittest.TestCase):
    def refuses(self, fn, *args):
        with self.assertRaises(m.Refused):
            fn(*args)

    def test_the_verifier_key_is_exactly_one_did_key(self):
        self.assertEqual(m.check_verifier_key({"did_key": KV}), KV)
        self.refuses(m.check_verifier_key, {"did_key": KV, "extra": 1})
        self.refuses(m.check_verifier_key, {"did_key": "z6Mk"})

    def test_the_controller_record_names_the_holder_key_and_registry(self):
        self.assertEqual(
            m.awid_txt(KV, "https://api.awdid.org"),
            f"awid=v1; controller={KV}; registry=https://api.awdid.org;",
        )

    def test_the_invitation_is_exactly_registry_proof_s_fields(self):
        self.assertEqual(
            m.check_invitation(invitation(), 0, "bob@bob-mail.test"),
            ("aweb_id_invitation_v1_x", INV_ID),
        )
        for bad in (
            invitation(policy="verified-email"),
            invitation(verifier=m.B + "/"),
            invitation(issuer="x"),
            invitation(recipient="Bob@Bob-Mail.test"),
            {**invitation(), "extra": 1},
            invitation(status=""),
            invitation(status="pending"),
        ):
            self.refuses(m.check_invitation, bad, 0, "bob@bob-mail.test")
        self.refuses(m.check_invitation, invitation(), 1, "bob@bob-mail.test")

    def test_the_mail_gives_its_one_code_and_fingerprint(self):
        self.assertEqual(
            m.mail_code(mail_text(m.H, "012345678901", FP)), ("012345678901", FP)
        )
        self.refuses(m.mail_code, mail_text("https://other.test", "012345678901", FP))
        self.refuses(m.mail_code, mail_text(m.H, "01234567890", FP))
        self.refuses(
            m.mail_code,
            mail_text(m.H, "012345678901", FP) + mail_text(m.H, "111111111111", FP),
        )
        # As stored, a mail's lines end in CRLF; the decoded Text may keep them.
        self.assertEqual(
            m.mail_code(mail_text(m.H, "012345678901", FP).replace("\n", "\r\n")),
            ("012345678901", FP),
        )
        # A fingerprint of another shape is not the one the client shows.
        self.refuses(m.mail_code, mail_text(m.H, "012345678901", "SHA256:ab12cd34"))
        # A quoted-printable soft break left in the text (the raw source, not the decoded Text) is refused.
        broken = mail_text(m.H, "012345678901", FP).replace("89abcdef", "89abc=\ndef")
        self.refuses(m.mail_code, broken)

    def test_only_the_verifier_s_mails_to_the_address_count(self):
        listing = {
            "messages": [
                {
                    "ID": "2",
                    "From": {"Address": m.MAIL_FROM},
                    "To": [{"Address": "bob@bob-mail.test"}],
                    "Subject": m.SUBJECT,
                },
                {
                    "ID": "1",
                    "From": {"Address": m.MAIL_FROM},
                    "To": [{"Address": "other@bob-mail.test"}],
                    "Subject": m.SUBJECT,
                },
            ]
        }
        self.assertEqual(
            [x["ID"] for x in m.mails_to(listing, "bob@bob-mail.test")], ["2"]
        )
        forged = {
            "messages": [
                {
                    "ID": "3",
                    "From": {"Address": "x@y"},
                    "To": [{"Address": "bob@bob-mail.test"}],
                    "Subject": m.SUBJECT,
                }
            ]
        }
        self.refuses(m.mails_to, forged, "bob@bob-mail.test")

    def test_the_registered_answer_is_exactly_its_fields_with_the_mailed_fingerprint(
        self,
    ):
        self.assertEqual(m.check_enrolled(enrolled(), 0, PERSON, INV_ID, FP), "req_1")
        for bad in (
            enrolled(fingerprint="SHA256:other"),
            enrolled(registration="pending"),
            enrolled(issuer=m.B),
            {**enrolled(), "waiting_for": "issuer"},
            enrolled(id="did:aw:other"),
            enrolled(invitation_id="inv_02"),
        ):
            self.refuses(m.check_enrolled, bad, 0, PERSON, INV_ID, FP)
        self.refuses(m.check_enrolled, enrolled(), 2, PERSON, INV_ID, FP)

    def test_pending_waits_for_the_issuer_with_every_field_but_the_registration(self):
        good = {
            k: v
            for k, v in enrolled(status="pending").items()
            if k not in ("registration", "registered_at", "address")
        }
        good["waiting_for"] = "issuer"
        self.assertEqual(m.check_pending(good, 0, PERSON, INV_ID, FP), "req_1")
        for bad in (
            {**good, "waiting_for": "verifier"},
            {**good, "registration": "registered"},
            {**good, "fingerprint": "SHA256:other"},
            {**good, "issuer": m.B},
            {**good, "invitation_id": "x"},
            {k: v for k, v in good.items() if k != "did_key"},
            {**good, "status": "registered"},
        ):
            self.refuses(m.check_pending, bad, 0, PERSON, INV_ID, FP)
        self.refuses(m.check_pending, good, 2, PERSON, INV_ID, FP)

    def test_a_refusal_is_exit_2_and_one_coded_error(self):
        m.check_refusal(
            {"error": {"code": "mailbox_invalid_signature", "message": "x"}},
            2,
            "mailbox_invalid_signature",
        )
        self.refuses(
            m.check_refusal,
            {"error": {"code": "mailbox_invalid_signature", "message": "x"}},
            1,
            "mailbox_invalid_signature",
        )
        self.refuses(
            m.check_refusal,
            {"error": {"code": "other", "message": "x"}},
            2,
            "mailbox_invalid_signature",
        )
        self.refuses(
            m.check_refusal,
            {"error": {"code": "mailbox_invalid_signature"}},
            2,
            "mailbox_invalid_signature",
        )

    def test_the_registry_read(self):
        m.check_current_key({"status": 200, "body": {"current_did_key": KV}}, KV)
        self.refuses(
            m.check_current_key,
            {"status": 200, "body": {"current_did_key": "did:key:zOther"}},
            KV,
        )
        self.refuses(m.check_current_key, {"status": 404, "body": {}}, KV)
        m.check_not_registered({"status": 404, "body": {"detail": "not found"}})
        self.refuses(
            m.check_not_registered, {"status": 200, "body": {"current_did_key": KV}}
        )
        for status in (400, 500, 502):
            self.refuses(m.check_not_registered, {"status": status, "body": "x"})

    def test_the_prompt_order(self):
        m.check_prompts(
            ["paste", "choose", "repeat", "unlock", "code", "unlock"],
            first=True,
            codes=1,
        )
        m.check_prompts(["paste", "unlock"], first=False, codes=0)
        m.check_prompts(
            ["paste", "choose", "repeat", "code", "code"], first=True, codes=2
        )
        for prompts, first, codes in (
            (["choose", "paste", "repeat", "code"], True, 1),
            (["paste", "repeat", "choose", "code"], True, 1),
            (["paste", "choose", "repeat"], True, 1),
            (["paste", "choose", "repeat", "code"], False, 1),
            (["paste", "code"], False, 0),
            (["paste", "unlock", "other"], False, 0),
        ):
            self.refuses(m.check_prompts, prompts, first, codes)

    def test_the_prompt_patterns_match_registry_proof_s_strings(self):
        import re

        self.assertTrue(re.search(m.PASTE, "Paste the invitation you were sent: "))
        found = re.search(
            m.CHOOSE,
            f"Choose a passphrase for your human key {PERSON} (at least 12 characters): ",
        )
        self.assertEqual(found.group(1), PERSON)
        self.assertTrue(
            re.search(
                m.UNLOCK, f"Sign as {PERSON} to x.\nPassphrase for that human key: "
            )
        )
        found = re.search(
            m.CODE,
            f"Enter the 12-digit code {m.B} mailed to bob@bob-mail.test; the mail names your "
            f"key fingerprint {FP}: ",
        )
        self.assertEqual(found.groups(), (m.B, "bob@bob-mail.test", FP))


class MailRead(unittest.TestCase):
    """Case.mail with its two Mailpit reads answered here: the code is returned, never written."""

    def test_the_code_is_never_written(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        code = "246813579024"
        answers = [
            {
                "status": 200,
                "body": {
                    "messages": [
                        {
                            "ID": "7",
                            "From": {"Address": m.MAIL_FROM},
                            "To": [{"Address": "bob@bob-mail.test"}],
                            "Subject": m.SUBJECT,
                        }
                    ]
                },
            },
            {"status": 200, "body": {"Text": mail_text(m.H, code, FP)}},
        ]
        calls = []
        journey = types.SimpleNamespace(
            calls=directory, step=0, network=lambda: ["--user", "1:1"]
        )

        def call(name, argv, stdin=None, binary=False):
            journey.step += 1
            calls.append((name, argv, binary))
            data = json.dumps(answers.pop(0)).encode()
            (directory / f"{journey.step:02d}-{name}.stdout").write_text(
                f"sha256 x length {len(data)}\n" if binary else data.decode(),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(
                argv, 0, data if binary else data.decode(), b""
            )

        journey.call = call
        case = m.Case.__new__(m.Case)
        case.j, case.state, case.project = (
            journey,
            {"image": "awid@sha256:" + "a" * 64},
            "p",
        )
        case.services = {"mail": world.mailpit_api(m.D)}
        found = case.mail("bob-mail", "bob@bob-mail.test")
        self.assertEqual(found, [{"id": "7", "code": code, "fingerprint": FP}])
        api = world.mailpit_api(m.D)
        self.assertEqual(
            [argv[-1] for _, argv, _ in calls],
            [api["messages"], api["message"].replace("{message_id}", "7")],
        )
        self.assertTrue(all(binary for _, _, binary in calls))
        for path in directory.iterdir():
            self.assertNotIn(code, path.read_text(encoding="utf-8"), path.name)


class OperatorRole(unittest.TestCase):
    """The operator's containers run as the host user that owns their private state, from the image's own
    environments, never through uv's cache."""

    def journey(self, directory):
        calls = []
        j = types.SimpleNamespace(
            calls=directory,
            step=0,
            fs=directory,
            network=lambda: ["--network", "n", "--user", "501:20"],
        )

        def call(name, argv, stdin=None, binary=False, timeout=600):
            j.step += 1
            calls.append((name, argv, timeout))
            return subprocess.CompletedProcess(
                argv,
                0,
                b'{"status": 200, "body": {"messages": []}}'
                if binary
                else '{"ready": true}',
                b"" if binary else "",
            )

        j.call = call
        return j, calls

    def case(self, directory):
        j, calls = self.journey(directory)
        case = m.Case.__new__(m.Case)
        case.j, case.image, case.state, case.project, case.serial = (
            j,
            "sha256:" + "b" * 64,
            {"image": "awid"},
            "p",
            0,
        )
        case.services = {
            "mail": world.mailpit_api(m.D),
            "hosts": {"mail": f"mail.{m.D}"},
        }
        return case, calls

    def test_operator_commands_run_as_the_state_owner_from_the_image_environment(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "holder").mkdir(mode=0o700)
        case, calls = self.case(directory)
        case.operator(
            "holder-init", "holder", [*m.HOLDER, "--state", "/holder/state", "init"]
        )
        argv = calls[0][1]
        self.assertEqual(argv[argv.index("--user") + 1], "501:20")
        self.assertIn("/src/key-holder/.venv/bin/aweb-key-holder", argv)
        self.assertNotIn("uv", argv)
        case.serve_verifier("verifier-serve", "holder")
        argv = calls[1][1]
        self.assertEqual(argv[argv.index("--user") + 1], "501:20")
        self.assertIn("/src/mailbox-verifier/.venv/bin/aweb-mailbox-verifier", argv)

    def test_state_must_be_the_runs_own_private_directory(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "own").mkdir(mode=0o700)
        m.owned_private(directory / "own")
        (directory / "open").mkdir(mode=0o755)
        with self.assertRaises(m.Refused):
            m.owned_private(directory / "open")
        with self.assertRaises(m.Refused):
            m.owned_private(Path("/usr"))
        # The same private directory, for a user who is not its owner, refuses on ownership alone.
        with self.assertRaises(m.Refused):
            m.owned_private(directory / "own", owner=os.getuid() + 1)
        with self.assertRaises(m.Refused):
            m.owned_private(directory / "missing")

    def test_an_operator_command_refuses_state_that_is_not_private(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "holder").mkdir(mode=0o755)
        case, calls = self.case(directory)
        with self.assertRaises(m.Refused):
            case.operator("holder-init", "holder", [*m.HOLDER, "init"])
        self.assertEqual(calls, [])

    def test_a_code_answer_s_reads_are_bounded_by_the_terminal_s_time_left(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        case, calls = self.case(directory)
        answer = case.mailed_code("bob-mail", "bob@bob-mail.test", 1)
        match = __import__("re").search(
            m.CODE,
            f"Enter the 12-digit code {m.B} mailed to bob@bob-mail.test; the "
            f"mail names your key fingerprint {FP}: ",
        )
        with self.assertRaises(m.Refused):  # no mail in the stand-in listing
            answer(match, 7.0)
        self.assertTrue(
            calls and all(0 < timeout <= 7.0 for _, _, timeout in calls), calls
        )


class Rules(unittest.TestCase):
    """Every passphrase rule is secret, the code is redacted, and nothing else is either."""

    def test_the_secrets_and_the_redaction(self):
        import ast

        tree = ast.parse(Path(m.__file__).read_text())
        rules = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "Rule"
        ]
        seen = {}
        for node in rules:
            name = node.args[0].value
            flags = {
                k.arg: k.value.value
                for k in node.keywords
                if k.arg in ("secret", "redact")
            }
            seen.setdefault(name, set()).add(
                (flags.get("secret", False), flags.get("redact", False))
            )
        self.assertEqual(
            seen,
            {
                "choose": {(True, False)},
                "repeat": {(True, False)},
                "unlock": {(True, False)},
                "paste": {(False, False)},
                "code": {(False, True)},
            },
        )


if __name__ == "__main__":
    unittest.main()
