"""scripts/sign_aweb_release_statement.py without a device: it signs only an
aweb release statement, the one the publisher writes, and writes a signature
only when it verifies. Runs in the server project, which has cryptography:

    uv run --project server python -m unittest scripts/test_sign_aweb_release_statement.py
"""

from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

SCRIPTS = Path(__file__).resolve().parent


def load():
    # ykman script runs the file as a namespace; so does this, without main().
    source = (SCRIPTS / "sign_aweb_release_statement.py").read_text()
    namespace = {}
    exec(
        compile(source.replace("raise SystemExit(main())", ""), "sign", "exec"),
        namespace,
    )
    return namespace


class SignAwebReleaseStatementTests(unittest.TestCase):
    def setUp(self):
        self.signer = load()

    def publisher_statement(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "checksums.txt").write_text("")
            subprocess.run(
                [
                    "node",
                    str(SCRIPTS / "aweb-release-manifest.mjs"),
                    "create",
                    "--dir",
                    directory,
                    "--version",
                    "0.0.1",
                    "--commit",
                    "a" * 40,
                ],
                check=True,
            )
            return Path(directory, "release-statement.txt").read_bytes()

    def test_the_publishers_statement_is_accepted_and_nothing_else(self):
        statement = self.publisher_statement()
        self.signer["parse_statement"](statement)
        for other in (
            statement.replace(b"aweb-release-statement-v1", b"aw-release-statement-v1"),
            statement + b"x",
            statement.replace(b"version=0.0.1", b"version=v0.0.1"),
            statement.replace(b"\n", b"\r\n"),
            statement + b"y" * 256,
        ):
            with self.assertRaises(ValueError):
                self.signer["parse_statement"](other)

    def test_a_signature_is_kept_only_when_it_verifies_the_statement(self):
        statement = self.publisher_statement()
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes_raw()
        verify = self.signer["verify_statement_signature"]
        verify(public=public, signed=key.sign(statement), statement=statement)
        with self.assertRaises(InvalidSignature):
            verify(
                public=public,
                signed=key.sign(statement),
                statement=statement.replace(b"0.0.1", b"0.0.2"),
            )
        with self.assertRaises(InvalidSignature):
            verify(
                public=Ed25519PrivateKey.generate().public_key().public_bytes_raw(),
                signed=key.sign(statement),
                statement=statement,
            )
        with self.assertRaises(ValueError):
            verify(public=public, signed=key.sign(statement)[:63], statement=statement)

    def test_an_existing_signature_file_is_refused_before_any_device_is_opened(self):
        with tempfile.TemporaryDirectory() as directory:
            statement = Path(directory, "release-statement.txt")
            statement.write_bytes(self.publisher_statement())
            public = Path(directory, "public.pem")
            public.write_text("not read")
            signature = Path(directory, "raw-signature")
            signature.write_bytes(b"kept")
            with self.assertRaises(FileExistsError):
                self.signer["sign_statement"](
                    serial=1,
                    public_key_path=public,
                    statement_path=statement,
                    signature_path=signature,
                )
            self.assertEqual(signature.read_bytes(), b"kept")


if __name__ == "__main__":
    unittest.main()
