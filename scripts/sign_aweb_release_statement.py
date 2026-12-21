#!/usr/bin/env python3
"""Run with ykman script: sign an aweb release statement using PIV slot 9c.

Copied from the aw release series' cli/go/sign_release_statement.py
(agents/aweb-protocol-expert-install 46533bce5e) for the aweb client
(docs/release.md, "Signing the aweb client"): the statement is
aweb-release-statement-v1, checked here as scripts/aweb-release-verify.cjs
checks it, and the signature is verified with cryptography before it is
written.
"""

import argparse
from getpass import getpass
from pathlib import Path
import re
import sys

STATEMENT = re.compile(
    rb"aweb-release-statement-v1\n"
    rb"version=(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?\n"
    rb"source_commit=([0-9a-f]{40}|[0-9a-f]{64})\n"
    rb"manifest_sha256=[0-9a-f]{64}\n"
)
MAX_STATEMENT_BYTES = 256


def parse_statement(statement):
    """Refuse anything but one aweb release statement, as the installer does."""
    if len(statement) > MAX_STATEMENT_BYTES or not STATEMENT.fullmatch(statement):
        raise ValueError("this is not an aweb-release-statement-v1 statement")


def verify_statement_signature(*, public, signed, statement):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if len(signed) != 64:
        raise ValueError("the device returned a signature that is not 64 bytes")
    Ed25519PublicKey.from_public_bytes(public).verify(signed, statement)


def sign_statement(*, serial, public_key_path, statement_path, signature_path):
    """Sign statement_path, as docs/release.md's operator steps say."""
    statement = statement_path.read_bytes()
    parse_statement(statement)
    public_bytes = public_key_path.read_bytes()
    if signature_path.exists():
        raise FileExistsError(f"{signature_path} exists; choose a new output file")
    # File and statement guards precede optional SDK imports and device access.
    from cryptography.hazmat.primitives import serialization
    from ykman.device import list_all_devices
    from yubikit.core.smartcard import SmartCardConnection
    from yubikit.piv import KEY_TYPE, PIN_POLICY, SLOT, TOUCH_POLICY, PivSession

    public = serialization.load_pem_public_key(public_bytes)
    if KEY_TYPE.from_public_key(public) is not KEY_TYPE.ED25519:
        raise ValueError("expected an Ed25519 public key")
    devices = [device for device, info in list_all_devices() if info.serial == serial]
    if len(devices) != 1:
        raise ValueError("expected exactly one device with the requested serial")
    with devices[0].open_connection(SmartCardConnection) as connection:
        session = PivSession(connection)
        if session.version < (5, 7, 0):
            raise ValueError("release signing requires firmware 5.7 or later")
        metadata = session.get_slot_metadata(SLOT.SIGNATURE)
        if (
            metadata.key_type is not KEY_TYPE.ED25519
            or not metadata.generated
            or metadata.pin_policy is not PIN_POLICY.ALWAYS
            or metadata.touch_policy is not TOUCH_POLICY.ALWAYS
        ):
            raise ValueError("slot 9c must be on-device Ed25519 with PIN/touch ALWAYS")
        if metadata.public_key.public_bytes_raw() != public.public_bytes_raw():
            raise ValueError("slot 9c public key differs from the selected public file")
        print(
            f"Device serial: {serial}; PIV slot 9c; exact statement ({len(statement)} bytes):"
        )
        print(statement.decode("ascii"), end="")
        if (
            input(
                "Compare these lines with the staged release; type SIGN to continue: "
            )
            != "SIGN"
        ):
            raise ValueError("signing cancelled")
        session.verify_pin(getpass("PIV PIN (different from FIDO2/OpenPGP): "))
        print("Touch this YubiKey to sign the displayed statement.", flush=True)
        signature = session.sign(
            slot=SLOT.SIGNATURE,
            key_type=KEY_TYPE.ED25519,
            message=statement,
            hash_algorithm=None,
        )
        verify_statement_signature(
            public=public.public_bytes_raw(), signed=signature, statement=statement
        )
        with signature_path.open("xb") as output:
            output.write(signature)
    print(f"Wrote verified raw Ed25519 signature to {signature_path}")


class SigningArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def main():
    parser = SigningArgumentParser(description=__doc__)
    parser.add_argument("--serial", type=int, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--statement", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    args = None
    try:
        args = parser.parse_args()
        sign_statement(
            serial=args.serial,
            public_key_path=args.public_key,
            statement_path=args.statement,
            signature_path=args.signature,
        )
        return 0
    except (Exception, KeyboardInterrupt) as error:
        # One failed command stops the ceremony (docs/release.md). This CLI
        # boundary also handles SDK/import/PIN errors without retries.
        context = (
            f"statement {args.statement} on device {args.serial}, PIV slot 9c"
            if args is not None
            else "release signing arguments"
        )
        reason = str(error) or "operation cancelled"
        print(f"Cannot sign {context}: {reason}.", file=sys.stderr)
        print(
            "Stop and get this error reviewed by the release maintainer before retrying. "
            "Do not guess PINs, regenerate keys or change device configuration.",
            file=sys.stderr,
        )
        return 1


# ykman script executes a namespace without __name__ or __file__.
raise SystemExit(main())
