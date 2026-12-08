#!/usr/bin/env python3
"""The installed-journeys lane's admitted release pair: checked against its pins, then staged read-only.

    stage_installed_pair.py SOURCE DEST

SOURCE is the pair as the gate's pair transport delivered it (AWEB_GATE_PAIR_DIR): the archive, aweb-release-pair
and build-receipt.json. The receipt must match AWEB_GATE_PAIR_RECEIPT_SHA256; the archive and installer it names
must match AWEB_GATE_PAIR_ARCHIVE_SHA256 and AWEB_GATE_PAIR_INSTALLER_SHA256 and the receipt's own record of them;
and the receipt must name AWEB_GATE_PAIR_EXECUTABLE_SHA256. Only then are exactly those three files copied to DEST
(which must not exist), read-only, the installer executable, and checked again. Standard library only: the gate
wrapper runs it before any lane.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

PINS = {
    "archive": "AWEB_GATE_PAIR_ARCHIVE_SHA256",
    "installer": "AWEB_GATE_PAIR_INSTALLER_SHA256",
    "receipt": "AWEB_GATE_PAIR_RECEIPT_SHA256",
    "executable": "AWEB_GATE_PAIR_EXECUTABLE_SHA256",
}


class PairRefused(RuntimeError):
    """The pair is not the admitted one."""


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def admitted_pair(pair_dir: Path, environ=os.environ) -> dict:
    """The pair's three files, each matching its pin; the archive and installer are the ones the receipt names."""
    receipt_path = pair_dir / "build-receipt.json"
    pins = {}
    for name, variable in PINS.items():
        pin = environ.get(variable, "")
        if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin):
            raise PairRefused(f"{variable} is not one sha256")
        pins[name] = pin
    if sha256(receipt_path) != pins["receipt"]:
        raise PairRefused("build-receipt.json does not match its pin")
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    archive, installer = pair_dir / receipt["archive"], pair_dir / receipt["installer"]
    for name, path in (("archive", archive), ("installer", installer)):
        if (
            path.parent != pair_dir
            or sha256(path) != pins[name]
            or receipt[f"{name}_sha256"] != pins[name]
        ):
            raise PairRefused(f"the {name} does not match its pin and the receipt")
    if receipt["executable_sha256"] != pins["executable"]:
        raise PairRefused("the receipt does not name the pinned executable")
    return {
        "archive": archive,
        "installer": installer,
        "receipt": receipt_path,
        "pins": pins,
        "version": receipt["version"],
        "source_revision": receipt["framework"]["source_revision"],
    }


def stage(source: Path, dest: Path, environ=os.environ) -> dict:
    pair = admitted_pair(source, environ)
    dest.mkdir(parents=True)
    for name, mode in (("archive", 0o444), ("installer", 0o555), ("receipt", 0o444)):
        copied = dest / pair[name].name
        shutil.copyfile(pair[name], copied)
        os.chmod(copied, mode)
    os.chmod(dest, 0o555)
    return admitted_pair(dest, environ)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: stage_installed_pair.py SOURCE DEST")
    try:
        staged = stage(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
    except (PairRefused, OSError, ValueError, KeyError) as error:
        raise SystemExit(f"the installed pair was not staged: {error}") from None
    print(
        f"installed pair staged: {staged['version']} from {staged['source_revision']}"
    )
