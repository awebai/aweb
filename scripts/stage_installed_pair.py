#!/usr/bin/env python3
"""The installed-journeys lane's admitted release pair: checked against its pins, then staged read-only.

    stage_installed_pair.py identity SOURCE
    stage_installed_pair.py stage SOURCE DEST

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
import subprocess
import sys

PINS = {
    "archive": "AWEB_GATE_PAIR_ARCHIVE_SHA256",
    "installer": "AWEB_GATE_PAIR_INSTALLER_SHA256",
    "receipt": "AWEB_GATE_PAIR_RECEIPT_SHA256",
    "executable": "AWEB_GATE_PAIR_EXECUTABLE_SHA256",
}


# What a pair is built from (build-aweb-dev-pair.sh).
BUILT_FROM = (
    "framework",
    "cli/go",
    "scripts/framework-bundle.mjs",
    "scripts/build-aweb-dev-pair.sh",
)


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
        "source_tree": receipt["framework"]["source_tree"],
        "bundle_sha256": receipt["framework"]["bundle_sha256"],
        "target": receipt["target"],
    }


def check_source(pair: dict, repo: Path) -> None:
    """PAIR was built from the source REPO's HEAD holds: everything in BUILT_FROM is the same in both commits."""
    revision = pair["source_revision"]

    def holds(commit: str, path: str) -> str:
        read = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", f"{commit}:{path}"],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        if read.returncode:
            raise PairRefused(f"{repo} has no {path} at {commit} {read.stderr.strip()}")
        return read.stdout.strip()

    changed = [p for p in BUILT_FROM if holds(revision, p) != holds("HEAD", p)]
    if changed:
        raise PairRefused(
            f"the pair was built from {revision}, whose {', '.join(changed)} is not this commit's"
        )


def manifest(pair: dict) -> dict:
    """The admitted pair's identity: its four pins and what its pinned receipt names of its source, framework
    bundle, target and version. Never its directory: where a pair is delivered is transport, not identity."""
    return {
        "archive_sha256": pair["pins"]["archive"],
        "installer_sha256": pair["pins"]["installer"],
        "receipt_sha256": pair["pins"]["receipt"],
        "executable_sha256": pair["pins"]["executable"],
        "bundle_sha256": pair["bundle_sha256"],
        "source_revision": pair["source_revision"],
        "source_tree": pair["source_tree"],
        "target": pair["target"],
        "version": pair["version"],
    }


def identity(pair_dir: Path, environ=os.environ) -> str:
    """One sha256 over the canonical manifest, for the gate's ledger key."""
    canonical = json.dumps(
        manifest(admitted_pair(pair_dir, environ)),
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def stage(source: Path, dest: Path, environ=os.environ) -> dict:
    pair = admitted_pair(source, environ)
    dest.mkdir(parents=True)
    for name, mode in (("archive", 0o444), ("installer", 0o555), ("receipt", 0o444)):
        copied = dest / pair[name].name
        shutil.copyfile(pair[name], copied)
        os.chmod(copied, mode)
    os.chmod(dest, 0o555)
    return admitted_pair(dest, environ)


def main(argv: list[str]) -> None:
    if len(argv) == 2 and argv[0] == "identity":
        print(identity(Path(argv[1]).resolve()))
    elif len(argv) == 3 and argv[0] == "stage":
        staged = stage(Path(argv[1]).resolve(), Path(argv[2]).resolve())
        print(
            f"installed pair staged: {staged['version']} from {staged['source_revision']}"
        )
    else:
        raise SystemExit(
            "usage: stage_installed_pair.py identity SOURCE | stage SOURCE DEST"
        )


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (PairRefused, OSError, ValueError, KeyError) as error:
        raise SystemExit(f"the installed pair was refused: {error}") from None
