#!/usr/bin/env python3
"""Assemble the private custody proof pair, leaving the release build untouched."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-pair", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[4]
    module = root / "cli/go"
    base = args.base_pair.resolve(strict=True)
    output = args.out.resolve()
    output.mkdir(mode=0o700)

    def checked(command, cwd=root):
        return subprocess.check_output(
            command, cwd=cwd, text=True, env={**os.environ, "CGO_ENABLED": "0"}
        ).strip()

    provenance = json.loads((base / "build-receipt.json").read_text())
    source = checked(["git", "rev-parse", "HEAD"])
    proof_sources = ["cli/go", "scripts/e2e/installed/aegi17-custody"]
    if checked(["git", "status", "--porcelain", "--", *proof_sources]):
        raise ValueError("build the private proof from committed source")
    framework_tree = checked(["git", "rev-parse", "HEAD:framework"])
    framework = provenance["framework"]
    if framework_tree != framework["source_tree"]:
        raise ValueError(
            "the disposable base's framework tree differs from the proof source"
        )
    base_bundle = base / "stage/framework"
    if (
        checked(["node", "scripts/framework-bundle.mjs", "digest", base_bundle])
        != framework["bundle_sha256"]
    ):
        raise ValueError(
            "the disposable base framework digest does not match its receipt"
        )
    installer = base / provenance["installer"]
    if digest(installer) != provenance["installer_sha256"]:
        raise ValueError(
            "the disposable base installer digest does not match its receipt"
        )

    stage = output / "stage"
    stage.mkdir(mode=0o700)
    shutil.copytree(base_bundle, stage / "framework")
    helper = stage / "framework/aweb-resident-custody"
    existing = module / "cmd/aw"
    private = module / "aweb/cmd/aegi17-custody-fixture"
    # Give unchanged protocol-owner sources the private build package identity,
    # which can import aweb's internal standing reader. Omit the legacy main.
    replacements = {
        str(private / path.name): str(path)
        for path in existing.iterdir()
        if path.name == "tmux_guard.sh"
        or (
            path.suffix == ".go"
            and not path.name.endswith("_test.go")
            and path.name != "main.go"
        )
    }
    # Both executables compile the same native standing implementation.
    native_command = module / "aweb/cmd/aweb"
    for filename in (
        "member_standing.go",
        "member_standing_binding.go",
        "id_standing.go",
    ):
        replacements[str(private / filename)] = str(native_command / filename)
    replacements[str(private / "main.go")] = str(
        Path(__file__).with_name("entry.go").resolve()
    )
    overlay = output / "compiler-overlay.json"
    overlay.write_text(json.dumps({"Replace": replacements}, indent=2) + "\n")
    checked(
        [
            "go",
            "build",
            "-trimpath",
            "-overlay",
            overlay,
            "-o",
            helper,
            "./aweb/cmd/aegi17-custody-fixture",
        ],
        cwd=module,
    )
    bundle_digest = checked(
        ["node", "scripts/framework-bundle.mjs", "digest", stage / "framework"]
    )

    # The integration driver is a native test binary with its own exact pair
    # binding. No extra dispatch is added to the native or frozen CLI.
    stamps = {
        "frameworkSourceRevision": source,
        "frameworkSourceTree": framework_tree,
        "frameworkComponentVersion": framework["component_version"],
        "frameworkBundleSHA256": bundle_digest,
    }
    ldflags = " ".join(
        f"-X github.com/awebai/aw/aweb/cmd/aweb.{field}={value}"
        for field, value in stamps.items()
    )
    checked(
        [
            "go",
            "test",
            "-c",
            "-ldflags",
            ldflags,
            "-o",
            stage / "aweb",
            "./aweb/cmd/aweb",
        ],
        cwd=module,
    )
    archive = output / "fixture-pair.tar.gz"
    install = output / "installed"
    checked([installer, "archive", stage, archive])
    checked([installer, "install", archive, install, bundle_digest])
    installed_helper = install / "framework/aweb-resident-custody"
    if digest(helper) != digest(installed_helper):
        raise ValueError(
            "the installed private helper differs from the verified build bytes"
        )
    receipt = {
        "source_revision": source,
        "framework_tree": framework_tree,
        "framework_bundle_sha256": bundle_digest,
        "target": checked(["go", "env", "GOOS", "GOARCH"]).replace("\n", "/"),
        "archive_sha256": digest(archive),
        "installer_sha256": digest(installer),
        "installed_test_driver_sha256": digest(install / "aweb"),
        "installed_private_helper_sha256": digest(installed_helper),
    }
    (output / "proof-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
