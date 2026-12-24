#!/usr/bin/env python3
"""Build the paired custody companion or assemble its disposable comparison."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


NATIVE_OVERLAY_FILES = (
    "member_standing.go",
    "member_standing_binding.go",
    "id_standing.go",
    "permanent_foreground_peer_darwin.go",
    "permanent_foreground_peer_linux.go",
    "permanent_foreground_peer_other.go",
)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def legacy_overlay_file(path):
    return path.name == "tmux_guard.sh" or (
        path.suffix == ".go"
        and not path.name.endswith("_test.go")
        and path.name != "main.go"
    )


def managed_inputs_changed(root, base):
    changes = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, "HEAD", "--"],
        cwd=root,
        stdout=subprocess.PIPE,
    )
    # A shallow checkout may omit the previous tip of a multi-commit push.
    if changes.returncode:
        return True

    fixture = Path(__file__).resolve().parent.relative_to(root)
    native = Path("cli/go/aweb/cmd/aweb")
    inputs = {native / name for name in NATIVE_OVERLAY_FILES}
    inputs.update(fixture / name for name in ("build.py", "entry.go", "managed.go"))
    # The companion signs app requests with this native package.
    grantapps = Path("cli/go/aweb/internal/grantapps")
    inputs.update(
        Path(name)
        for name in (
            "cli/go/go.mod",
            "cli/go/go.sum",
            "Makefile",
            ".github/workflows/test.yml",
        )
    )
    legacy = Path("cli/go/cmd/aw")
    for item in changes.stdout.split(b"\0"):
        path = Path(os.fsdecode(item))
        if (
            path in inputs
            or path.parent == grantapps
            or (path.parent == legacy and legacy_overlay_file(path))
        ):
            return True
    return False


def build_helper(module, helper, overlay, managed=False):
    existing = module / "cmd/aw"
    private = module / "aweb/cmd/aegi17-custody-fixture"
    # Give unchanged protocol-owner sources the private build package identity,
    # which can import aweb's internal standing reader. Omit the legacy main.
    replacements = {
        str(private / path.name): str(path)
        for path in existing.iterdir()
        if legacy_overlay_file(path)
    }
    # Both executables compile the same native standing implementation.
    native_command = module / "aweb/cmd/aweb"
    for filename in NATIVE_OVERLAY_FILES:
        replacements[str(private / filename)] = str(native_command / filename)
    replacements[str(private / "main.go")] = str(
        Path(__file__).with_name("entry.go").resolve()
    )
    replacements[str(private / "managed.go")] = str(
        Path(__file__).with_name("managed.go").resolve()
    )
    overlay.write_text(json.dumps({"Replace": replacements}, indent=2) + "\n")
    stamp = ["-ldflags", "-X main.managedCustody=true"] if managed else []
    subprocess.run(
        [
            "go",
            "build",
            "-trimpath",
            "-overlay",
            overlay,
            *stamp,
            "-o",
            helper,
            "./aweb/cmd/aegi17-custody-fixture",
        ],
        cwd=module,
        env={**os.environ, "CGO_ENABLED": "0"},
        check=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-pair", type=Path)
    parser.add_argument("--out", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--managed-helper", type=Path)
    # The private fixture entry, which reads its owner binding on stdin, for
    # the real-stack tests of cmd/aweb.
    mode.add_argument("--private-helper", type=Path)
    mode.add_argument("--managed-inputs-changed-since", metavar="BASE")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[4]
    module = root / "cli/go"
    if args.managed_inputs_changed_since is not None:
        if args.base_pair is not None or args.out is not None:
            parser.error("--managed-inputs-changed-since only compares source")
        print(
            str(managed_inputs_changed(root, args.managed_inputs_changed_since)).lower()
        )
        return
    if args.managed_helper is not None:
        if args.base_pair is not None or args.out is not None:
            parser.error("--managed-helper builds the companion for an existing stage")
        with tempfile.TemporaryDirectory(prefix="aweb-custody-compiler-") as tmp:
            build_helper(
                module,
                args.managed_helper.resolve(),
                Path(tmp) / "overlay.json",
                managed=True,
            )
        return
    if args.private_helper is not None:
        if args.base_pair is not None or args.out is not None:
            parser.error("--private-helper builds only the companion")
        with tempfile.TemporaryDirectory(prefix="aweb-custody-compiler-") as tmp:
            build_helper(
                module, args.private_helper.resolve(), Path(tmp) / "overlay.json"
            )
        return
    if args.base_pair is None or args.out is None:
        parser.error("the disposable comparison needs --base-pair and --out")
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
    build_helper(module, helper, output / "compiler-overlay.json")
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
