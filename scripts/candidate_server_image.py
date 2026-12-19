#!/usr/bin/env python3
"""Export journey input using the exact product's release builder; never publish or qualify a runtime."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

sys.dont_write_bytecode = True


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def check_source(repo, sha, tree):
    if not all(re.fullmatch("[0-9a-f]{40}", value) for value in (sha, tree)):
        raise ValueError("source coordinates must be full lowercase object IDs")
    if (
        git(repo, "rev-parse", "HEAD") != sha
        or git(repo, "rev-parse", "HEAD^{tree}") != tree
    ):
        raise ValueError("product source coordinate mismatch")
    if git(repo, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("product source is not clean")
    return tomllib.loads((repo / "server/pyproject.toml").read_text())["project"][
        "version"
    ]


def export(repo, sha, tree, out):
    version = check_source(repo, sha, tree)
    if not os.environ.get("BUILDX_CONFIG") or not os.environ.get("BUILDX_BUILDER"):
        raise ValueError("the candidate-owned worker must be selected")
    archive, identity_file = out / "server.oci.tar", out / "server-identity.json"
    if any(
        p.exists() or p.is_symlink()
        for p in (archive, identity_file, out / "server-receipt.json")
    ):
        raise ValueError("export evidence already exists; never overwrite an attempt")
    # Import only the pinned product checkout, not the tooling tree's newer recipe.
    sys.path.insert(0, str(repo / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "product_publish_release", repo / "scripts/publish_release.py"
    )
    publisher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(publisher)
    publisher.build_oci_archive(repo, "server-v", version, sha, archive)
    # inspect-staged is the release's local Python OCI graph check; it uses no skopeo.
    subprocess.run(
        [
            "bash",
            str(repo / "scripts/oci-exact-publish.sh"),
            "inspect-staged",
            "--archive",
            str(archive),
            "--version",
            version,
            "--source-sha",
            sha,
            "--out",
            str(identity_file),
        ],
        cwd=repo,
        check=True,
    )
    identity = json.loads(identity_file.read_text())
    if set(identity["platforms"]) != {"linux/amd64", "linux/arm64"}:
        raise ValueError("export did not retain both release platforms")
    check_source(repo, sha, tree)
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    result = {
        "scope": "journey-input export; no runtime or release qualification",
        "source_revision": sha,
        "source_tree": tree,
        "version": version,
        "archive": archive.name,
        "archive_sha256": digest,
        "bytes": archive.stat().st_size,
        "identity": identity,
        "builder": os.environ["BUILDX_BUILDER"],
    }
    (out / "server-receipt.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--check-source-only", action="store_true")
    args = parser.parse_args()
    if args.check_source_only:
        check_source(args.repo, args.sha, args.tree)
    elif args.out is None:
        parser.error("--out is required for export")
    else:
        export(args.repo, args.sha, args.tree, args.out)


if __name__ == "__main__":
    main()
