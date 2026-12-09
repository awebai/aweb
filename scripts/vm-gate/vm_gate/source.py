"""Freeze exact local Git bytes; credentials and live remotes never go to a VM."""

from pathlib import Path
import json
import os
import fcntl
import hashlib
from contextlib import contextmanager
import re
import subprocess
import uuid

from . import local_budget
from .admission import aweb_requirements, validate_bundle_heads, validate_snapshot
from .errors import Refused


def git(repo, *args, check=True):
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), *args],
            text=True,
            capture_output=True,
            timeout=120,
            env={
                **{
                    k: os.environ[k]
                    for k in [
                        "PATH",
                        "HOME",
                        "USER",
                        "LOGNAME",
                        "SSH_AUTH_SOCK",
                        "SSH_AGENT_PID",
                        "GIT_SSH",
                        "GIT_SSH_COMMAND",
                        "GH_CONFIG_DIR",
                        "LANG",
                        "LC_ALL",
                    ]
                    if k in os.environ
                },
                "GIT_TERMINAL_PROMPT": "0",
                # A bounded run's git children write their temporary files into its image.
                **(
                    {"TMPDIR": os.environ["TMPDIR"]}
                    if local_budget.active() is not None and "TMPDIR" in os.environ
                    else {}
                ),
            },
        )
    except (OSError, subprocess.TimeoutExpired):
        raise Refused("local Git operation unavailable or timed out") from None
    if check and result.returncode:
        # Git diagnostics can contain remote credentials; do not echo them.
        raise Refused(f"local Git {args[0]} failed (exit {result.returncode})")
    return result


def bundle_estimate(repo, roots):
    """The on-disk size of every object reachable from ROOTS and the tags, from the repository's own packs."""
    listed = git(repo, "rev-list", "--objects", "--tags", *roots).stdout
    names = "".join(line.split()[0] + "\n" for line in listed.splitlines() if line)
    sizes = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "--batch-check=%(objectsize:disk)"],
        input=names,
        text=True,
        capture_output=True,
        timeout=120,
    )
    if sizes.returncode:
        raise Refused("local Git object sizes unavailable")
    return sum(int(line) for line in sizes.stdout.split())


def verify_train_main(repo, source):
    if source["scope"] != "train candidate":
        return
    lines = git(repo, "ls-remote", "origin", "refs/heads/main").stdout.splitlines()
    oid = lines[0].split()[0] if len(lines) == 1 else None
    if oid != source["real_main"]:
        raise Refused(
            "stale train candidate: real origin/main moved since source admission"
        )


def _prepare(repo, sha, out, *, observed, intent="branch"):
    repo = Path(repo).resolve()
    out = Path(out).resolve()
    if intent not in {"train", "branch"}:
        raise Refused("source intent must be train or branch")
    if (
        not re.fullmatch("[0-9a-f]{40}", sha)
        or git(repo, "cat-file", "-e", sha + "^{commit}", check=False).returncode
    ):
        raise Refused(f"unknown SHA: {sha}")
    if git(repo, "status", "--porcelain", "--untracked-files=all").stdout:
        raise Refused("dirty checkout refused at source admission")
    required = aweb_requirements(
        git(repo, "show", sha + ":cli/go/go.mod").stdout,
        git(repo, "show", sha + ":candidate-gate/Dockerfile").stdout,
        sha,
    )
    validate_snapshot(required, observed, sha)
    guard = local_budget.active()
    remote_main = None
    if guard is None:
        git(
            repo,
            "fetch",
            "--no-tags",
            "origin",
            "+refs/heads/main:refs/remotes/origin/main",
        )
    else:
        # A bounded run fetches nothing: it bundles the already-present local main and only reads the remote's.
        if intent != "branch":
            raise Refused("a run under a local budget is a branch diagnostic only")
        lines = git(repo, "ls-remote", "origin", "refs/heads/main").stdout.splitlines()
        remote_main = lines[0].split()[0] if len(lines) == 1 else None
    real_main = git(repo, "rev-parse", "refs/remotes/origin/main").stdout.strip()
    main_ancestor = (
        git(repo, "merge-base", "--is-ancestor", real_main, sha, check=False).returncode
        == 0
    )
    sha_on_main = (
        git(repo, "merge-base", "--is-ancestor", sha, real_main, check=False).returncode
        == 0
    )
    if intent == "train" and not main_ancestor:
        raise Refused("origin/main is not an ancestor of train SHA")
    scope = (
        "train candidate"
        if intent == "train"
        else ("main qualification" if sha_on_main else "branch qualification")
    )
    source_ref = "refs/vm-gate/" + uuid.uuid4().hex
    bundle = out / "source.bundle"
    out.mkdir(parents=True, mode=0o700, exist_ok=True)
    if guard is not None:
        # An estimate (packed delta bases, headers and recompression can differ); the image is the backstop.
        guard.require(
            bundle_estimate(repo, [sha, "refs/remotes/origin/main"]),
            2,
            "the source bundle",
        )
    git(repo, "update-ref", source_ref, sha, "0" * 40)
    try:
        git(
            repo,
            "bundle",
            "create",
            str(bundle),
            source_ref,
            "refs/remotes/origin/main",
            "--tags",
        )
        git(repo, "bundle", "verify", str(bundle))
        heads = git(repo, "bundle", "list-heads", str(bundle)).stdout
        validate_bundle_heads(heads, sha, source_ref)
    finally:
        git(repo, "update-ref", "-d", source_ref, sha)
    result = {
        "sha": sha,
        "tree": git(repo, "rev-parse", sha + "^{tree}").stdout.strip(),
        "real_main": real_main,
        "main_is_ancestor": main_ancestor,
        "sha_is_on_main": sha_on_main,
        "scope": scope,
        "source_ref": source_ref,
        "frozen_main": sha if scope == "branch qualification" else real_main,
        "bundle": str(bundle),
        "requirements": required,
    }
    if guard is not None:
        result.update(remote_main=remote_main, main_source="local, not fetched")
    verify_train_main(repo, result)
    (out / "source.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


@contextmanager
def source_lease(repo, root):
    common = git(repo, "rev-parse", "--git-common-dir").stdout.strip()
    common = Path(common) if Path(common).is_absolute() else Path(repo) / common
    identity = hashlib.sha256(str(common.resolve()).encode()).hexdigest()
    locks = Path(root) / "source-locks"
    locks.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (locks / (identity + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def prepare(repo, sha, out, *, observed, intent="branch", lock_root=None):
    # Git refs/FETCH_HEAD are shared even by distinct worktrees. Serialize the
    # short freeze, while VM execution and spend transactions remain parallel.
    with source_lease(repo, lock_root or Path(out).parent):
        return _prepare(repo, sha, out, observed=observed, intent=intent)
