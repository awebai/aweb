"""Cloud's gate in one guest, and the machine and input helpers both projects use.

For a Cloud run (`vm-gate run --project ac`) the controller checks the commit
against Cloud's real main, ships it as a bundle, the amd64 member of the Cloud
image as a docker archive when it is a release, and a test-only Hermes key.
"""

import ast
import hashlib
import io
import json
import math
import os
import re
import shlex
import stat
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

from .config import child_environment
from .errors import Infrastructure, Refused
from .executor import LOGS, REMOTE, Executor
from .images import REVISION_LABEL, Graph

Q = shlex.quote
# A release qualifies the amd64 image that production runs, on every host:
# an arm64 host runs that same member under its amd64 emulation (Rosetta).
RELEASE_PLATFORM = "linux/amd64"
# merak and hetzner boot a guest; native runs on the host's own Docker.
BACKENDS = ("merak", "hetzner", "native")
IMAGE = re.compile(r"(?P<repository>[a-z0-9./-]+)@(?P<index>sha256:[0-9a-f]{64})")
SHA = re.compile(r"[0-9a-f]{40}")
GUEST_FILES = REMOTE + "/release-files"
# An installed client pair (--pair), read-only to the gate, and the run's private channel beside it.
GUEST_PAIR = GUEST_FILES + "/pair"
# The pair's own source commit: its bundle, and the read-only repository the guest makes of it.
GUEST_PAIR_SOURCE_BUNDLE = GUEST_FILES + "/pair-source.bundle"
GUEST_PAIR_SOURCE = GUEST_FILES + "/pair-source.git"
PRIVATE_PREFIX = "/run/vm-gate-private-"
PAIR_RECEIPT = "build-receipt.json"
PAIR_INSTALLER_MODE = "0555"
PAIR_FILE_MODE = "0444"
GUEST_KEY_DIRECTORY = "/run/vm-gate-release"
GUEST_KEY = GUEST_KEY_DIRECTORY + "/hermes-key"
# aweb file name prefix -> the aweb project that builds it.
AWEB_PROJECTS = {"awid_service-": "awid", "aweb-": "server"}
CLOUD_ROLLBACK_TEST_TAG_REF = "refs/tags/v0.2.1"
CLOUD_ROLLBACK_TEST_TAG = "1df37bcaa98dda9a0a531c0fc59c28e37e90bd48"
CLOUD_ROLLBACK_TEST_COMMIT = "de5e15a061917974cd5e3568668819c7704a8867"


# What the operator's own git needs to reach a private origin: its config
# (HOME), its SSH agent and its credential helpers (PATH).
OPERATOR_GIT_VARIABLES = (
    "HOME",
    "PATH",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
)


def operator_git_environment():
    """The admission fetch's environment, on the controller only.

    Every other git call, and everything in the guest, keeps the credential-free
    child environment.
    """
    environment = child_environment()
    environment.update(
        {
            name: os.environ[name]
            for name in OPERATOR_GIT_VARIABLES
            if name in os.environ
        }
    )
    return environment


def git(repo, *argv, env=None, check=True):
    result = subprocess.run(
        ["git", "-C", str(repo), *argv],
        capture_output=True,
        text=True,
        env=env or child_environment(),
    )
    if not check:
        return result
    if result.returncode:
        raise Infrastructure(f"git {argv[0]} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def check_machine(machine, config):
    """The machine is an input; operator config declares its platform and backend."""
    settings = config.get(machine) or {}
    platform = settings.get("platform")
    if platform is None:
        raise Refused(f"operator config declares no platform for machine {machine}")
    backend = settings.get("backend", machine)
    if backend not in BACKENDS:
        raise Refused(f"vm-gate has no backend for machine {machine}")
    return platform, backend


def cloud_main(repo, cloud_sha, gate=False, name="ac"):
    """Refuse before boot unless C is where its job needs it on real main.

    A release's version commit C sits directly on real main. A gate's C is a
    train head: real main must be in its history.
    """
    if not SHA.fullmatch(cloud_sha):
        raise Refused("--cloud-sha must be a full commit SHA")
    git(
        repo,
        "fetch",
        "--quiet",
        "--no-tags",
        "origin",
        "+refs/heads/main:refs/remotes/origin/main",
        env=operator_git_environment(),
    )
    real_main = git(repo, "rev-parse", "refs/remotes/origin/main^{commit}")
    if gate:
        over = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "merge-base",
                "--is-ancestor",
                real_main,
                cloud_sha,
            ],
            capture_output=True,
            text=True,
        )
        if over.returncode:
            raise Refused(
                f"Cloud main moved: {cloud_sha} is not over real main {real_main}; "
                "rebase the train onto main"
            )
        return {
            "real_main": {name: real_main},
            f"{name.replace('-', '_')}_main_is_ancestor_of_c": True,
        }
    parent = git(repo, "rev-parse", cloud_sha + "^{commit}^")
    if parent != real_main:
        raise Refused(
            f"Cloud main moved: real main is {real_main}, the release commit's parent is {parent}; "
            "rerun make release to pin again"
        )
    return {
        "real_main": {name: real_main},
        f"{name.replace('-', '_')}_parent_of_c": parent,
    }


def cloud_bundle(repo, cloud_sha, out, main=None):
    """A bundle for the guest, without touching the Cloud repo's refs.

    A release's main is its commit C. A gate's main is real main, and C goes
    as refs/heads/candidate, so the guest's origin/main stays real main.
    """
    common = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir"))
    with tempfile.TemporaryDirectory() as scratch:
        borrowed = Path(scratch) / "borrowed.git"
        git(scratch, "init", "--quiet", "--bare", str(borrowed))
        (borrowed / "objects/info/alternates").write_text(
            str(common / "objects") + "\n"
        )
        git(borrowed, "update-ref", "refs/heads/main", main or cloud_sha)
        refs = ["refs/heads/main"]
        if main:
            git(borrowed, "update-ref", "refs/heads/candidate", cloud_sha)
            refs.append("refs/heads/candidate")
        if not git(borrowed, "cat-file", "-e", CLOUD_ROLLBACK_TEST_COMMIT, check=False).returncode:
            ancestry = git(
                borrowed, "merge-base", "--is-ancestor", CLOUD_ROLLBACK_TEST_COMMIT, cloud_sha,
                check=False,
            )
            if ancestry.returncode not in (0, 1):
                raise Infrastructure("cannot verify the Cloud rollback tag ancestry")
            if ancestry.returncode == 0:
                # The Cloud rollback tests fetch the real prior release tag from /src.
                annotated = git(
                    borrowed, "rev-parse", "--verify", CLOUD_ROLLBACK_TEST_TAG + "^{tag}",
                    check=False,
                )
                if (annotated.returncode or annotated.stdout.strip() != CLOUD_ROLLBACK_TEST_TAG
                        or git(borrowed, "rev-parse", CLOUD_ROLLBACK_TEST_TAG + "^{commit}")
                        != CLOUD_ROLLBACK_TEST_COMMIT):
                    raise Refused("the Cloud rollback fixture needs the verified annotated v0.2.1 tag and commit")
                git(borrowed, "update-ref", CLOUD_ROLLBACK_TEST_TAG_REF, CLOUD_ROLLBACK_TEST_TAG)
                refs.append(CLOUD_ROLLBACK_TEST_TAG_REF)
        git(borrowed, "bundle", "create", str(out), *refs)
        git(borrowed, "bundle", "verify", str(out))
    return sha256(out)


# The pilot's gate names its stages and, once it has a journeys stage, the mail
# sink that stage reads: a file in a checkout of awebai/ac, pinned by commit and
# sha256 (aweb-cloud scripts/gate.py). The launcher decodes them from the parsed
# source, never by running it, and only in one form: a single module-level
# assignment of a literal (a tuple of strings for STAGES, a string for each pin).
SINK_FILE = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*")
HEX256 = re.compile(r"[0-9a-f]{64}")
PAIR_ROW = re.compile(r"[a-z][a-z0-9_-]*")
PAIR_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
PAIR_BUNDLE = re.compile(r"sha256-[0-9a-f]{64}")


def bindings(tree, name):
    """Every binding of ``name`` anywhere in ``tree``: (writes through a Name, every other kind)."""
    writes = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and node.id == name
        and not isinstance(node.ctx, ast.Load)
    ]
    others = [
        node
        for node in ast.walk(tree)
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.name == name
        )
        or (
            isinstance(node, ast.alias)
            and (node.asname or node.name.split(".")[0]) == name
        )
        or (
            isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar))
            and node.name == name
        )
        or (isinstance(node, ast.MatchMapping) and node.rest == name)
        or (isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names)
    ]
    return writes, others


def gate_constant(tree, name, cloud_sha):
    """The literal ``name`` is assigned once at module level in ``tree``.

    Every binding of ``name`` anywhere in the source counts: a write through any
    target (a tuple, list or starred one, a loop, a with, an augmented or
    annotated assignment, :=), a deletion, an import, a def or class, an except
    or match capture. The one supported binding is a single module-level
    ``NAME = <literal>``; anything else is refused, never ignored."""
    writes, others = bindings(tree, name)
    where = f"scripts/gate.py at {cloud_sha}"
    if not writes and not others:
        raise Refused(f"{where} assigns no {name}")
    supported = [
        statement
        for statement in tree.body
        if isinstance(statement, ast.Assign)
        and len(statement.targets) == 1
        and statement.targets[0] in writes
    ]
    if others or len(writes) != 1 or len(supported) != 1:
        raise Refused(
            f"{where} binds {name} other than once, as one module-level {name} = <literal>"
        )
    try:
        return ast.literal_eval(supported[0].value)
    except ValueError:
        raise Refused(f"{where} assigns {name} a value that is not a literal") from None


def cloud_journeys(repo, cloud_sha):
    """The admitted head's journeys contract, decoded from its own scripts/gate.py.

    None only when its STAGES decode to a tuple of strings without journeys: the
    four-stage contract of the pilot's commits before that stage, which ship
    nothing more. Otherwise the mail sink the gate pins, {file, commit, sha256}.
    Anything the launcher cannot decode is refused, never read as no journeys."""
    try:
        tree = gate_tree(repo, cloud_sha)
    except Refused:
        raise Refused(
            f"scripts/gate.py at {cloud_sha} does not parse, so its STAGES cannot be read"
        ) from None
    stages = gate_constant(tree, "STAGES", cloud_sha)
    if not (isinstance(stages, tuple) and all(isinstance(s, str) for s in stages)):
        raise Refused(
            f"scripts/gate.py at {cloud_sha}: STAGES is not a tuple of strings"
        )
    if "journeys" not in stages:
        return None
    pins = {}
    for name in ("SINK_FILE", "SINK_COMMIT", "SINK_SHA256"):
        try:
            pins[name] = gate_constant(tree, name, cloud_sha)
        except Refused as refused:
            raise Refused(f"a journeys stage needs its SINK_ pins: {refused}") from None
    file, commit, digest = pins["SINK_FILE"], pins["SINK_COMMIT"], pins["SINK_SHA256"]
    if not (
        isinstance(file, str)
        and isinstance(commit, str)
        and isinstance(digest, str)
        and SINK_FILE.fullmatch(file)
        and SHA.fullmatch(commit)
        and HEX256.fullmatch(digest)
    ):
        raise Refused(
            f"scripts/gate.py at {cloud_sha} has a journeys stage without readable "
            "SINK_FILE, SINK_COMMIT and SINK_SHA256 pins"
        )
    return {"file": file, "commit": commit, "sha256": digest}


def gate_tree(repo, cloud_sha):
    text = git(repo, "show", f"{cloud_sha}:scripts/gate.py")
    try:
        return ast.parse(text)
    except SyntaxError:
        raise Refused(f"scripts/gate.py at {cloud_sha} does not parse") from None


def require_founder_selector(repo, cloud_sha):
    """Read the founder selector without executing Cloud source. Two forms are supported: founder optional, as
    SELECTABLE = (*STAGES, 'founder'), or founder a default stage, as SELECTABLE = STAGES with 'founder' in the
    literal STAGES. Either way the diagnostic selects exactly image and founder."""
    tree = gate_tree(repo, cloud_sha)
    stages = gate_constant(tree, "STAGES", cloud_sha)
    if (
        not isinstance(stages, tuple)
        or "image" not in stages
        or "journeys" not in stages
    ):
        raise Refused(
            "founder diagnostic needs the existing image/journeys source contract"
        )
    writes, others = bindings(tree, "SELECTABLE")
    assignments = [
        n
        for n in tree.body
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and n.targets[0] in writes
    ]
    if others or len(writes) != 1 or len(assignments) != 1:
        raise Refused("founder SELECTABLE must have one module-level binding")
    value = assignments[0].value
    if isinstance(value, ast.Name) and value.id == "STAGES":
        if "founder" not in stages:
            raise Refused("founder SELECTABLE = STAGES needs 'founder' in STAGES")
        return
    if not (
        isinstance(value, ast.Tuple)
        and len(value.elts) == 2
        and isinstance(value.elts[0], ast.Starred)
        and isinstance(value.elts[0].value, ast.Name)
        and value.elts[0].value.id == "STAGES"
        and isinstance(value.elts[1], ast.Constant)
        and value.elts[1].value == "founder"
    ):
        raise Refused(
            "founder SELECTABLE must be (*STAGES, 'founder'), or STAGES with founder in it"
        )


def installed_pair_row(repo, cloud_sha):
    """The summary row the admitted head writes for an installed client pair, or None.

    A head takes a pair only when its scripts/gate.py binds INSTALLED_PAIR_ROW to
    one literal stage name of its own; a head that never binds it takes none. Any
    other binding, or a name the launcher already requires, is refused."""
    tree = gate_tree(repo, cloud_sha)
    writes, others = bindings(tree, "INSTALLED_PAIR_ROW")
    if not writes and not others:
        return None
    row = gate_constant(tree, "INSTALLED_PAIR_ROW", cloud_sha)
    known = {*CLOUD_PROJECTS["aweb-cloud"].stages, "journeys"}
    if not (isinstance(row, str) and PAIR_ROW.fullmatch(row)) or row in known:
        raise Refused(
            f"scripts/gate.py at {cloud_sha}: INSTALLED_PAIR_ROW is not a new stage name"
        )
    return row


def admit_pair(directory, receipt_sha256, platform):
    """An installed client pair, admitted before any machine exists.

    DIRECTORY (not a symlink) holds exactly three regular files: the pair's
    build-receipt.json, whose sha256 is the operator's pin RECEIPT_SHA256, and the
    archive and installer it names, each with the sha256 it records. The receipt
    must target PLATFORM, the guest's own, and name a framework source commit, a
    bundle digest and the installed executable's sha256. Returns the public facts
    the receipt carries; the guest checks the same bytes again before the gate."""
    if not (isinstance(receipt_sha256, str) and HEX256.fullmatch(receipt_sha256)):
        raise Refused("--pair-receipt-sha256 must be 64 lowercase hex")
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise Refused(f"--pair {directory} is not a directory")
    receipt_path = directory / PAIR_RECEIPT
    if receipt_path.is_symlink() or not receipt_path.is_file():
        raise Refused(f"--pair {directory} holds no regular {PAIR_RECEIPT}")
    data = receipt_path.read_bytes()
    if hashlib.sha256(data).hexdigest() != receipt_sha256:
        raise Refused(f"{receipt_path} is not the pinned receipt {receipt_sha256}")
    try:
        receipt = json.loads(data)
    except ValueError:
        raise Refused(f"{receipt_path} is not a JSON receipt") from None
    framework = receipt.get("framework") if isinstance(receipt, dict) else None
    if not isinstance(framework, dict):
        raise Refused(f"{receipt_path} names no framework")
    if receipt.get("target") != platform:
        raise Refused(
            f"the pair targets {receipt.get('target')}, not the guest's {platform}"
        )
    for field in ("archive_sha256", "installer_sha256", "executable_sha256"):
        if not (
            isinstance(receipt.get(field), str) and HEX256.fullmatch(receipt[field])
        ):
            raise Refused(f"the pair receipt's {field} is not a sha256")
    if not (
        isinstance(framework.get("source_revision"), str)
        and SHA.fullmatch(framework["source_revision"])
    ):
        raise Refused("the pair receipt's source_revision is not a full commit")
    if not (
        isinstance(framework.get("bundle_sha256"), str)
        and PAIR_BUNDLE.fullmatch(framework["bundle_sha256"])
    ):
        raise Refused("the pair receipt's bundle_sha256 is not sha256-<hex>")
    if not (
        isinstance(framework.get("source_tree"), str)
        and SHA.fullmatch(framework["source_tree"])
    ):
        raise Refused("the pair receipt's source_tree is not a tree id")
    files = {}
    for role in ("archive", "installer"):
        name = receipt.get(role)
        if (
            not (isinstance(name, str) and PAIR_FILE_NAME.fullmatch(name))
            or name == PAIR_RECEIPT
        ):
            raise Refused(f"the pair receipt's {role} is not a plain file name")
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise Refused(
                f"the pair's {role} {name} is not a regular file in {directory}"
            )
        found = sha256(path)
        if found != receipt[role + "_sha256"]:
            raise Refused(
                f"the pair's {role} {name} has sha256 {found}, not its receipt's"
            )
        files[role] = {"name": name, "sha256": found}
    if files["archive"]["name"] == files["installer"]["name"]:
        raise Refused("the pair receipt names one file as both archive and installer")
    held = sorted(entry.name for entry in directory.iterdir())
    if held != sorted(
        [PAIR_RECEIPT, files["archive"]["name"], files["installer"]["name"]]
    ):
        raise Refused(
            f"--pair {directory} holds {held}, not exactly the receipt's three files"
        )
    return {
        "directory": str(directory.resolve()),
        "receipt": {"name": PAIR_RECEIPT, "sha256": receipt_sha256},
        **files,
        "executable_sha256": receipt["executable_sha256"],
        "target": receipt["target"],
        "version": receipt.get("version"),
        "source_revision": framework["source_revision"],
        "source_tree": framework["source_tree"],
        "bundle": framework["bundle_sha256"],
    }


def pair_files(pair):
    """The admitted pair's files: (name, sha256, guest mode)."""
    return [
        (pair["receipt"]["name"], pair["receipt"]["sha256"], PAIR_FILE_MODE),
        (pair["archive"]["name"], pair["archive"]["sha256"], PAIR_FILE_MODE),
        (pair["installer"]["name"], pair["installer"]["sha256"], PAIR_INSTALLER_MODE),
    ]


def place_pair(executor, pair, pair_dir=GUEST_PAIR):
    """The admitted pair's files uploaded into PAIR_DIR in the guest, root-owned, each at its own mode, and the
    directory closed read-only once every admitted file is in it."""
    executor.run(
        f"install -d -m 0755 -o root -g root {GUEST_FILES} {pair_dir}",
        "pair-directory",
    )
    for name, _, mode in pair_files(pair):
        executor.upload(
            Path(pair["directory"]) / name, pair_dir + "/" + name, mode=mode
        )
    executor.run(f"chmod 0555 {pair_dir}", "pair-directory-closed")


def pair_recheck(pair, pair_dir=GUEST_PAIR):
    """Guest shell lines that stop before the gate unless PAIR_DIR holds exactly the admitted files, byte for
    byte."""
    listing = "\n".join(sorted(name for name, _, _ in pair_files(pair)))
    checks = "".join(
        f"echo {Q(digest + '  ' + pair_dir + '/' + name)} | sha256sum -c - || exit 70\n"
        for name, digest, _ in pair_files(pair)
    )
    return f"""test "$(ls -A {Q(pair_dir)})" = {Q(listing)} || exit 70
{checks}"""


def pair_environment(pair, pair_dir=GUEST_PAIR):
    """What a gate reads of an admitted pair: where it is, the receipt's pin and the executable it names."""
    return [
        f"AWEB_GATE_PAIR_DIR={pair_dir}",
        f"AWEB_GATE_PAIR_RECEIPT_SHA256={pair['receipt']['sha256']}",
        f"AWEB_GATE_PAIR_EXECUTABLE_SHA256={pair['executable_sha256']}",
    ]


def pair_candidate_command(pair, invocation, pair_dir=GUEST_PAIR):
    """The aweb candidate gate's command with an admitted pair: the guest recheck, then the four pins and the
    pair's directory the gate's installed-journeys lane reads, then INVOCATION."""
    pins = [
        *pair_environment(pair, pair_dir),
        f"AWEB_GATE_PAIR_ARCHIVE_SHA256={pair['archive']['sha256']}",
        f"AWEB_GATE_PAIR_INSTALLER_SHA256={pair['installer']['sha256']}",
    ]
    exports = "".join(f"export {Q(setting)}\n" for setting in pins)
    return f"{pair_recheck(pair, pair_dir)}{exports}{invocation}"


def pair_record(pair):
    """What a receipt keeps of an admitted pair: its identity, never where the operator held it."""
    return {key: value for key, value in pair.items() if key != "directory"}


class PairExecutor(Executor):
    """The guest executor with an admitted installed pair placed, read-only, before the gate."""

    def __init__(self, config, directory, source, command, provider, *, pair):
        super().__init__(config, directory, source, command, provider)
        self.pair = pair

    def prepare(self, server, timeout):
        super().prepare(server, timeout)
        place_pair(self, self.pair)


def pair_source_bundle(repo, pair, out):
    """The pair's own source for the guest: its receipt's commit as refs/heads/pair-source, refused before boot
    unless REPO (the operator's aweb repository) holds that commit and its framework/ tree is the receipt's
    source_tree. Returns the bundle's sha256."""
    commit, tree = pair["source_revision"], pair["source_tree"]
    shown = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "-e", commit + "^{commit}"],
        capture_output=True,
        env=child_environment(),
    )
    if shown.returncode:
        raise Refused(f"the operator's aweb repository holds no commit {commit}")
    # commit:framework must be a tree object (a directory), not a blob of that name.
    kind = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "-t", commit + ":framework"],
        capture_output=True,
        text=True,
        env=child_environment(),
    )
    if kind.returncode or kind.stdout.strip() != "tree":
        raise Refused(f"{commit} has no framework/ directory")
    found = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "rev-parse",
            "--verify",
            "--quiet",
            commit + ":framework",
        ],
        capture_output=True,
        text=True,
        env=child_environment(),
    )
    if found.stdout.strip() != tree:
        raise Refused(
            f"{commit}'s framework tree is {found.stdout.strip()}, not the receipt's {tree}"
        )
    common = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir"))
    with tempfile.TemporaryDirectory() as scratch:
        borrowed = Path(scratch) / "borrowed.git"
        git(scratch, "init", "--quiet", "--bare", str(borrowed))
        (borrowed / "objects/info/alternates").write_text(
            str(common / "objects") + "\n"
        )
        git(borrowed, "update-ref", "refs/heads/pair-source", commit)
        git(borrowed, "bundle", "create", str(out), "refs/heads/pair-source")
        # Self-contained: an empty repository with no alternates accepts it, and it names exactly the one ref.
        empty = Path(scratch) / "empty.git"
        git(scratch, "init", "--quiet", "--bare", str(empty))
        git(empty, "bundle", "verify", str(out))
        heads = git(empty, "bundle", "list-heads", str(out)).splitlines()
        if heads != [f"{commit} refs/heads/pair-source"]:
            raise Refused(
                f"the pair source bundle names {heads}, not {commit} refs/heads/pair-source"
            )
    return sha256(out)


def sink_bundle(sink_repo, sink, out):
    """The mail sink's checkout for the guest: the pinned commit as refs/heads/sink,
    refused before boot unless that commit holds the pinned file's exact bytes."""
    shown = subprocess.run(
        ["git", "-C", str(sink_repo), "cat-file", "-e", sink["commit"] + "^{commit}"],
        capture_output=True,
        env=child_environment(),
    )
    if shown.returncode:
        raise Refused(f"the sink repository holds no commit {sink['commit']}")
    blob = subprocess.run(
        ["git", "-C", str(sink_repo), "show", f"{sink['commit']}:{sink['file']}"],
        capture_output=True,
        env=child_environment(),
    )
    if blob.returncode:
        raise Refused(f"{sink['file']} is not in the sink commit {sink['commit']}")
    found = hashlib.sha256(blob.stdout).hexdigest()
    if found != sink["sha256"]:
        raise Refused(
            f"{sink['file']} at {sink['commit']} has sha256 {found}, not the pinned {sink['sha256']}"
        )
    common = Path(
        git(sink_repo, "rev-parse", "--path-format=absolute", "--git-common-dir")
    )
    with tempfile.TemporaryDirectory() as scratch:
        borrowed = Path(scratch) / "borrowed.git"
        git(scratch, "init", "--quiet", "--bare", str(borrowed))
        (borrowed / "objects/info/alternates").write_text(
            str(common / "objects") + "\n"
        )
        git(borrowed, "update-ref", "refs/heads/sink", sink["commit"])
        git(borrowed, "bundle", "create", str(out), "refs/heads/sink")
        git(borrowed, "bundle", "verify", str(out))
    return sha256(out)


def docker(*argv):
    result = subprocess.run(["docker", *argv], capture_output=True, text=True)
    if result.returncode:
        raise Infrastructure(f"docker {argv[0]} failed: {result.stderr.strip()}")
    return result.stdout


def archive_config(archive):
    """The config digest and architecture of the single image in a docker save archive."""
    with tarfile.open(archive) as tar:
        member = tar.extractfile("manifest.json")
        if member is None:
            raise Infrastructure("the image archive has no manifest.json")
        manifest = json.load(member)
        if len(manifest) != 1:
            raise Infrastructure("the image archive must hold exactly one image")
        path = manifest[0]["Config"]
        digest = path.removeprefix("blobs/sha256/").removesuffix(".json")
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise Infrastructure("the image archive names no config digest")
        blob = tar.extractfile(path)
        if blob is None:
            raise Infrastructure("the image archive has no config blob")
        architecture = json.load(blob).get("architecture")
    return "sha256:" + digest, architecture


def shipped_member(archive):
    """Refuse any member but amd64: the release qualifies what production runs."""
    config, architecture = archive_config(archive)
    if architecture != "amd64":
        raise Refused(f"the shipped Cloud member is {architecture}, not amd64")
    return config, architecture


def image_archive(image, run_id, out, platform=RELEASE_PLATFORM):
    """Resolve the index's amd64 member and save it by a run tag."""
    match = IMAGE.fullmatch(image)
    if match is None:
        raise Refused("--image must be <repository>@sha256:<index>")
    repository = match["repository"]
    index = json.loads(docker("buildx", "imagetools", "inspect", "--raw", image))
    os_name, architecture = platform.split("/")
    members = [
        m["digest"]
        for m in index.get("manifests", [])
        if m.get("platform", {}).get("os") == os_name
        and m.get("platform", {}).get("architecture") == architecture
    ]
    if len(members) != 1:
        raise Refused(f"the Cloud image index has no single {platform} member")
    member = members[0]
    docker("pull", "--quiet", "--platform", platform, f"{repository}@{member}")
    # Saved by a tag: a docker load then still resolves repository@member.
    tag = f"{repository}:gate-{run_id}"
    docker("tag", f"{repository}@{member}", tag)
    try:
        docker("save", "--output", str(out), tag)
    finally:
        docker("image", "rm", tag)
    config, architecture = shipped_member(out)
    return {
        "image": image,
        "member": member,
        "config": config,
        "member_architecture": architecture,
        "archive_sha256": sha256(out),
    }


def exported_image_archive(
    image, export, revision, run_id, out, platform=RELEASE_PLATFORM
):
    """image_archive from the image's own OCI export instead of its registry.

    The export's layout must name the index --image names, and every blob the
    index reaches is checked against its digest. Its one `platform` member,
    whose config must carry the revision under test, is written to `out` as
    the `docker save` archive image_archive would have made of it."""
    match = IMAGE.fullmatch(image)
    if match is None:
        raise Refused("--image must be <repository>@sha256:<index>")
    try:
        with tarfile.open(export) as tar:
            graph = Graph(tar)
            if "index.json" not in graph.members:
                raise Refused(f"{export} is not an OCI layout: no index.json")
            named = json.load(tar.extractfile("index.json")).get("manifests") or []
            if [d.get("digest") for d in named] != [match["index"]]:
                raise Refused(
                    f"{export} holds {[d.get('digest') for d in named]}, not the image {match['index']}"
                )
            member = graph.index(named[0], platform)
            manifest = graph.blob(member, keep=True)
            config = graph.blob(manifest["config"], keep=True)
            label = ((config.get("config") or {}).get("Labels") or {}).get(
                REVISION_LABEL
            )
            if label != revision:
                raise Refused(
                    f"the exported image's revision is {label}, not {revision}"
                )
            write_saved_image(
                out, tar, member, manifest, f"{match['repository']}:gate-{run_id}"
            )
    except (OSError, tarfile.TarError, ValueError, KeyError) as error:
        raise Refused(f"{export} is not a readable OCI layout: {error}") from None
    config_digest, architecture = shipped_member(out)
    return {
        "image": image,
        "member": member["digest"],
        "config": config_digest,
        "member_architecture": architecture,
        "archive_sha256": sha256(out),
    }


def write_saved_image(out, layout, member, manifest, tag):
    """One image of an OCI layout as `docker save TAG` writes it from Docker's containerd store."""

    def path(descriptor):
        return "blobs/sha256/" + descriptor["digest"].removeprefix("sha256:")

    layers = manifest["layers"]
    documents = {
        "oci-layout": {"imageLayoutVersion": "1.0.0"},
        "index.json": {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": member["mediaType"],
                    "digest": member["digest"],
                    "size": member["size"],
                    "annotations": {
                        "io.containerd.image.name": tag,
                        "org.opencontainers.image.ref.name": tag.rsplit(":", 1)[1],
                    },
                }
            ],
        },
        "manifest.json": [
            {
                "Config": path(manifest["config"]),
                "RepoTags": [tag],
                "Layers": [path(layer) for layer in layers],
            }
        ],
    }
    with tarfile.open(out, "w") as tar:
        for name, document in documents.items():
            data = json.dumps(document).encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for name in sorted({path(d) for d in [member, manifest["config"], *layers]}):
            info = tarfile.TarInfo(name)
            info.size = layout.getmember(name).size
            tar.addfile(info, layout.extractfile(name))


def built_files(directory):
    if directory is None:
        return {}
    directory = Path(directory)
    files = {p.name: sha256(p) for p in sorted(directory.iterdir()) if p.is_file()}
    if not files:
        raise Refused(f"--files {directory} holds no built files")
    for name in files:
        if not any(name.startswith(prefix) for prefix in AWEB_PROJECTS):
            raise Refused(f"{name} is not a file aweb builds")
    return files


def hermes_key(path):
    if not path:
        raise Refused("operator config requires hermes_key_file for the Cloud journeys")
    path = Path(path)
    try:
        info = path.lstat()
    except OSError as error:
        raise Refused(f"hermes_key_file is unreadable: {error.strerror}") from None
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise Refused(
            "hermes_key_file must be a regular file owned by this user, mode 0600"
        )
    return path


# The stages Cloud's full gate records in its summary.tsv
# (scripts/candidate-suite.sh). Preflight writes no row: a failed preflight
# stops the run before any stage row exists. A stage run writes no Cloud ledger
# record, so its receipt is its evidence.
CLOUD_GATE_STAGES = (
    "backend",
    "frontend",
    "image",
    "two-service",
    "cloud-user-journey",
)


class CloudProject:
    """What the launcher knows about one Cloud-shaped repository's gate.

    ac and the pilot (aweb-cloud) share the bundle, image and receipt path;
    they differ only in these facts, each agreed with the repository's owner:

    - repository: the only image repository --image may name;
    - evidence_prefix: the gate's /tmp directory, before the SHA;
    - stages: the stages that must be present and PASSED;
    - every_row: whether every other summary row must be PASSED too;
    - exact_summary: judge one exact raw summary.tsv, rejecting bad or repeated rows;
    - hermes: whether the gate's journeys need the Hermes key;
    - aweb_source_required: whether a release names the aweb its journeys build;
    - attests_aweb_source: whether the gate records the aweb it built;
    - native_exits: whether the gate's own exit says refused (2) or infrastructure (70);
    - journeys: whether the gate may carry a journeys stage that reads a mail
      sink from a checkout of another repository (cloud_journeys);
    - release_command: image -> the command a release gate runs;
    - gate_command: the command a train gate runs;
    - image_env: (image, archive, member, lock source) -> the guest's exports.
    """

    def __init__(self, name, **facts):
        self.name = name
        for fact in (
            "repository",
            "evidence_prefix",
            "stages",
            "every_row",
            "exact_summary",
            "hermes",
            "aweb_source_required",
            "attests_aweb_source",
            "native_exits",
            "journeys",
            "release_command",
            "gate_command",
            "image_env",
        ):
            setattr(self, fact, facts.pop(fact))
        if facts:
            raise TypeError(f"unknown Cloud project facts: {', '.join(sorted(facts))}")


CLOUD_PROJECTS = {
    "ac": CloudProject(
        "ac",
        repository="ghcr.io/awebai/ac",
        evidence_prefix="ac-candidate-gate-",
        stages=CLOUD_GATE_STAGES,
        every_row=False,
        exact_summary=False,
        hermes=True,
        aweb_source_required=True,
        attests_aweb_source=True,
        native_exits=False,
        journeys=False,
        release_command=lambda image: "make release-gate",
        gate_command="make gate GATE_STAGES=all",
        image_env=lambda image, archive, member, lock_source: [
            f"AC_CANDIDATE_RELEASE_IMAGE={image}",
            f"AC_CANDIDATE_RELEASE_IMAGE_ARCHIVE={archive}",
            f"AC_CANDIDATE_RELEASE_IMAGE_MEMBER={member}",
            f"AC_CANDIDATE_AWEB_LOCK_SOURCE_SHA={lock_source}",
        ],
    ),
    # The pilot: any stage selection makes its run a diagnostic, so a train
    # gate runs every stage; its gate writes one /tmp/aweb-cloud-gate-<sha>/.
    # The guest runs the pilot's gate script as its Makefile does, so the
    # gate's own exit survives: make would turn its 2 and 70 into 2. Its gate
    # builds no aweb, so it cannot attest an --aweb-source pin.
    "aweb-cloud": CloudProject(
        "aweb-cloud",
        repository="ghcr.io/awebai/awebai-org",
        evidence_prefix="aweb-cloud-gate-",
        stages=("tool-image", "checks", "storage", "image"),
        every_row=True,
        exact_summary=True,
        hermes=False,
        aweb_source_required=False,
        attests_aweb_source=False,
        native_exits=True,
        journeys=True,
        release_command=lambda image: "python3 scripts/gate.py --require-release",
        gate_command="python3 scripts/gate.py",
        image_env=lambda image, archive, member, lock_source: [
            f"RELEASE_IMAGE={image}",
            f"RELEASE_IMAGE_ARCHIVE={archive}",
            f"RELEASE_IMAGE_MEMBER={member}",
        ],
    ),
}


def guest_script(
    *,
    cloud_sha,
    bundle_sha256,
    archive_sha256,
    image,
    member,
    lock_source_sha,
    remote=REMOTE,
    logs=LOGS,
    home="/home/gateuser",
    key=GUEST_KEY,
    cloud_target="release-gate",
    cloud=CLOUD_PROJECTS["ac"],
    sink=None,
    pair=None,
    private=None,
    private_owner="gateuser",
    founder_diagnostic=False,
):
    """Cloud's gate alone; its exit and output go under release/cloud/.

    It passes no budget: Cloud's gate sizes itself from the machine it runs on.
    A journeys head's mail sink (cloud_journeys, with its bundle's sha256) is
    checked out at its pinned commit and file bytes before the gate starts.
    An admitted installed pair (admit_pair) is checked again, byte for byte, in
    the guest's read-only pair directory, and the run's private directory must
    exist as PRIVATE_OWNER's alone (0700) before the gate starts; the gate gets
    both paths, the receipt's pin and the executable's sha256 in its environment.
    """
    if pair is not None and private is None:
        raise ValueError("an installed pair needs the run's private directory")
    if founder_diagnostic and (
        cloud is not CLOUD_PROJECTS["aweb-cloud"]
        or cloud_target != "gate"
        or pair is None
        or sink is None
    ):
        raise ValueError("founder diagnostic requires aweb-cloud source, pair and sink")
    release = logs + "/release"
    if cloud_target not in ("release-gate", "gate"):
        raise ValueError(f"unknown Cloud target {cloud_target!r}")
    cloud_env = [
        f"AWEB_GATE_LEDGER={release}/cloud/ledger.tsv",
        f"AWEB_GATE_LOG_DIR={release}/cloud/gate-logs",
        f"DOCKER_CONFIG={release}/cloud/empty-docker-config",
    ]
    if founder_diagnostic:
        cloud_env.append("GATE_STAGES=image founder")
    if cloud.hermes:
        # Cloud's journeys run the Hermes journey, which needs its isolated credential.
        cloud_env.append(f"AC_CANDIDATE_HERMES_ANTHROPIC_KEY_FILE={key}")
    if cloud_target == "release-gate":
        cloud_env += cloud.image_env(
            image, f"{remote}/cloud-image.tar", member, lock_source_sha
        )
    # A train gate runs every stage on its own head; a release runs release-gate.
    cloud_command = (
        cloud.release_command(image)
        if cloud_target == "release-gate"
        else cloud.gate_command
    )
    # A gate's candidate is fetched by its own ref, never found by object id:
    # a fetch that keeps only reachable objects would otherwise lose it.
    refs = (
        "refs/heads/main:refs/heads/main"
        if cloud_target == "release-gate"
        else "refs/heads/main:refs/heads/main refs/heads/candidate:refs/heads/candidate"
    )
    prior_commit = Q(CLOUD_ROLLBACK_TEST_COMMIT)
    tag_refspec = Q(f"{CLOUD_ROLLBACK_TEST_TAG_REF}:{CLOUD_ROLLBACK_TEST_TAG_REF}")
    annotated = Q(CLOUD_ROLLBACK_TEST_TAG_REF + "^{tag}")
    peeled = Q(CLOUD_ROLLBACK_TEST_TAG_REF + "^{commit}")
    rollback_tag_check = f"""if git -C cloud-source cat-file -e {prior_commit} 2>/dev/null; then
    git -C cloud-source merge-base --is-ancestor {prior_commit} HEAD
    case $? in
        0)
            git -C cloud-source fetch --quiet --no-tags {Q(remote + "/cloud.bundle")} {tag_refspec} || exit 70
            test "$(git -C cloud-source rev-parse --verify {annotated})" = {Q(CLOUD_ROLLBACK_TEST_TAG)} || exit 70
            test "$(git -C cloud-source rev-parse --verify {peeled})" = {prior_commit} || exit 70
            ;;
        1) ;;
        *) exit 70 ;;
    esac
fi
"""
    checkout = (
        ""
        if cloud_target == "release-gate"
        else "git -C cloud-source checkout --quiet --detach origin/candidate || exit 70"
    )
    image_check = (
        f"echo {Q(archive_sha256 + '  ' + remote + '/cloud-image.tar')} | sha256sum -c - || exit 70"
        if cloud_target == "release-gate"
        else ""
    )
    pair_check = ""
    if pair is not None:
        pair_dir = remote + "/release-files/pair"
        source_git = remote + "/release-files/pair-source.git"
        # The gate user reads a root-owned repository: name it safe for these reads alone.
        source = f"git -c safe.directory={Q(source_git)} --git-dir={Q(source_git)}"
        cloud_env += [
            *pair_environment(pair, pair_dir),
            f"AWEB_GATE_PRIVATE_DIR={private}",
            f"AWEB_GATE_PAIR_SOURCE_GIT={source_git}",
            f"AWEB_GATE_PAIR_SOURCE_COMMIT={pair['source_revision']}",
        ]
        private_ok = (
            "import os, pwd, stat, sys; s = os.lstat(sys.argv[1]); "
            "sys.exit(0 if stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o700 "
            "and pwd.getpwuid(s.st_uid).pw_name == sys.argv[2] else 1)"
        )
        pair_check = f"""{pair_recheck(pair, pair_dir)}python3 -c {Q(private_ok)} {Q(private)} {Q(private_owner)} || exit 70
test "$({source} rev-parse --verify HEAD)" = {Q(pair["source_revision"])} || exit 70
test "$({source} rev-parse --verify refs/heads/pair-source)" = {Q(pair["source_revision"])} || exit 70
test "$({source} cat-file -t {Q(pair["source_revision"] + ":framework")})" = tree || exit 70
test "$({source} rev-parse --verify {Q(pair["source_revision"] + ":framework")})" = {Q(pair["source_tree"])} || exit 70
"""
    sink_checkout = ""
    if sink is not None:
        source = home + "/sink-source"
        cloud_env.append(f"JOURNEY_SINK_CHECKOUT={source}")
        sink_checkout = f"""echo {Q(sink["bundle_sha256"] + "  " + remote + "/sink.bundle")} | sha256sum -c - || exit 70
rm -rf sink-source
git init --quiet sink-source || exit 70
git -C sink-source fetch --quiet {Q(remote + "/sink.bundle")} refs/heads/sink || exit 70
git -C sink-source checkout --quiet --detach {Q(sink["commit"])} || exit 70
test "$(git -C sink-source rev-parse HEAD)" = {Q(sink["commit"])} || exit 70
echo {Q(sink["sha256"] + "  " + source + "/" + sink["file"])} | sha256sum -c - || exit 70
"""
    exports = "export " + " ".join(Q(e) for e in cloud_env)
    return f"""set -u
mkdir -p {Q(release + "/cloud/empty-docker-config")}
{{ uname -m; docker info --format '{{{{.Architecture}}}}'; }} > {Q(release + "/host-architecture")} 2>/dev/null
chmod 0700 {Q(release + "/cloud/empty-docker-config")}
echo {Q(bundle_sha256 + "  " + remote + "/cloud.bundle")} | sha256sum -c - || exit 70
{image_check}
cd {Q(home)}
rm -rf cloud-origin cloud-source
git init --quiet --bare cloud-origin || exit 70
git --git-dir=cloud-origin fetch --quiet --no-tags {Q(remote + "/cloud.bundle")} {refs} || exit 70
git --git-dir=cloud-origin symbolic-ref HEAD refs/heads/main || exit 70
git clone --quiet cloud-origin cloud-source || exit 70
{checkout}
test "$(git -C cloud-source rev-parse HEAD)" = {Q(cloud_sha)} || exit 70
{rollback_tag_check}{sink_checkout}{pair_check}cd {Q(home + "/cloud-source")}
git config user.name 'aweb release gate'
git config user.email 'release-gate@localhost'
{exports}
{cloud_command} > {Q(release + "/cloud/gate-output.log")} 2>&1
status=$?
printf '%s\\n' "$status" > {Q(release + "/cloud/exit")}
test "$status" = 0 || exit 1
"""


class ReleaseExecutor(Executor):
    """The guest executor with Cloud's inputs placed before the gate starts."""

    def __init__(self, config, directory, source, command, provider, *, release):
        super().__init__(config, directory, source, command, provider)
        self.release = release

    def prepare(self, server, timeout):
        super().prepare(server, timeout)
        self.upload(self.release["bundle"], REMOTE + "/cloud.bundle", mode="0444")
        if self.release.get("sink"):
            self.upload(self.release["sink"], REMOTE + "/sink.bundle", mode="0444")
        if self.release["archive"]:
            self.upload(
                self.release["archive"], REMOTE + "/cloud-image.tar", mode="0444"
            )
        pair = self.release.get("pair")
        if pair:
            place_pair(self, pair)
            self.run(
                f"install -d -m 0700 -o gateuser -g gateuser {Q(self.release['private'])}",
                "private-directory",
            )
            self.prepare_pair_source(pair)
        if self.release["hermes_key"] is None:
            return
        self.run(
            f"install -d -o root -g gateuser -m 0710 {GUEST_KEY_DIRECTORY}",
            "hermes-directory",
        )
        self.upload(
            self.release["hermes_key"],
            GUEST_KEY,
            owner="gateuser:gateuser",
            mode="0600",
        )

    def prepare_pair_source(self, pair):
        """The pair's source as a root-owned, read-only bare repository, checked against its bundle and the
        receipt's commit and framework tree before the gate starts."""
        source = self.release["pair_source"]
        self.upload(source["bundle"], GUEST_PAIR_SOURCE_BUNDLE, mode="0444")
        commit, tree = pair["source_revision"], pair["source_tree"]
        program = f"""set -euo pipefail
echo {Q(source["sha256"] + "  " + GUEST_PAIR_SOURCE_BUNDLE)} | sha256sum -c -
test ! -e {GUEST_PAIR_SOURCE}
git init --quiet --bare {GUEST_PAIR_SOURCE}
git --git-dir={GUEST_PAIR_SOURCE} fetch --quiet {GUEST_PAIR_SOURCE_BUNDLE} refs/heads/pair-source:refs/heads/pair-source
git --git-dir={GUEST_PAIR_SOURCE} symbolic-ref HEAD refs/heads/pair-source
test "$(git --git-dir={GUEST_PAIR_SOURCE} rev-parse --verify HEAD)" = {Q(commit)}
test "$(git --git-dir={GUEST_PAIR_SOURCE} rev-parse --verify refs/heads/pair-source)" = {Q(commit)}
test "$(git --git-dir={GUEST_PAIR_SOURCE} cat-file -t {Q(commit + ":framework")})" = tree
test "$(git --git-dir={GUEST_PAIR_SOURCE} rev-parse --verify {Q(commit + ":framework")})" = {Q(tree)}
chown -R root:root {GUEST_PAIR_SOURCE}
chmod -R a-w {GUEST_PAIR_SOURCE}
"""
        self.run("bash -c " + Q(program), "pair-source")

    def collect(self, server, timeout):
        self.deadline = time.monotonic() + timeout
        self.run(f"rm -f {GUEST_KEY}", "hermes-key-removed")
        if self.release.get("private"):
            self.close_private()
        return super().collect(server, timeout)

    def close_private(self):
        """Stop what could write the private directory and prove it absent, or refuse collection.

        The stage removes its private directory itself; nothing here reads or
        removes it. Bulk evidence is collected only after a definite absence: a
        present directory, an unreadable one, or a closure that did not report is
        a refusal, and the guest's deletion goes on without that archive."""
        private = self.release["private"]
        result = self.run(
            self.env(root=True)
            + f"timeout --signal=KILL 60 python3 {REMOTE}/operator/vm_gate/private_channel.py close "
            + f"{Q(private)} gateuser",
            "private-closure",
            check=False,
        )
        try:
            closure = json.loads(result.stdout)
        except ValueError:
            closure = None
        proven = (
            result.returncode == 0
            and isinstance(closure, dict)
            and closure.get("proven_absent") is True
        )
        (self.directory / "private-closure.json").write_text(
            json.dumps(
                {
                    "path": private,
                    "exit": result.returncode,
                    "closure": closure,
                    "proven_absent": proven,
                },
                indent=2,
            )
            + "\n"
        )
        if not proven:
            raise Infrastructure(
                f"the run's private directory {private} is not proven absent: bulk evidence refused"
            )


def well_formed(fields):
    """One summary row: a stage, a result, a log and nonnegative finite seconds."""
    if len(fields) != 4 or not all(fields[:3]):
        return False
    try:
        seconds = float(fields[3])
    except ValueError:
        return False
    return math.isfinite(seconds) and seconds >= 0


def exact_stage_verdicts(summary, stages):
    """Verdicts from the one summary.tsv a gate wrote, its rows read raw.

    A row is exactly stage, result, log and elapsed seconds, as the pilot's
    gate writes it. A row that is not those four fields, with a stage, a result,
    a log and a nonnegative number of seconds, reads MALFORMED; a stage written
    twice reads REPEATED; a required stage absent reads MISSING. None of these
    is PASSED, so each is red."""
    verdicts = {}
    if summary.is_file():
        for number, line in enumerate(summary.read_text().splitlines(), start=1):
            fields = line.split("\t")
            if not well_formed(fields):
                verdicts[f"line {number}"] = "MALFORMED"
            elif fields[0] in verdicts:
                verdicts[fields[0]] = "REPEATED"
            else:
                verdicts[fields[0]] = fields[1]
    return {
        **verdicts,
        **{stage: verdicts.get(stage, "MISSING") for stage in stages},
    }


def founder_stage_verdicts(evidence, cloud_sha):
    """Only the selected diagnostic, never the full project's missing-stage policy."""
    required = ("tool-image", "image", "founder")
    summary = Path(evidence) / "tmp" / f"aweb-cloud-gate-{cloud_sha}" / "summary.tsv"
    result = exact_stage_verdicts(summary, required)
    for name in set(result) - set(required):
        if result[name] not in ("MALFORMED", "REPEATED"):
            result[name] = "UNEXPECTED: " + result[name]
    return result


def cloud_stage_verdicts(
    evidence, cloud_sha, cloud=CLOUD_PROJECTS["ac"], journeys=False, pair_row=None
):
    """Each stage's verdict, from the gate's own summary in the evidence.

    The required stages read MISSING when absent; a journeys head requires its
    journeys stage too, and a run with an installed pair the head's pair row. A
    project whose every row counts also reports each further row it wrote, so a
    new stage is judged without a launcher change."""
    stages = (*cloud.stages, "journeys") if journeys else cloud.stages
    if pair_row is not None:
        stages = (*stages, pair_row)
    if cloud.exact_summary:
        return exact_stage_verdicts(
            Path(evidence)
            / "tmp"
            / f"{cloud.evidence_prefix}{cloud_sha}"
            / "summary.tsv",
            stages,
        )
    verdicts = {}
    for summary in sorted(
        (Path(evidence) / "tmp").glob(
            f"{cloud.evidence_prefix}{cloud_sha}*/summary.tsv"
        )
    ):
        for line in summary.read_text().splitlines():
            fields = line.split("\t")
            if len(fields) >= 2 and not line.startswith("#"):
                verdicts[fields[0]] = fields[1]
    required = {stage: verdicts.get(stage, "MISSING") for stage in stages}
    if not cloud.every_row:
        return required
    return {**verdicts, **required}


def suite_record(evidence, suite):
    root = Path(evidence) / ("var/log/vm-gate/release/" + suite)
    exit_file = root / "exit"
    value = exit_file.read_text().strip() if exit_file.exists() else ""
    return {
        "exit": int(value) if value.isdigit() else None,
        "evidence": str(root),
    }
