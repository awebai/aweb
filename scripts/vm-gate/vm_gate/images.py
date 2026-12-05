"""A servers spec's images: the qualified registry export and the Cloud release export.

The spec's optional, closed `images` member names at most these two. Each
entry names its linux/amd64 manifest, config and revision, and the qualifying
run that exported it. The registry export's layout names that manifest. The
Cloud release export's layout names the release's image index, which the
entry names too: its one linux/amd64 member must be the manifest, and the
index must be one the operator approved (servers_cloud_indexes). Admission
binds each image before any machine exists, to its run as the launcher itself
kept it under the operator's state_root: the completed summary, the exact
spec it ran, the runner's own result and the export in the run's evidence. No
link and no traversal is followed on the way, and the caller's receipt must
agree with those records; it never stands in for them. Staging freezes a
run-owned copy of each export and reads its whole descriptor graph from that
copy, in memory: nothing is extracted on the host. The guest loads the copy
(image_load.py).
"""

import hashlib
import json
import re
import shutil
import stat
import tarfile
from pathlib import Path, PurePosixPath

from .errors import Refused
from .image_load import top

PLATFORM = "linux/amd64"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
SHA = re.compile(r"[0-9a-f]{40}")
RUN_ID = re.compile(r"vm-[0-9a-f]{32}")
STEP = re.compile(r"[a-z0-9][a-z0-9-]*")
PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")
EXPORT_FIELDS = {
    "manifest",
    "config",
    "platform",
    "revision",
    "archive_sha256",
    "receipt",
    "receipt_sha256",
    "run_id",
    "spec_sha256",
    "source",
    "step",
    "artifact",
}
FIELDS = {
    "registry": EXPORT_FIELDS,
    "cloud": EXPORT_FIELDS | {"index"},
}
INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
REVISION_LABEL = "org.opencontainers.image.revision"
SERVERS_OUT = ("var", "log", "vm-gate", "servers")


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def admit(images, state_root, approved_cloud_indexes=()):
    """The spec's images bound to their qualifying runs, or a refusal; {} when the spec names none."""
    if images is None:
        return {}
    if not isinstance(images, dict) or not images:
        raise Refused("the spec's images names the registry, the cloud or both")
    unknown = sorted(set(images) - set(FIELDS))
    if unknown:
        raise Refused(f"the spec names unknown images: {', '.join(unknown)}")
    admitted = {}
    for name, entry in images.items():
        if not isinstance(entry, dict):
            raise Refused(f"image {name} is an object of its fields")
        extra = sorted(set(entry) - FIELDS[name])
        if extra:
            raise Refused(f"image {name} has unknown fields: {', '.join(extra)}")
        missing = sorted(FIELDS[name] - set(entry))
        if missing:
            raise Refused(f"image {name} has missing fields: {', '.join(missing)}")
        if entry["platform"] != PLATFORM:
            raise Refused(
                f"image {name} is {entry['platform']!r}: the witness runs {PLATFORM}"
            )
        for field in sorted(
            {"manifest", "config", "archive_sha256", "receipt_sha256", "spec_sha256"}
            | ({"index"} & set(entry))
        ):
            if not isinstance(entry[field], str) or not DIGEST.fullmatch(entry[field]):
                raise Refused(f"image {name}'s {field} is a full sha256:<hex> digest")
        if "index" in entry and entry["index"] not in approved_cloud_indexes:
            raise Refused(
                f"image {name}'s index {entry['index']} is not one the operator approved "
                "(servers_cloud_indexes)"
            )
        if not isinstance(entry["revision"], str) or not SHA.fullmatch(
            entry["revision"]
        ):
            raise Refused(f"image {name}'s revision is a full commit")
        archive = qualified_archive(name, entry, state_root)
        admitted[name] = {**entry, "top": top(entry), "archive": str(archive)}
    return admitted


def custody(name, base, parts, *, kind):
    """base/parts..., refusing any symbolic link on the way and anything but `kind` at the end."""
    path = base
    for part in parts:
        path = path / part
        try:
            mode = path.lstat().st_mode
        except OSError as error:
            raise Refused(f"image {name}: nothing at {path}: {error}") from None
        if stat.S_ISLNK(mode):
            raise Refused(
                f"image {name}: {path} is a symbolic link, outside the launcher's custody"
            )
    if not (stat.S_ISDIR(mode) if kind == "directory" else stat.S_ISREG(mode)):
        raise Refused(f"image {name}: {path} is not a {kind}")
    return path


def read_json(name, path):
    try:
        return json.loads(path.read_bytes())
    except ValueError as error:
        raise Refused(f"image {name}: {path} is not JSON: {error}") from None


def run_directory(name, entry, state_root):
    """The qualifying run's directory, named only by checked identifiers under the fixed root."""
    if state_root is None:
        raise Refused(f"image {name}: its run is found under the operator's state_root")
    root = Path(state_root)
    if not root.is_absolute() or root.resolve() != root:
        raise Refused(
            f"image {name}: the operator's state_root {root} is not an absolute path free of links"
        )
    if not isinstance(entry["run_id"], str) or not RUN_ID.fullmatch(entry["run_id"]):
        raise Refused(f"image {name}: run_id is a launcher run id, vm-<32 hex>")
    if not isinstance(entry["step"], str) or not STEP.fullmatch(entry["step"]):
        raise Refused(f"image {name}: step is a plain step name")
    artifact = entry["artifact"]
    parts = PurePosixPath(artifact).parts if isinstance(artifact, str) else ()
    if (
        not parts
        or "/".join(parts) != artifact
        or not all(PART.fullmatch(part) for part in parts)
    ):
        raise Refused(
            f"image {name}: artifact is a relative path of plain names inside its step's kept artifacts"
        )
    return custody(name, root, ("runs", entry["run_id"]), kind="directory"), parts


def qualified_archive(name, entry, state_root):
    """The export its qualifying run kept, judged by the launcher's own records of that run."""
    from . import servers

    run, parts = run_directory(name, entry, state_root)
    summary = read_json(name, custody(name, run, ("summary.json",), kind="file"))
    if (
        summary.get("run_id") != entry["run_id"]
        or summary.get("state") != "closed"
        or summary.get("exit") != 0
        or summary.get("infrastructure") is not None
    ):
        raise Refused(
            f"image {name}: run {entry['run_id']} is not completed green in the launcher's summary"
        )
    spec_path = custody(name, run, ("servers-spec.json",), kind="file")
    ran = "sha256:" + hashlib.sha256(spec_path.read_bytes()).hexdigest()
    if ran != entry["spec_sha256"]:
        raise Refused(
            f"image {name}: the run's spec is {ran}, not {entry['spec_sha256']}"
        )
    spec = read_json(name, spec_path)
    source = (spec.get("sources") or {}).get(entry["source"])
    if source is None:
        raise Refused(f"image {name}: the run has no source {entry['source']}")
    if source.get("commit") != entry["revision"]:
        raise Refused(
            f"image {name}: the run's {entry['source']} is {source.get('commit')}, not {entry['revision']}"
        )
    evidence = custody(name, run, ("evidence",), kind="directory")
    out = custody(name, evidence, SERVERS_OUT, kind="directory")
    result_path = out / "result.json"
    raw = (
        read_json(name, custody(name, out, ("result.json",), kind="file"))
        if result_path.exists() or result_path.is_symlink()
        else None
    )
    exit_path = out / "exit"
    suite_exit = (
        custody(name, out, ("exit",), kind="file").read_text().strip()
        if exit_path.exists() or exit_path.is_symlink()
        else ""
    )
    judged = {
        "result": raw,
        "spec_sha256": entry["spec_sha256"],
        "sources": spec["sources"],
    }
    reason = servers.infrastructure(judged)
    if reason:
        raise Refused(f"image {name}: run {entry['run_id']}: {reason}")
    if suite_exit != "0" or not servers.green(judged):
        raise Refused(f"image {name}: run {entry['run_id']} did not pass")
    steps = [s for s in raw["steps"] if s.get("name") == entry["step"]]
    if len(steps) != 1:
        raise Refused(f"image {name}: the run has no step {entry['step']}")
    if (steps[0].get("artifacts") or {}).get(entry["artifact"]) != entry[
        "archive_sha256"
    ]:
        raise Refused(
            f"image {name}: step {entry['step']} kept no {entry['artifact']} of {entry['archive_sha256']}"
        )
    archive = custody(
        name, evidence, (*SERVERS_OUT, "artifacts", entry["step"], *parts), kind="file"
    )
    bind_receipt(name, entry, evidence, raw)
    return archive


def bind_receipt(name, entry, evidence, raw):
    """The caller's receipt, held to the bytes it names and to the launcher's records."""
    path = Path(entry["receipt"])
    try:
        text = path.read_bytes()
    except OSError as error:
        raise Refused(f"image {name}: no receipt at {path}: {error}") from None
    held = "sha256:" + hashlib.sha256(text).hexdigest()
    if held != entry["receipt_sha256"]:
        raise Refused(
            f"image {name}: the receipt is {held}, not {entry['receipt_sha256']}"
        )
    try:
        receipt = json.loads(text)
    except ValueError as error:
        raise Refused(f"image {name}: the receipt is not JSON: {error}") from None
    if receipt.get("project") != "servers":
        raise Refused(f"image {name}: its receipt is not a servers run's")
    expected = {
        "run_id": entry["run_id"],
        "spec_sha256": entry["spec_sha256"],
        "exit": 0,
        "result_error": None,
        "evidence": str(evidence),
        "result": raw,
    }
    differing = sorted(k for k, v in expected.items() if receipt.get(k, ...) != v)
    if differing:
        raise Refused(
            f"image {name}: the receipt disagrees with the launcher's records of the run on "
            + ", ".join(differing)
        )


def stage(admitted, directory):
    """Freeze each archive into the run directory and read its graph from that copy.

    Every entry gains its staged path; the host's records are returned. A
    refusal leaves no copy behind."""
    staging = Path(directory) / "images"
    records = {}
    try:
        staging.mkdir(mode=0o700)
        for name, entry in admitted.items():
            staged = staging / f"{name}.oci.tar"
            shutil.copyfile(entry["archive"], staged)
            staged.chmod(0o400)
            received = file_sha256(staged)
            if received != entry["archive_sha256"]:
                raise Refused(
                    f"image {name}: the archive is {received}, not the admitted {entry['archive_sha256']}"
                )
            graph = read_graph(staged, entry)
            entry["staged"] = str(staged)
            records[name] = {
                **({"index": entry["index"]} if "index" in entry else {}),
                "manifest": entry["manifest"],
                "config": entry["config"],
                "platform": entry["platform"],
                "revision": entry["revision"],
                "archive": entry["archive"],
                "archive_sha256": received,
                "graph": graph,
            }
            records[name].update(
                {
                    k: entry[k]
                    for k in (
                        "run_id",
                        "receipt",
                        "receipt_sha256",
                        "spec_sha256",
                        "source",
                        "step",
                        "artifact",
                    )
                }
            )
    except BaseException:
        unstage(directory)
        raise
    return records


def unstage(directory):
    """Remove the run's copies; the originals stay where admission found them."""
    shutil.rmtree(Path(directory) / "images", ignore_errors=True)


def guest_record(directory, name):
    """What the guest's load printed for one image, failure included; None when it never ran."""
    path = Path(directory) / f"image-{name}.stdout"
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


class Graph:
    """An OCI layout's blobs, each read through the tar and checked against its descriptor."""

    def __init__(self, tar):
        self.tar = tar
        self.members = {m.name: m for m in tar.getmembers()}
        self.read = set()

    def blob(self, descriptor, keep):
        digest = descriptor.get("digest")
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            raise Refused(f"a descriptor names no digest: {descriptor}")
        member = self.members.get("blobs/sha256/" + digest.split(":", 1)[1])
        if member is None or not member.isfile():
            raise Refused(f"the archive holds no blob {digest}")
        hasher, kept, size = hashlib.sha256(), [], 0
        stream = self.tar.extractfile(member)
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            hasher.update(chunk)
            size += len(chunk)
            if keep:
                kept.append(chunk)
        if "sha256:" + hasher.hexdigest() != digest or size != descriptor.get("size"):
            raise Refused(f"blob {digest} is not its digest and size")
        self.read.add(digest)
        return json.loads(b"".join(kept)) if keep else None

    def manifest(self, descriptor):
        """Read an image manifest, its config and every layer; return the manifest."""
        document = self.blob(descriptor, keep=True)
        media = descriptor.get("mediaType") or document.get("mediaType")
        if media not in MANIFEST_TYPES:
            raise Refused(
                f"{descriptor.get('digest')} is a {media!r}, not an image manifest"
            )
        self.blob(document.get("config") or {}, keep=False)
        for layer in document.get("layers") or []:
            self.blob(layer, keep=False)
        return document

    def index(self, descriptor, platform):
        """Read an image index and every manifest it lists; return its one `platform` member."""
        document = self.blob(descriptor, keep=True)
        media = descriptor.get("mediaType") or document.get("mediaType")
        if media != INDEX_TYPE or document.get("mediaType") != INDEX_TYPE:
            raise Refused(
                f"{descriptor.get('digest')} is a {media!r}, not an image index"
            )
        members = document.get("manifests") or []
        for member in members:
            self.manifest(member)
        os_name, architecture = platform.split("/")
        matching = [
            m
            for m in members
            if m.get("platform") == {"os": os_name, "architecture": architecture}
        ]
        if len(matching) != 1:
            raise Refused(
                f"the index {descriptor.get('digest')} lists {len(matching) or 'no'} {platform} "
                "member" + ("s" if len(matching) > 1 else "") + ", not exactly one"
            )
        return matching[0]


def read_graph(archive, entry):
    """Check every reachable blob and the linux/amd64 manifest, config and revision the entry names."""
    try:
        with tarfile.open(archive) as tar:
            graph = Graph(tar)
            layout = (
                tar.extractfile(graph.members["index.json"])
                if "index.json" in graph.members
                else None
            )
            if layout is None:
                raise Refused(f"image {entry['top']}: the archive has no index.json")
            named = json.load(layout).get("manifests") or []
            if [d.get("digest") for d in named] != [entry["top"]]:
                raise Refused(
                    f"the archive's layout names {[d.get('digest') for d in named]}, not {entry['top']}"
                )
            selected = (
                graph.index(named[0], entry["platform"])
                if "index" in entry
                else named[0]
            )
            manifest = graph.manifest(selected)
            if selected["digest"] != entry["manifest"]:
                raise Refused(
                    f"the archive's {entry['platform']} manifest is {selected['digest']}, not {entry['manifest']}"
                )
            config_descriptor = manifest.get("config") or {}
            if config_descriptor.get("digest") != entry["config"]:
                raise Refused(
                    f"the {entry['platform']} config is {config_descriptor.get('digest')}, not {entry['config']}"
                )
            config = graph.blob(config_descriptor, keep=True)
            platform = f"{config.get('os')}/{config.get('architecture')}"
            if platform != entry["platform"]:
                raise Refused(f"the config is for {platform}, not {entry['platform']}")
            revision = ((config.get("config") or {}).get("Labels") or {}).get(
                REVISION_LABEL
            )
            if revision != entry["revision"]:
                raise Refused(
                    f"the config's revision is {revision}, not {entry['revision']}"
                )
    except (tarfile.TarError, ValueError, KeyError) as error:
        raise Refused(f"the archive is not a readable OCI layout: {error}") from None
    return {"descriptors": len(graph.read)}
