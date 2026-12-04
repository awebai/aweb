"""A servers spec's images: the released Cloud index and the one qualified registry export.

The spec's optional, closed `images` member names at most these two. Each
names its linux/amd64 member, config and revision; Cloud by its released
index and its retained archive, the registry by its qualifying run's receipt,
whose own evidence holds the exported archive. Admission binds every entry
before any machine exists. Staging freezes a run-owned copy of each archive
and reads its whole descriptor graph from that copy, in memory: nothing is
extracted on the host. The guest loads the copy (image_load.py).
"""

import hashlib
import json
import re
import shutil
import tarfile
from pathlib import Path

from .errors import Refused
from .image_load import top

PLATFORM = "linux/amd64"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
SHA = re.compile(r"[0-9a-f]{40}")
INDEX = re.compile(r"[^\s@]+@(sha256:[0-9a-f]{64})")
COMMON = {"manifest", "config", "platform", "revision", "archive_sha256"}
FIELDS = {
    "cloud": COMMON | {"index", "archive"},
    "registry": COMMON
    | {
        "receipt",
        "receipt_sha256",
        "run_id",
        "spec_sha256",
        "source",
        "step",
        "artifact",
    },
}
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
REVISION_LABEL = "org.opencontainers.image.revision"
SERVERS_ARTIFACTS = "var/log/vm-gate/servers/artifacts"


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def admit(images, state_root, green):
    """The spec's images bound to their sources, or a refusal; {} when the spec names none."""
    if images is None:
        return {}
    if not isinstance(images, dict) or not images:
        raise Refused("the spec's images names cloud, registry or both")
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
        digests = ["manifest", "config", "archive_sha256"]
        if name == "registry":
            digests += ["receipt_sha256", "spec_sha256"]
        for field in digests:
            if not isinstance(entry[field], str) or not DIGEST.fullmatch(entry[field]):
                raise Refused(f"image {name}'s {field} is a full sha256:<hex> digest")
        if not isinstance(entry["revision"], str) or not SHA.fullmatch(
            entry["revision"]
        ):
            raise Refused(f"image {name}'s revision is a full commit")
        if name == "cloud":
            archive = cloud_archive(entry)
        else:
            archive = registry_archive(entry, state_root, green)
        admitted[name] = {**entry, "top": top(entry), "archive": str(archive)}
    return admitted


def cloud_archive(entry):
    if not isinstance(entry["index"], str) or not INDEX.fullmatch(entry["index"]):
        raise Refused("image cloud's index is <repository>@sha256:<index>")
    archive = Path(entry["archive"])
    if not archive.is_absolute():
        raise Refused("image cloud's archive is an absolute path")
    if not archive.is_file():
        raise Refused(f"image cloud: no archive at {archive}")
    return archive


def registry_archive(entry, state_root, green):
    """The export its qualifying run kept: found through that run's receipt and evidence."""
    path = Path(entry["receipt"])
    try:
        text = path.read_bytes()
    except OSError as error:
        raise Refused(f"image registry: no receipt at {path}: {error}") from None
    held = "sha256:" + hashlib.sha256(text).hexdigest()
    if held != entry["receipt_sha256"]:
        raise Refused(
            f"image registry: the receipt is {held}, not {entry['receipt_sha256']}"
        )
    receipt = json.loads(text)
    if receipt.get("project") != "servers":
        raise Refused("image registry: its receipt is not a servers run's")
    if receipt.get("run_id") != entry["run_id"]:
        raise Refused(
            f"image registry: the receipt is run {receipt.get('run_id')}, not {entry['run_id']}"
        )
    if receipt.get("spec_sha256") != entry["spec_sha256"]:
        raise Refused(
            f"image registry: the run's spec is {receipt.get('spec_sha256')}, not {entry['spec_sha256']}"
        )
    if (
        receipt.get("exit") != 0
        or receipt.get("result_error") is not None
        or not green(receipt)
    ):
        raise Refused(f"image registry: run {entry['run_id']} did not pass")
    source = (receipt.get("sources") or {}).get(entry["source"])
    if source is None:
        raise Refused(f"image registry: the run has no source {entry['source']}")
    if source.get("commit") != entry["revision"]:
        raise Refused(
            f"image registry: the run's {entry['source']} is {source.get('commit')}, not {entry['revision']}"
        )
    steps = [s for s in receipt["result"]["steps"] if s.get("name") == entry["step"]]
    if len(steps) != 1:
        raise Refused(f"image registry: the run has no step {entry['step']}")
    if (steps[0].get("artifacts") or {}).get(entry["artifact"]) != entry[
        "archive_sha256"
    ]:
        raise Refused(
            f"image registry: step {entry['step']} kept no {entry['artifact']} of {entry['archive_sha256']}"
        )
    if state_root is None:
        raise Refused(
            "image registry: its run is found under the operator's state_root"
        )
    evidence = (Path(state_root) / "runs" / entry["run_id"] / "evidence").resolve()
    if Path(receipt.get("evidence") or "").resolve() != evidence:
        raise Refused(
            f"image registry: the run's evidence is not in the launcher's custody at {evidence}"
        )
    base = (evidence / SERVERS_ARTIFACTS / entry["step"]).resolve()
    archive = (base / entry["artifact"]).resolve()
    if Path(entry["artifact"]).is_absolute() or not archive.is_relative_to(base):
        raise Refused(
            "image registry: the artifact is a path inside its step's kept artifacts"
        )
    if not archive.is_file():
        raise Refused(f"image registry: no archive at {archive}")
    return archive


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
                "index": entry["top"] if "index" in entry else None,
                "reference": entry.get("index"),
                "manifest": entry["manifest"],
                "config": entry["config"],
                "platform": entry["platform"],
                "revision": entry["revision"],
                "archive": entry["archive"],
                "archive_sha256": received,
                "graph": graph,
            }
            if name == "registry":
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

    def walk(self, descriptor):
        """Read a manifest or index and everything it reaches; return the document."""
        document = self.blob(descriptor, keep=True)
        media = descriptor.get("mediaType") or document.get("mediaType")
        if media in INDEX_TYPES:
            for child in document.get("manifests") or []:
                self.walk(child)
        elif media in MANIFEST_TYPES:
            self.blob(document.get("config") or {}, keep=False)
            for layer in document.get("layers") or []:
                self.blob(layer, keep=False)
        else:
            raise Refused(
                f"{descriptor.get('digest')} is a {media!r}, not an image index or manifest"
            )
        return document


def read_graph(archive, entry):
    """Check every reachable blob and the linux/amd64 member, config and revision the entry names."""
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
            document = graph.walk(named[0])
            os_name, architecture = entry["platform"].split("/")
            others = []
            if "manifests" in document:
                members = [
                    d
                    for d in document["manifests"]
                    if (d.get("platform") or {}).get("os") == os_name
                    and (d.get("platform") or {}).get("architecture") == architecture
                ]
                if len(members) != 1:
                    raise Refused(f"the index has no single {entry['platform']} member")
                member = members[0]
                others = [
                    {
                        "digest": d["digest"],
                        "platform": d.get("platform"),
                        "annotations": d.get("annotations"),
                    }
                    for d in document["manifests"]
                    if d is not member
                ]
                manifest = graph.blob(member, keep=True)
            else:
                member, manifest = named[0], document
            if member["digest"] != entry["manifest"]:
                raise Refused(
                    f"the {entry['platform']} member is {member['digest']}, not {entry['manifest']}"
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
    return {
        "descriptors": len(graph.read),
        "other_manifests": others,
    }
