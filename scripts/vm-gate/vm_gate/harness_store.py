"""Operator-owned dataset generations, accessed under Merak's exclusive slot.

One raw virtio disk per dump. The first 64 KiB contain its length-prefixed
JSON manifest; the following manifest.bytes bytes are the original dump.
No guest filesystem or archive is mounted or unpacked on the host.
"""

import hashlib
import json
import os
import re
import shutil
import time
from datetime import datetime

HEADER = 65536
CAP = 150_000_000_000
SCALES = ("full", "small")
RUN = re.compile(r"vm-[a-f0-9]{32}")


def encoded(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def check_seed(seed):
    if not isinstance(seed, dict) or set(seed) != {
        "cohort_seed",
        "scale_parameters",
        "cloner_version",
    }:
        raise ValueError(
            "seed requires cohort_seed, scale_parameters and cloner_version"
        )
    if not isinstance(seed["cloner_version"], str) or not seed["cloner_version"]:
        raise ValueError("missing cloner version")
    if type(seed["cohort_seed"]) not in (int, str) or not str(seed["cohort_seed"]):
        raise ValueError("invalid cohort seed")
    if not isinstance(seed["scale_parameters"], dict) or not seed["scale_parameters"]:
        raise ValueError("missing scale parameters")
    if len(encoded(seed)) > HEADER // 2:
        raise ValueError("seed too large")


def check_manifest(meta, limit):
    if not isinstance(meta, dict) or set(meta) != {
        "scale",
        "seed",
        "bytes",
        "sha256",
        "migration_heads",
        "created_at",
    }:
        raise ValueError("invalid dataset manifest fields")
    check_seed(meta["seed"])
    if (
        meta["scale"] not in SCALES
        or type(meta["bytes"]) is not int
        or not 0 < meta["bytes"] <= limit
    ):
        raise ValueError("dataset scale or size exceeds admission")
    if not isinstance(meta["sha256"], str) or not re.fullmatch(
        "[a-f0-9]{64}", meta["sha256"]
    ):
        raise ValueError("invalid dataset digest")
    heads = meta["migration_heads"]
    if (
        not isinstance(heads, dict)
        or not heads
        or not all(isinstance(v, str) and v for v in heads.values())
    ):
        raise ValueError("missing migration heads")
    if (
        not isinstance(meta["created_at"], str)
        or datetime.fromisoformat(meta["created_at"]).tzinfo is None
    ):
        raise ValueError("dataset creation time needs a timezone")


def disk_size(n):
    return HEADER + ((n + 511) // 512) * 512


def check_deadline(deadline):
    if deadline is not None and time.monotonic() >= deadline:
        raise ValueError("dataset verification exceeded the admitted slot window")


def copy_dump(source, dest, meta, deadline=None):
    left = meta["bytes"]
    digest = hashlib.sha256()
    while left:
        check_deadline(deadline)
        chunk = source.read(min(left, 1024 * 1024))
        if not chunk:
            raise ValueError("truncated dataset")
        digest.update(chunk)
        if dest is not None:
            dest.write(chunk)
        left -= len(chunk)
    if digest.hexdigest() != meta["sha256"]:
        raise ValueError("dataset digest mismatch")


def write_disk(path, meta, source, limit):
    check_manifest(meta, limit)
    raw = encoded(meta)
    if len(raw) > HEADER - 4:
        raise ValueError("dataset manifest too large")
    with path.open("r+b", buffering=0) as out:
        out.seek(HEADER)
        copy_dump(source, out, meta)
        if source.read(1):
            raise ValueError("dump exceeds its manifest size")
        out.seek(0)
        out.write(len(raw).to_bytes(4, "big") + raw)
        os.fsync(out.fileno())


def read_disk(path, scale, limit, dest=None, deadline=None):
    with path.open("rb") as src:
        length = int.from_bytes(src.read(4), "big")
        if not 0 < length <= HEADER - 4:
            raise ValueError("incomplete or invalid manifest header")
        raw = src.read(length)
        meta = json.loads(raw)
        check_manifest(meta, limit)
        if meta["scale"] != scale or raw != encoded(meta):
            raise ValueError("wrong scale or noncanonical disk manifest")
        src.seek(HEADER)
        copy_dump(src, dest, meta, deadline)
    return {"manifest": meta, "manifest_sha256": hashlib.sha256(raw).hexdigest()}


def collect_old(root):
    current = (root / "current").resolve()
    for path in root.iterdir():
        if RUN.fullmatch(path.name) and path.resolve() != current:
            shutil.rmtree(path)
        elif path.name == ".next":
            path.unlink()


def admit(root, run, request, deadline=None):
    """Check space and input integrity inside the host lock, before boot."""
    if not RUN.fullmatch(run):
        raise ValueError("invalid dataset generation")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    collect_old(root)
    peak, reserve = request["guest_peak_bytes"], request["reserve_bytes"]
    if any(type(v) is not int or v <= 0 for v in (peak, reserve)):
        raise ValueError("invalid disk budget")
    needed = peak + reserve
    build = request["operation"] == "build"
    if build:
        limits = request["export_bytes"]
        if (
            not isinstance(limits, dict)
            or set(limits) != set(SCALES)
            or any(type(v) is not int or v <= 0 for v in limits.values())
            or sum(limits.values()) > CAP
        ):
            raise ValueError("invalid export limits for dataset pair")
        check_seed(request["seed"])
        needed += sum(disk_size(v) for v in limits.values())
    if shutil.disk_usage(root).free < needed:
        raise ValueError("insufficient host space for overlay, export and cleanup")
    if build:
        generation = root / run
        generation.mkdir(mode=0o700)
        disks = {}
        for scale in SCALES:
            disks[scale] = generation / (scale + ".disk")
            with disks[scale].open("xb") as stream:
                stream.truncate(disk_size(limits[scale]))
        return disks
    if request["operation"] != "measure" or request["scale"] not in SCALES:
        raise ValueError("unknown harness operation or scale")
    scale = request["scale"]
    path = (root / "current" / (scale + ".disk")).resolve(strict=True)
    verified = read_disk(path, scale, CAP, deadline=deadline)
    if verified["manifest"]["bytes"] > peak:
        raise ValueError("guest peak estimate cannot hold the staged input")
    if verified["manifest_sha256"] != request["manifest_sha256"]:
        raise ValueError("requested manifest digest differs from published dataset")
    return {scale: path}


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(root, run, request, deadline=None):
    """The QEMU writer is gone. Verify both disks before switching the pair."""
    generation = root / run
    records = {}
    for scale in SCALES:
        path = generation / (scale + ".disk")
        records[scale] = read_disk(
            path, scale, request["export_bytes"][scale], deadline=deadline
        )
        meta = records[scale]["manifest"]
        if meta["seed"] != request["seed"]:
            raise ValueError("exported seed differs from requested seed")
        with path.open("r+b") as stream:
            stream.truncate(disk_size(meta["bytes"]))
            stream.flush()
            os.fsync(stream.fileno())
    if (
        records["full"]["manifest"]["migration_heads"]
        != records["small"]["manifest"]["migration_heads"]
    ):
        raise ValueError("migration heads differ across dataset pair")
    sync_dir(generation)
    (root / ".next").symlink_to(run)
    check_deadline(deadline)
    (root / ".next").replace(root / "current")
    sync_dir(root)
    collect_old(root)
    return records
