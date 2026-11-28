"""Guest side of the fixed pilot Make interface. Runs as gateuser."""

import json
import os
import resource
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

from . import harness_store as store

ROOT = Path("/opt/vm-gate/harness")
LOGS = Path("/var/log/vm-gate/harness")


def read_object(path, limit):
    if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > limit:
        raise ValueError(f"invalid or oversized {path.name}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"oversized {path.name}")
    result = json.loads(data)
    if not isinstance(result, dict) or not result:
        raise ValueError(f"expected JSON object in {path.name}")
    return result


def measure(env, out):
    # The pilot signals when restore completes. The enclosing guest supervisor
    # bounds the whole operation, including restore, report export and teardown.
    marker = out / "scenario-started"
    env["HARNESS_SCENARIO_STARTED"] = str(marker)
    with subprocess.Popen(
        ["make", "harness-run"], cwd=ROOT / "pilot", env=env
    ) as child:
        started = None
        while True:
            if started is None and marker.exists():
                started = time.monotonic()
            if started is not None and time.monotonic() - started >= 5400:
                child.kill()
                raise ValueError("scenario exceeded 90 minutes")
            try:
                code = child.wait(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                continue
    report = out / "report.json"
    if report.exists() or code == 0:
        (LOGS / "report.json").write_bytes(
            store.encoded(read_object(report, 16 * 1024 * 1024))
        )
    if code:
        raise subprocess.CalledProcessError(code, ["make", "harness-run"])
    if not marker.is_file():
        raise ValueError("scenario did not signal the end of restore")


def main():
    request = json.loads((ROOT / "request.json").read_text())
    logs = LOGS
    logs.mkdir(exist_ok=True)
    (logs / "process-limits.json").write_bytes(
        store.encoded({"nofile": resource.getrlimit(resource.RLIMIT_NOFILE)})
    )
    out = ROOT / "output"
    env = dict(os.environ, HARNESS_SOURCE_SHA=request["sha"], HARNESS_OUTPUT=str(out))
    if request["operation"] == "build":
        seed = ROOT / "seed.json"
        env["HARNESS_SEED_SPEC"] = str(seed)
        subprocess.run(
            ["make", "harness-build"], cwd=ROOT / "pilot", env=env, check=True
        )
        for scale in store.SCALES:
            manifest = read_object(out / (scale + ".json"), store.HEADER - 4)
            if (
                manifest.get("scale") != scale
                or manifest.get("seed") != request["seed"]
            ):
                raise ValueError("wrong output scale or seed")
            dump = out / (scale + ".dump")
            if not stat.S_ISREG(dump.lstat().st_mode):
                raise ValueError("expected regular dump")
            with dump.open("rb") as src:
                store.write_disk(
                    device(scale), manifest, src, request["export_bytes"][scale]
                )
        return
    env.update(
        HARNESS_SCENARIO=request["scenario"],
        HARNESS_DATASET=str(ROOT / "input.dump"),
        HARNESS_MANIFEST=str(ROOT / "input.json"),
    )
    measure(env, out)


def prepare():
    request = json.loads((ROOT / "request.json").read_bytes())
    logs = LOGS
    logs.mkdir()
    shutil.chown(logs, user="gateuser", group="gateuser")
    free = shutil.disk_usage(ROOT).free
    (logs / "capacity.json").write_text(
        json.dumps(
            {
                "guest_free_bytes": free,
                "estimated_guest_peak_bytes": request["guest_peak_bytes"],
                "ip_local_port_range": Path("/proc/sys/net/ipv4/ip_local_port_range")
                .read_text()
                .strip(),
            }
        )
    )
    if request["guest_peak_bytes"] * 10 > free * 7:
        raise ValueError("estimated peak exceeds 70% of available guest filesystem")
    scales = store.SCALES if request["operation"] == "build" else (request["scale"],)
    for scale in scales:
        disk = device(scale).resolve(strict=True)
        if not stat.S_ISBLK(disk.stat().st_mode):
            raise ValueError("missing harness block device")
        readonly = Path("/sys/class/block", disk.name, "ro").read_text().strip()
        if request["operation"] == "build":
            if readonly != "0":
                raise ValueError("export disk must be writable")
            shutil.chown(disk, group="gateuser")
            disk.chmod(0o660)
        elif readonly != "1":
            raise ValueError("dataset disk must be read-only")
    if request["operation"] == "build":
        return
    scale = request["scale"]
    # Import a verified stream into the run user's private workspace. The
    # underlying virtio medium is read-only, even to the guest administrator.
    with (ROOT / "input.dump").open("xb") as dst:
        record = store.read_disk(device(scale), scale, store.CAP, dst)
    if request["manifest_sha256"] != record["manifest_sha256"]:
        raise ValueError("guest read a different dataset manifest")
    manifest = ROOT / "input.json"
    manifest.write_bytes(store.encoded(record["manifest"]))
    for path in (ROOT / "input.dump", manifest):
        path.chmod(0o444)


def device(scale):
    return Path("/dev/disk/by-id") / ("virtio-awh-" + scale)


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        prepare()
    else:
        main()
