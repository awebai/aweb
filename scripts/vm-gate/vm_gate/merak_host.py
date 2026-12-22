"""Run on the Merak SSH host, with exclusive or bounded guest slots."""

from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import stat
import subprocess
import sys
import time


ROOT = Path.home() / ".local/share/aweb-gates"
LABEL = "aweb.merak.run"
# QEMU's own memory beyond the guest's.
QEMU_OVERHEAD_MIB = 4096
DOCKER_TIMEOUT_SECONDS = 120
SLOT_CLAIM = re.compile(r"slot-([1-9][0-9]*)\.claim\.json")


class SlotRefused(ValueError):
    """Admission failed before this run acquired any guest resources."""


def host_capacity():
    """This host's CPU count and memory in MiB, measured now."""
    total = next(
        int(line.split()[1]) // 1024
        for line in Path("/proc/meminfo").read_text().splitlines()
        if line.startswith("MemTotal:")
    )
    return os.cpu_count(), total


def guest_size(host_cpus, host_memory_mib):
    """The guest gets every CPU and the memory the host can spare.

    The host keeps an eighth of its memory, at least 2 GiB, plus QEMU's own
    overhead; the guest's memory is the rest. Nothing else runs here during
    a gate, so no CPU is held back.
    """
    if type(host_cpus) is not int or type(host_memory_mib) is not int:
        raise ValueError("host capacity is whole CPUs and MiB")
    reserve = max(host_memory_mib // 8, 2048)
    memory_mib = host_memory_mib - reserve - QEMU_OVERHEAD_MIB
    if host_cpus < 1 or memory_mib < 1024:
        raise ValueError("this host is too small for a gate guest")
    return host_cpus, memory_mib


RUN = re.compile(r"vm-[a-f0-9]{32}")
PREPARING = ".preparing-"


def docker(*args):
    return subprocess.run(
        ["docker", *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=DOCKER_TIMEOUT_SECONDS,
    ).stdout.strip()


def notify(**fields):
    print(json.dumps(fields), flush=True)


def firewall(action, run):
    result = subprocess.run(
        ["sudo", "-n", "/usr/local/sbin/aweb-merak-egress", action, run],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    receipt = json.loads(result.stdout)
    if receipt["run"] != run or receipt["present"] is not (action == "add"):
        raise RuntimeError("unexpected Merak firewall receipt")
    return receipt


def observe_guest(job, duration):
    """Observe physical host pressure while waiting for close, EOF or expiry."""
    start = time.monotonic()
    metrics = {"sample_interval_seconds": 5, "samples": 0, "sample_errors": 0}
    while True:
        try:
            info = {}
            for line in Path("/proc/meminfo").read_text().splitlines():
                key, value = line.split(":", 1)
                if key in {"MemTotal", "MemAvailable"}:
                    info[key] = int(value.split()[0]) * 1024
            used = info["MemTotal"] - info["MemAvailable"]
            free = shutil.disk_usage(job).free
            # The raw base's logical size is shared by every overlay. st_blocks
            # counts space actually allocated to this job's writable disk.
            disk = job / "disk.qcow2"
            allocated = disk.stat().st_blocks * 512 if disk.exists() else 0
            metrics.update(
                samples=metrics["samples"] + 1,
                host_memory_total_bytes=info["MemTotal"],
                host_used_peak_bytes=max(metrics.get("host_used_peak_bytes", 0), used),
                filesystem_min_free_bytes=min(
                    metrics.get("filesystem_min_free_bytes", free), free
                ),
                overlay_peak_allocated_bytes=max(
                    metrics.get("overlay_peak_allocated_bytes", 0), allocated
                ),
            )
        except (KeyError, OSError, ValueError):
            metrics["sample_errors"] += 1
        remaining = start + duration - time.monotonic()
        if remaining <= 0 or select.select([sys.stdin], [], [], min(5, remaining))[0]:
            break
    metrics["observed_seconds"] = time.monotonic() - start
    return metrics


def remove_guest(job):
    if job.is_symlink() or not RUN.fullmatch(job.name) or job.parent != ROOT / "runs":
        raise ValueError("invalid guest directory")
    path = ROOT / (job.name + ".closure.json")
    state = json.loads(path.read_bytes()) if path.exists() else None
    if state is not None:
        if (
            not isinstance(state, dict)
            or set(state)
            != {"teardown_pending", "run_id", "container_ids", "network_ids"}
            or state["teardown_pending"] is not True
            or state["run_id"] != job.name
            or any(
                not isinstance(state[key], list)
                or any(
                    not isinstance(identifier, str) or not identifier
                    for identifier in state[key]
                )
                for key in ("container_ids", "network_ids")
            )
        ):
            raise ValueError("invalid Merak teardown state")
    elif job.exists() and (job / "owner").read_text().strip() != job.name:
        raise ValueError("missing run directory ownership")
    # An unpublished directory can only contain the marker being written.
    # No launcher or firewall setup can use it before the rename.
    preparation = job.with_name(PREPARING + job.name)
    if preparation.is_symlink():
        raise ValueError("invalid guest preparation directory")
    if preparation.exists():
        (preparation / "owner").unlink(missing_ok=True)
        preparation.rmdir()
    selector = f"label={LABEL}={job.name}"
    ids = docker("ps", "-aq", "--no-trunc", "--filter", selector).splitlines()
    networks = docker(
        "network", "ls", "--no-trunc", "-q", "--filter", selector
    ).splitlines()
    # Preserve ownership and exact IDs before any destructive operation. A
    # retry removes only resources still labelled for this run and checks all
    # earlier IDs, including when a partial rmtree has removed the owner file.
    saved = state or {"container_ids": [], "network_ids": []}
    container_ids = list(dict.fromkeys([*saved["container_ids"], *ids]))
    network_ids = list(dict.fromkeys([*saved["network_ids"], *networks]))
    write_receipt(
        path,
        {
            "teardown_pending": True,
            "run_id": job.name,
            "container_ids": container_ids,
            "network_ids": network_ids,
        },
    )
    for identifier in ids:
        docker("rm", "-fv", identifier)
    remaining = docker("ps", "-aq", "--filter", selector)
    existing = set(docker("ps", "-aq", "--no-trunc").splitlines())
    if remaining or existing.intersection(container_ids):
        raise RuntimeError("guest container still present")
    volumes = docker("volume", "ls", "-q", "--filter", selector)
    for network in networks:
        docker("network", "rm", network)
    existing_networks = set(docker("network", "ls", "--no-trunc", "-q").splitlines())
    if (
        volumes
        or docker("network", "ls", "-q", "--filter", selector)
        or existing_networks.intersection(network_ids)
    ):
        raise RuntimeError("run-labelled launcher volumes or networks remain")
    # The host helper independently checks the bridge before removing rules.
    egress = firewall("remove", job.name)
    if job.exists():
        shutil.rmtree(job)
    return {
        "run_id": job.name,
        "container_ids": container_ids,
        "exact_ids_absent": not job.exists(),
        "labels_absent": not remaining,
        "host_volumes_remaining": [],
        "host_networks_remaining": [],
        "removed_network_ids": network_ids,
        "egress": egress,
        "guest_disk_and_checkout_absent": not job.exists(),
        "disk_free_after": shutil.disk_usage(ROOT).free,
    }


def harness_mounts(disks, operation):
    args = [
        "--env",
        "VM_HARNESS_MODE=" + ("build" if operation == "build" else next(iter(disks))),
    ]
    for scale, disk in disks.items():
        binding = f"type=bind,src={disk},dst=/harness-{scale}.disk"
        args.extend(
            ["--mount", binding if operation == "build" else binding + ",readonly"]
        )
    return args


def settle_dataset(store, closure):
    datasets = ROOT / "datasets"
    if not datasets.is_dir():
        return
    # If the decision itself cannot be recovered, leave the provisional
    # closure intact for reconcile and retain both generations.
    store.recover_switch(datasets)
    records = store.published(datasets, closure["run_id"])
    if records is not None:
        closure["published"] = records
        closure.pop("publication_error", None)
    try:
        store.prune_generations(datasets)
    except OSError as exc:
        closure["dataset_cleanup_error"] = str(exc)


def with_slot_receipt(run, closure):
    timing = ROOT / (run + ".slot.json")
    if timing.is_file():
        closure.update(json.loads(timing.read_bytes()))
    return closure


def slot_limits(slot):
    if (
        not isinstance(slot, dict)
        or set(slot) != {"number", "cpus", "memory_mib"}
        or any(type(value) is not int for value in slot.values())
        or slot["number"] < 1
        or slot["cpus"] < 1
        or slot["memory_mib"] < 1024
    ):
        raise SlotRefused("invalid Merak slot or resource limits")
    return slot["number"], slot["cpus"], slot["memory_mib"]


@contextmanager
def lock_file(name, mode, *, wait=False):
    with (ROOT / name).open("a") as lock:
        while True:
            try:
                fcntl.flock(lock, mode | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not wait:
                    raise SlotRefused("Merak slot is in use") from None
                if select.select([sys.stdin], [], [], 2)[0]:
                    yield None
                    return
        yield lock


def claim_path(number):
    return ROOT / f"slot-{number}.claim.json"


def open_claim(path, flags):
    # A replacement after lstat must not follow a link or block on a pipe.
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def claims():
    """Read the slot allocations with the admission lock held."""
    found = {}
    # A live or interrupted allocation still counts if its slot was removed
    # from the operator's profile. Read only published allocation records.
    for path in sorted(ROOT.iterdir()):
        if not (path.name.startswith("slot-") and path.name.endswith(".claim.json")):
            continue
        named = SLOT_CLAIM.fullmatch(path.name)
        if named is None:
            raise SlotRefused("invalid recorded Merak slot allocation")
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                raise SlotRefused("invalid recorded Merak slot allocation")
            with open(path, "rb", opener=open_claim) as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise SlotRefused("invalid recorded Merak slot allocation")
                claim = json.load(stream)
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise SlotRefused("invalid recorded Merak slot allocation") from exc
        if not isinstance(claim, dict):
            raise SlotRefused("invalid recorded Merak slot allocation")
        run = claim.get("run")
        limits = {key: value for key, value in claim.items() if key != "run"}
        number, _, _ = slot_limits(limits)
        if (
            not isinstance(run, str)
            or not RUN.fullmatch(run)
            or number != int(named[1])
        ):
            raise SlotRefused("invalid recorded Merak slot allocation")
        found[number] = claim
    if len({claim["run"] for claim in found.values()}) != len(found):
        raise SlotRefused("duplicate recorded Merak run")
    return found


@contextmanager
def admission_lock():
    # Short lock for reading or updating resource allocations, never guest work.
    with (ROOT / "admission.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def write_receipt(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value))
    temporary.replace(path)


def guest_runs():
    return {
        name
        for path in (ROOT / "runs").iterdir()
        if RUN.fullmatch(name := path.name.removeprefix(PREPARING))
    }


def guest_directory_present(run):
    runs = ROOT / "runs"
    return any(
        path.exists() or path.is_symlink()
        for path in (runs / run, runs / (PREPARING + run))
    )


def read_closure(run, path):
    closure = json.loads(path.read_bytes()) if path.exists() else {}
    if closure and not closure.get("teardown_pending") and guest_directory_present(run):
        raise ValueError("closed Merak run still has a guest directory")
    return closure


def close_run(run, store):
    path = ROOT / (run + ".closure.json")
    job = ROOT / "runs" / run
    closure = read_closure(run, path)
    if not closure or closure.get("teardown_pending"):
        closure = remove_guest(job)
        write_receipt(path, closure)
        return closure
    if closure.pop("finalization_pending", False):
        settle_dataset(store, closure)
        # Preserve the receipt without inventing a slot release time.
        closure["slot_verdict"] = "unverified"
        store.durable_json(path, closure)
    return with_slot_receipt(run, closure)


def clear_slot(number, run):
    with admission_lock():
        claim = claims().get(number)
        if claim is not None and claim["run"] == run:
            claim_path(number).unlink()


@contextmanager
def guest_slot(spec, store):
    run = spec["run"]
    slot = spec.get("slot")
    if slot is None:
        # Preserve exclusion with deployed helpers that still take this lock
        # exclusively. Whole-host runs and the dataset store remain exclusive.
        with lock_file("slot.lock", fcntl.LOCK_EX, wait=True) as lock:
            if lock is None:
                yield None
                return
            with admission_lock():
                previous = claims()
            for number, claim in previous.items():
                close_run(claim["run"], store)
                clear_slot(number, claim["run"])
            yield lock, *guest_size(*host_capacity())
        return

    number, cpus, memory_mib = slot_limits(slot)
    if spec.get("harness"):
        raise SlotRefused("Merak harness requires the whole host")
    with (
        lock_file("slot.lock", fcntl.LOCK_SH),
        lock_file(f"slot-{number}.lock", fcntl.LOCK_EX) as lock,
    ):
        with admission_lock():
            previous = claims().get(number)
        if previous:
            close_run(previous["run"], store)
            clear_slot(number, previous["run"])
        with admission_lock():
            active = claims()
            accounted = {claim["run"] for claim in active.values()}
            if guest_runs() - accounted:
                raise SlotRefused("unreconciled whole-host Merak run")
            if run in accounted or (ROOT / (run + ".closure.json")).exists():
                raise SlotRefused("Merak run identity is already recorded")
            host_cpus, whole_memory = guest_size(*host_capacity())
            total_cpus = cpus + sum(c["cpus"] for c in active.values())
            total_memory = (
                memory_mib
                + QEMU_OVERHEAD_MIB
                + sum(c["memory_mib"] + QEMU_OVERHEAD_MIB for c in active.values())
            )
            if (
                total_cpus > host_cpus
                or total_memory > whole_memory + QEMU_OVERHEAD_MIB
            ):
                raise SlotRefused("Merak allocations exceed host CPU or memory reserve")
            write_receipt(claim_path(number), {"run": run, **slot})
        try:
            yield lock, cpus, memory_mib
        finally:
            # A failed close can lose the directory before recording its receipt.
            # Keep the allocation so reconciliation can still find its slot.
            if (
                not guest_directory_present(run)
                and (closure := read_closure(run, ROOT / (run + ".closure.json")))
                and not closure.get("teardown_pending")
            ):
                clear_slot(number, run)


def reconcile(run, store):
    if not RUN.fullmatch(run):
        raise ValueError("invalid reconciliation identity")
    with admission_lock():
        number = next((n for n, c in claims().items() if c["run"] == run), None)
    if number is None:
        path = ROOT / (run + ".closure.json")
        closure = read_closure(run, path)
        if closure and not (
            closure.get("teardown_pending") or closure.get("finalization_pending")
        ):
            return with_slot_receipt(run, closure)
        with lock_file("slot.lock", fcntl.LOCK_EX):
            return close_run(run, store)
    with (
        lock_file("slot.lock", fcntl.LOCK_SH),
        lock_file(f"slot-{number}.lock", fcntl.LOCK_EX),
    ):
        closure = close_run(run, store)
        clear_slot(number, run)
        return closure


def serve(spec, dataset_store=None):
    run = spec["run"]
    if not RUN.fullmatch(run) or not re.fullmatch("[0-9a-f]{64}", spec["base"]):
        raise ValueError("invalid Merak run or image digest")
    if not re.fullmatch("sha256:[0-9a-f]{64}", spec["launcher"]):
        raise ValueError("launcher must be pinned by image ID")
    duration = spec["duration"]
    if type(duration) is not int or not 0 < duration <= 86400:
        raise ValueError("invalid guest lifetime")
    runs = ROOT / "runs"
    runs.mkdir(mode=0o700, parents=True, exist_ok=True)
    with ExitStack() as stack:
        try:
            allocation = stack.enter_context(guest_slot(spec, dataset_store))
        except SlotRefused as exc:
            notify(run=run, refused=str(exc), before_allocation=True)
            return
        if allocation is None:
            return
        lock, cpus, memory_mib = allocation
        slot = spec.get("slot")
        slot_start = time.monotonic()
        if slot is None:
            for stale in sorted(guest_runs()):
                close_run(stale, dataset_store)
        base = ROOT / "base" / (spec["base"] + ".raw")
        if base.is_symlink() or not base.is_file() or base.stat().st_mode & 0o222:
            raise ValueError("base disk must be a read-only regular file")
        with base.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != spec["base"]:
                raise ValueError("base image digest mismatch")
        job = runs / run
        if (ROOT / (run + ".closure.json")).exists():
            raise ValueError("Merak run identity is already recorded")
        before = shutil.disk_usage(runs).free
        preparation = job.with_name(PREPARING + run)
        preparation.mkdir(mode=0o700)
        (preparation / "owner").write_text(run)
        preparation.rename(job)
        metrics = {}
        request = spec.get("harness")
        publish = False
        mounts = []
        datasets = ROOT / "datasets"
        try:
            if request:
                try:
                    deadline = slot_start + request["slot_seconds"]
                    work_deadline = deadline - spec["cleanup_seconds"]
                    disks = dataset_store.admit(datasets, run, request, work_deadline)
                    dataset_store.check_deadline(work_deadline)
                except (ValueError, FileNotFoundError) as exc:
                    notify(run=run, refused=str(exc))
                    return
                mounts = harness_mounts(disks, request["operation"])
            egress = firewall("add", run)
            if egress["helper_sha256"] != spec["firewall_sha256"]:
                raise ValueError(
                    "installed Merak egress helper differs from controller"
                )
            network = "aweb-" + run
            network_id = docker(
                "network",
                "create",
                "--driver",
                "bridge",
                "--ipv6=false",
                "--label",
                f"{LABEL}={run}",
                "--opt",
                "com.docker.network.bridge.name=" + egress["bridge"],
                "--opt",
                "com.docker.network.bridge.enable_icc=false",
                network,
            )
            # Docker's embedded resolver otherwise hides the actual DNS target.
            # QEMU reads these numeric nameservers directly inside the launcher.
            dns = egress["dns"]
            (job / "resolv.conf").write_text(
                "".join("nameserver " + ip + "\n" for ip in dns)
            )
            (job / "user-data").write_text("#cloud-config\n" + json.dumps(spec["seed"]))
            (job / "meta-data").write_text(
                json.dumps({"instance-id": run, "local-hostname": run})
            )
            (job / "network-config").write_text(
                json.dumps(
                    {
                        "version": 2,
                        "ethernets": {
                            "gate": {
                                "match": {"macaddress": "52:54:00:aa:bb:01"},
                                "dhcp4": True,
                            }
                        },
                    }
                )
            )
            identifier = docker(
                "run",
                "-d",
                "--pull=never",
                "--name",
                run,
                "--label",
                f"{LABEL}={run}",
                "--device=/dev/kvm",
                "--network",
                network_id,
                "--sysctl",
                "net.ipv6.conf.all.disable_ipv6=1",
                "--dns",
                dns[0],
                "--dns",
                dns[1],
                "--mount",
                f"type=bind,src={job}/resolv.conf,dst=/etc/resolv.conf,readonly",
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--read-only",
                "--tmpfs",
                "/tmp",
                *(("--cpus", str(cpus)) if slot else ()),
                "--memory",
                f"{memory_mib + QEMU_OVERHEAD_MIB}m",
                "--memory-swap",
                f"{memory_mib + QEMU_OVERHEAD_MIB}m",
                "--env",
                f"VM_CPUS={cpus}",
                "--env",
                f"VM_MEMORY_MIB={memory_mib}",
                "--mount",
                f"type=bind,src={base},dst=/base/disk.raw,readonly",
                "--mount",
                f"type=bind,src={job},dst=/job",
                *mounts,
                spec["launcher"],
            )
            notify(
                ready=True,
                run=run,
                guest={"cpus": cpus, "memory_mib": memory_mib},
                container=identifier,
                network_id=network_id,
                egress=egress,
                base=spec["base"],
                disk_free_before=before,
                **({"slot": slot["number"]} if slot else {}),
            )
            # EOF (including lost controller) and deadline take the same cleanup path.
            if request:
                duration = max(0, min(duration, work_deadline - time.monotonic()))
            metrics = observe_guest(job, duration)
            if request:
                metrics["work_window_exhausted"] = time.monotonic() >= work_deadline
            if (
                request
                and not metrics["work_window_exhausted"]
                and request["operation"] == "build"
                and select.select([sys.stdin], [], [], 0)[0]
            ):
                publish = sys.stdin.readline() == run + "\n"
            if request and work_deadline - time.monotonic() <= DOCKER_TIMEOUT_SECONDS:
                metrics["launcher_cgroup_sample"] = "skipped_for_cleanup"
            else:
                try:
                    counters = docker(
                        "exec",
                        identifier,
                        "cat",
                        "/sys/fs/cgroup/memory.peak",
                        *(("/sys/fs/cgroup/cpu.stat",) if slot else ()),
                    ).splitlines()
                    metrics["launcher_cgroup_peak_bytes"] = int(counters[0])
                    metrics.update(
                        {
                            f"launcher_cpu_{name}": int(value)
                            for name, value in map(str.split, counters[1:])
                            if name in {"usage_usec", "nr_throttled", "throttled_usec"}
                        }
                    )
                except (
                    IndexError,
                    ValueError,
                    OSError,
                    subprocess.SubprocessError,
                ) as exc:
                    metrics["launcher_cgroup_error"] = type(exc).__name__
        finally:
            closure = remove_guest(job)
            path = ROOT / (run + ".closure.json")
            closure["capacity"] = metrics
            if request:
                closure.update(
                    finalization_pending=True,
                    slot_limit_seconds=request["slot_seconds"],
                    cleanup_reserve_seconds=spec["cleanup_seconds"],
                )
                dataset_store.durable_json(path, closure)
                if publish:
                    try:
                        dataset_store.publish(datasets, run, request, deadline)
                    except (ValueError, OSError) as exc:
                        closure["publication_error"] = str(exc)
                settle_dataset(dataset_store, closure)
                # All resource cleanup, decision recovery and GC precede slot
                # release. Reconciliation retains the removal IDs across a crash.
                del closure["finalization_pending"]
                closure["slot_verdict"] = "unverified"
                dataset_store.durable_json(path, closure)
                fcntl.flock(lock, fcntl.LOCK_UN)
                elapsed = time.monotonic() - slot_start
                if elapsed > request["slot_seconds"]:
                    verdict = "overrun"
                elif metrics.get("work_window_exhausted"):
                    verdict = "work_timeout"
                else:
                    verdict = "within_window"
                dataset_store.durable_json(
                    ROOT / (run + ".slot.json"),
                    {"slot_seconds": elapsed, "slot_verdict": verdict},
                )
            else:
                write_receipt(path, closure)
            notify(cleanup=run if request else closure)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) == 3 and sys.argv[1] == "--reconcile":
        print(json.dumps(reconcile(sys.argv[2], globals().get("dataset_store"))))
    else:
        serve(json.loads(sys.stdin.readline()), globals().get("dataset_store"))
