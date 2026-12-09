"""One focused Merak run's local writes, bounded on the operator's host.

A fixed-length disk image of an exact sector count holds every byte the run writes (its state root, its
diagnostic ledger and its temporary files), so the host can never lose more than the image's backing file,
whose size is read back after creation. A reserve file inside it is released when the image fills or the host
is under pressure, so cleanup and the incomplete-result record can still be written. A pressure observer,
started before the image exists, samples the host volume's free space and stops local writing when it falls
under its floor or drops too far from its start: it kills any registered local writer and signals the
operator once, whose first termination unwinds into remote teardown.
"""

from contextlib import contextmanager
import os
import signal
import subprocess
import threading
import time
from pathlib import Path

from .errors import Infrastructure, Refused

_active = None


def active():
    """The guard of the run in progress, if it runs under a local budget."""
    return _active


def free_bytes(volume):
    stat = os.statvfs(volume)
    return stat.f_bavail * stat.f_frsize


class Pressure:
    def __init__(
        self,
        volume,
        *,
        start_floor,
        floor,
        drop,
        interval=10,
        free=free_bytes,
        clock=time.time,
        signal_self=lambda: os.kill(os.getpid(), signal.SIGTERM),
        kill=lambda process: process.kill(),
    ):
        self.volume, self.start_floor, self.floor, self.drop = (
            volume,
            start_floor,
            floor,
            drop,
        )
        self.interval, self.free, self.clock = interval, free, clock
        self.signal_self, self.kill = signal_self, kill
        self.stopped = threading.Event()
        self.reason = None
        self.start = None
        self.after_image = None
        self.samples = []
        self.writers = set()
        self._lock = threading.Lock()
        self._done = threading.Event()
        self._thread = None

    def _read(self):
        value = self.free(self.volume)
        self.samples.append((self.clock(), value))
        return value

    def begin(self):
        """The start reading, before anything is written: under the start floor, nothing starts."""
        value = self._read()
        if value < self.start_floor:
            raise Refused(
                f"{self.volume} has {value} bytes free, under the start floor {self.start_floor}"
            )
        self.start = value

    def rebase(self, value=None):
        """The floor checked again once the image exists. The drop stays measured from the first reading,
        before anything was written; this reading is kept separately."""
        value = self._read() if value is None else value
        if value < self.start_floor:
            raise Refused(
                f"{self.volume} has {value} bytes free after the image, under the start floor {self.start_floor}"
            )
        self.after_image = value

    def sample(self):
        try:
            value = self._read()
        except BaseException as exc:  # noqa: BLE001 -- an unreadable volume is an unknown, so it stops
            self.trip(f"free space unknown ({type(exc).__name__})")
            return
        if value < self.floor:
            self.trip(f"free {value} under the floor {self.floor}")
        elif value < self.start - self.drop:
            self.trip(
                f"free {value} is a drop of more than {self.drop} from the start {self.start}"
            )

    def trip(self, reason):
        with self._lock:
            if self.stopped.is_set():
                return
            self.reason = reason
            self.stopped.set()
            writers = list(self.writers)
        for process in writers:
            try:
                self.kill(process)
            except (ProcessLookupError, OSError):
                pass
        self.signal_self()

    def register(self, process):
        with self._lock:
            self.writers.add(process)
            stopped = self.stopped.is_set()
        if stopped:
            self.kill(process)

    def unregister(self, process):
        with self._lock:
            self.writers.discard(process)

    def check(self):
        if self.stopped.is_set():
            raise PressureStop(self.reason)

    def start_thread(self):
        def loop():
            while not self._done.wait(self.interval):
                self.sample()
                if self.stopped.is_set():
                    return

        self._thread = threading.Thread(target=loop, name="pressure", daemon=True)
        self._thread.start()

    def close(self):
        self._done.set()
        if self._thread is not None:
            self._thread.join(timeout=self.interval + 5)


class PressureStop(Infrastructure):
    """The host's free space reached its stop condition: local writing stopped, evidence is incomplete."""


class LocalBudgetExceeded(Infrastructure):
    """A local write would not fit, or did not fit, in the run's bounded image."""


def hdiutil(argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=120)


class Image:
    def __init__(self, path, mount, *, sectors, backing_max, reserve):
        self.path, self.mount = Path(path), Path(mount)
        self.sectors, self.backing_max, self.reserve = sectors, backing_max, reserve

    def remaining(self):
        stat = os.statvfs(self.mount)
        return stat.f_bavail * stat.f_frsize

    def release_reserve(self):
        try:
            (self.mount / ".reserve").unlink()
        except FileNotFoundError:
            pass

    @contextmanager
    def attached(self, run=hdiutil):
        """The image created at its exact sector count, its backing size read back, attached at MOUNT for the
        body, and detached on every exit path, the attach included even if its runner raised after taking
        effect; the detachment is proved by no attachment of this backing file remaining, and a detach that
        cannot be proved fails the run (a body's own failure stays first, with the cleanup noted). The backing
        file is kept."""
        if self.path.exists():
            raise Refused(f"{self.path} exists: a run's image is never reused")
        created = run(
            [
                "hdiutil",
                "create",
                "-sectors",
                str(self.sectors),
                "-type",
                "UDIF",
                "-fs",
                "APFS",
                "-volname",
                "vm-gate-local-budget",
                str(self.path),
            ]
        )
        if created.returncode or not self.path.is_file():
            raise Refused("the local budget image could not be created")
        size = self.path.stat().st_size
        if size > self.backing_max:
            raise Refused(
                f"the local budget image's backing file is {size} bytes, over its maximum {self.backing_max}"
            )
        self.mount.mkdir(mode=0o700, exist_ok=True)
        failed = None
        try:
            attached = run(
                [
                    "hdiutil",
                    "attach",
                    "-nobrowse",
                    "-noautoopen",
                    "-mountpoint",
                    str(self.mount),
                    str(self.path),
                ]
            )
            if attached.returncode:
                raise Refused("the local budget image could not be attached")
            if self.reserve:
                with (self.mount / ".reserve").open("wb") as out:
                    remaining = self.reserve
                    while remaining:
                        step = min(remaining, 1024 * 1024)
                        out.write(b"\0" * step)
                        remaining -= step
            yield self.mount
        except BaseException as exc:
            failed = exc
            raise
        finally:
            problem = self._detach(run)
            if problem and failed is not None:
                failed.add_note(problem)
            elif problem:
                raise Infrastructure(problem)

    def attachments(self, run=hdiutil):
        """The whole-disk devices of every attachment of this image's backing file, read from hdiutil's own
        attachment table; a table that cannot be read is Infrastructure, never taken as no attachment."""
        import plistlib

        try:
            info = run(["hdiutil", "info", "-plist"])
            if info.returncode:
                raise OSError(f"hdiutil info exited {info.returncode}")
            table = plistlib.loads(info.stdout.encode())
            backing = self.path.resolve()
            devices = []
            for image in table.get("images", []):
                if Path(image["image-path"]).resolve() != backing:
                    continue
                entries = [e["dev-entry"] for e in image.get("system-entities", [])]
                devices.append(min(entries, key=len))
            return devices
        except Exception as exc:  # noqa: BLE001 -- any unreadable table is unknown
            raise Infrastructure(
                f"the image's attachment is unknown: {type(exc).__name__}"
            ) from exc

    def _detach(self, run):
        """None once no attachment of this backing file remains, else why that is not proved."""
        try:
            for force in ([], ["-force"]):
                devices = self.attachments(run)
                if not devices:
                    return None
                for device in devices:
                    try:
                        run(["hdiutil", "detach", *force, device])
                    except BaseException:  # noqa: BLE001 -- the attachment table decides
                        pass
            if not self.attachments(run):
                return None
        except Infrastructure as exc:
            return str(exc)
        return f"the image {self.path} is still attached: its detach is not proved"


@contextmanager
def activate(guard):
    """GUARD is the run's active guard for the body (None: no local budget)."""
    global _active
    previous, _active = _active, guard
    try:
        yield guard
    finally:
        _active = previous


@contextmanager
def guarding(pressure, image):
    """The run's guard for its body: the observer already started, the image attached, then the start floor
    checked again with the image in place."""
    with image.attached():
        pressure.rebase()
        with activate(Guard(pressure, image)) as guard:
            yield guard


class Guard:
    def __init__(self, pressure, image):
        self.pressure, self.image = pressure, image

    @property
    def stopped(self):
        return self.pressure.stopped.is_set()

    def check(self):
        self.pressure.check()

    def remaining(self):
        return self.image.remaining()

    def require(self, nbytes, entries, what):
        """Refuse NBYTES in ENTRIES files before writing them, if they cannot fit the image's free space."""
        needed = allocated(nbytes, entries)
        left = self.remaining()
        if needed > left:
            raise LocalBudgetExceeded(
                f"{what} needs {needed} bytes with its overhead; the run's image has {left}"
            )


BLOCK = 4096


def allocated(nbytes, entries):
    """An upper bound on what NBYTES in ENTRIES files take: each rounded up to a block, plus a block per entry."""
    return ((nbytes + BLOCK * entries + BLOCK - 1) // BLOCK) * BLOCK + BLOCK * entries


SPEC_INTEGERS = (
    "sectors",
    "backing_max",
    "reserve",
    "start_floor",
    "floor",
    "drop",
    "allowance",
)
# The result kept outside the image whatever happens inside it.
EMERGENCY_MAX = 1_000_000


def validate_spec(config):
    """The config's local_budget section: exact integers, absolute paths, the image's backing maximum plus the
    result outside it within the host allowance, and the run's state root and ledger inside the mount."""
    spec = config.get("local_budget")
    if not isinstance(spec, dict):
        raise Refused("--local-budget needs the config's local_budget section")
    for key in SPEC_INTEGERS:
        if type(spec.get(key)) is not int or spec[key] < 0:
            raise Refused(f"local_budget.{key} must be a non-negative integer")
    for key in ("image", "mount", "volume", "emergency"):
        if not isinstance(spec.get(key), str) or not Path(spec[key]).is_absolute():
            raise Refused(f"local_budget.{key} must be an absolute path")
    if type(spec.get("interval")) not in {int, float} or spec["interval"] <= 0:
        raise Refused("local_budget.interval must be positive")
    if spec["sectors"] * 512 > spec["backing_max"]:
        raise Refused("local_budget.backing_max is under the image's own sectors")
    if spec["backing_max"] + EMERGENCY_MAX > spec["allowance"]:
        raise Refused(
            "the image's backing maximum and its outside result exceed the allowance"
        )
    mount = Path(spec["mount"])
    for name in ("state_root", "ledger"):
        if not Path(config[name]).is_relative_to(mount):
            raise Refused(f"{name} must be inside the local budget image's mount")
    if Path(spec["emergency"]).is_relative_to(mount):
        raise Refused("local_budget.emergency must be outside the image")
    return spec


def bounded_run(
    argv,
    *,
    factory,
    out,
    parse,
    inner,
    load=None,
    pressure_cls=Pressure,
    image_cls=Image,
    environ=os.environ,
):
    """One focused Merak branch command run under a local budget: refused before any write unless the route and
    the config's local_budget fit; then the observer from before the image exists, the image attached and the
    baseline taken again, the ordinary run (INNER, without --local-budget) inside it with its TMPDIR there, and
    on every path the image detached and a small result written outside it and printed."""
    import io
    import json

    from .config import load as load_config
    from .signals import handling

    load = load or load_config

    def finish(result):
        text = json.dumps(result, indent=2) + "\n"
        print(text, end="", file=out)
        return int(result.get("exit", 70))

    try:
        args = parse().parse_args(argv)
        if (
            args.action != "run"
            or args.target != "merak"
            or not args.command
            or args.stages
            or args.intent != "branch"
            or args.pair
            or args.project
        ):
            raise Refused(
                "--local-budget is only for one focused --command branch run on the merak target"
            )
        config = load(args.config, Path(args.repo).resolve())
        spec = validate_spec(config)
    except Refused as exc:
        return finish(
            {
                "exit": exc.exit_code,
                "infrastructure": exc.classification,
                "error": str(exc),
            }
        )

    pressure = pressure_cls(
        spec["volume"],
        start_floor=spec["start_floor"],
        floor=spec["floor"],
        drop=spec["drop"],
        interval=spec["interval"],
    )
    image = image_cls(
        spec["image"],
        spec["mount"],
        sectors=spec["sectors"],
        backing_max=spec["backing_max"],
        reserve=spec["reserve"],
    )
    result = None
    with handling():
        try:
            pressure.begin()
            pressure.start_thread()
            with guarding(pressure, image):
                tmp = Path(spec["mount"]) / "tmp"
                tmp.mkdir(mode=0o700, exist_ok=True)
                environ["TMPDIR"] = str(tmp)
                buffer = io.StringIO()
                try:
                    inner(
                        [arg for arg in argv if arg != "--local-budget"],
                        factory=factory,
                        out=buffer,
                    )
                    result = json.loads(buffer.getvalue())
                except BaseException as exc:  # noqa: BLE001 -- a full image or a stop still leaves a result
                    image.release_reserve()
                    result = {
                        "exit": 70,
                        "infrastructure": "infrastructure",
                        "error": f"the bounded run failed inside its image ({type(exc).__name__}: {exc})"[
                            :500
                        ],
                    }
        except Refused as exc:
            result = {
                "exit": exc.exit_code,
                "infrastructure": exc.classification,
                "error": str(exc),
            }
        except BaseException as exc:  # noqa: BLE001 -- recorded; the image is already detached
            result = {
                "exit": 70,
                "infrastructure": "infrastructure",
                "error": type(exc).__name__,
            }
        finally:
            pressure.close()
    try:
        end = free_bytes(spec["volume"])
    except OSError:
        end = None
    backing = Path(spec["image"])
    result["local_budget"] = {
        "start_free": pressure.start,
        "free_after_image": pressure.after_image,
        "end_free": end,
        "samples": len(pressure.samples),
        "lowest_sampled_free": min(
            (value for _, value in pressure.samples), default=None
        ),
        "stopped": pressure.reason,
        "image": str(backing),
        "image_backing_bytes": backing.stat().st_size if backing.exists() else None,
        "note": "free-space values are 10 s samples, not a measured peak",
    }
    if pressure.reason:
        result["evidence"] = {"complete": False, "reason": pressure.reason}
        if result.get("exit") == 0:
            result.update(exit=70, infrastructure="infrastructure")
    text = json.dumps(result, indent=2)[:EMERGENCY_MAX]
    Path(spec["emergency"]).write_text(text + "\n")
    return finish(result)
