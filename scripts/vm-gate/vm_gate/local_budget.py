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
        """The start reading again once the image exists; it is the baseline for the drop."""
        value = self._read() if value is None else value
        if value < self.start_floor:
            raise Refused(
                f"{self.volume} has {value} bytes free after the image, under the start floor {self.start_floor}"
            )
        self.start = value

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
        body, and detached on every exit path; the backing file is kept."""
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
        try:
            if attached.returncode:
                raise Refused("the local budget image could not be attached")
            if self.reserve:
                with (self.mount / ".reserve").open("wb") as out:
                    out.truncate(0)
                    remaining = self.reserve
                    while remaining:
                        step = min(remaining, 1024 * 1024)
                        out.write(b"\0" * step)
                        remaining -= step
            yield self.mount
        finally:
            detached = run(["hdiutil", "detach", str(self.mount)])
            if detached.returncode:
                run(["hdiutil", "detach", "-force", str(self.mount)])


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
    """The run's guard for its body: the observer already started, the image attached, then the pressure baseline
    taken again with the image in place."""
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
