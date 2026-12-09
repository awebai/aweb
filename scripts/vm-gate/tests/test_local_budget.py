import errno
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vm_gate import local_budget
from vm_gate.errors import Refused

GB = 1_000_000_000


class Readings:
    """Scripted free-space readings of the host volume; an exception in the list is raised by that reading."""

    def __init__(self, *values):
        self.values = list(values)
        self.calls = 0

    def __call__(self, _volume):
        self.calls += 1
        value = self.values.pop(0) if len(self.values) > 1 else self.values[0]
        if isinstance(value, BaseException):
            raise value
        return value


def pressure(readings, **kwargs):
    signals = []
    kills = []
    observer = local_budget.Pressure(
        "/Volumes/Data",
        start_floor=90 * GB,
        floor=85 * GB,
        drop=3 * GB,
        interval=0.01,
        free=readings,
        signal_self=lambda: signals.append(signal.SIGTERM),
        kill=lambda process: kills.append(process),
        **kwargs,
    )
    return observer, signals, kills


class PressureTests(unittest.TestCase):
    def test_a_start_under_the_floor_is_refused_before_anything(self):
        observer, signals, _ = pressure(Readings(89 * GB))
        with self.assertRaises(Refused) as raised:
            observer.begin()
        self.assertIn("90000000000", str(raised.exception))
        self.assertEqual(signals, [])

    def test_the_start_is_the_baseline_for_the_drop(self):
        observer, signals, _ = pressure(Readings(95 * GB, 92 * GB + 1, 92 * GB - 1))
        observer.begin()
        self.assertEqual(observer.start, 95 * GB)
        observer.sample()
        self.assertFalse(observer.stopped.is_set())
        observer.sample()
        self.assertTrue(observer.stopped.is_set())
        self.assertIn("drop", observer.reason)
        self.assertEqual(signals, [signal.SIGTERM])

    def test_falling_below_the_floor_stops_once(self):
        observer, signals, _ = pressure(Readings(100 * GB, 84 * GB, 80 * GB))
        observer.begin()
        observer.sample()
        observer.sample()
        self.assertIn("floor", observer.reason)
        self.assertEqual(signals, [signal.SIGTERM])

    def test_a_reading_that_fails_stops_as_unknown(self):
        observer, signals, _ = pressure(Readings(95 * GB, OSError("gone")))
        observer.begin()
        observer.sample()
        self.assertTrue(observer.stopped.is_set())
        self.assertIn("unknown", observer.reason)
        self.assertEqual(signals, [signal.SIGTERM])

    def test_a_stop_kills_the_registered_local_writer(self):
        observer, _, kills = pressure(Readings(95 * GB, 80 * GB))
        observer.begin()
        process = object()
        observer.register(process)
        observer.sample()
        self.assertEqual(kills, [process])
        observer.unregister(process)

    def test_the_observer_samples_on_its_interval_until_stopped(self):
        observer, _, _ = pressure(Readings(95 * GB, 94 * GB, 94 * GB, 80 * GB))
        observer.begin()
        observer.start_thread()
        self.assertTrue(observer.stopped.wait(5))
        observer.close()
        self.assertGreaterEqual(len(observer.samples), 3)
        self.assertTrue(all(len(sample) == 2 for sample in observer.samples))

    def test_the_rebased_start_after_the_image_is_checked_against_the_floor(self):
        observer, _, _ = pressure(Readings(95 * GB, 89 * GB))
        observer.begin()
        with self.assertRaises(Refused):
            observer.rebase(None)


class Runner:
    """Scripted hdiutil: records every call; `create` writes a backing file of SIZE bytes."""

    def __init__(self, size=1024, fail=()):
        self.calls, self.size, self.fail = [], size, set(fail)

    def __call__(self, argv):
        self.calls.append(list(argv))
        verb = argv[1]
        if verb in self.fail:
            return subprocess.CompletedProcess(argv, 1, "", "scripted failure")
        if verb == "create":
            path = Path(argv[argv.index("-o") + 1] if "-o" in argv else argv[-1])
            path.write_bytes(b"\0" * self.size)
        if verb == "attach":
            Path(argv[argv.index("-mountpoint") + 1]).mkdir(exist_ok=True)
        return subprocess.CompletedProcess(argv, 0, "", "")


class ImageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.image = local_budget.Image(
            self.root / "diag.dmg",
            self.root / "mount",
            sectors=2048,
            backing_max=2048 * 512 + 4096,
            reserve=0,
        )

    def test_the_image_is_created_with_its_exact_sector_count_and_fixed_length(self):
        runner = Runner(size=2048 * 512)
        with self.image.attached(runner):
            pass
        create = runner.calls[0]
        self.assertEqual(create[create.index("-sectors") + 1], "2048")
        self.assertEqual(create[create.index("-type") + 1], "UDIF")
        self.assertEqual(runner.calls[-1][1], "detach")

    def test_a_backing_file_over_its_maximum_is_refused_and_detached_never_attached(
        self,
    ):
        runner = Runner(size=2048 * 512 + 8192)
        with self.assertRaises(Refused):
            with self.image.attached(runner):
                self.fail("must not run")
        self.assertNotIn("attach", [call[1] for call in runner.calls])

    def test_the_image_is_detached_on_every_exit_path(self):
        for error in (Refused("refused start"), KeyboardInterrupt(), RuntimeError("x")):
            with self.subTest(error=type(error).__name__):
                root = Path(tempfile.mkdtemp())
                image = local_budget.Image(
                    root / "diag.dmg",
                    root / "mount",
                    sectors=2048,
                    backing_max=2048 * 512,
                    reserve=0,
                )
                runner = Runner(size=2048 * 512)
                with self.assertRaises(type(error)):
                    with image.attached(runner):
                        raise error
                self.assertEqual(runner.calls[-1][1], "detach")

    def test_an_existing_image_is_never_reused(self):
        (self.root / "diag.dmg").write_bytes(b"old")
        with self.assertRaises(Refused):
            with self.image.attached(Runner()):
                self.fail("must not run")


@unittest.skipUnless(
    sys.platform == "darwin" and shutil.which("hdiutil"), "needs macOS hdiutil"
)
class RealImageTests(unittest.TestCase):
    """A real small image: mounted, filled to exhaustion, its reserve released for the final record, detached."""

    def test_mount_exhaustion_reserve_and_detach_at_small_scale(self):
        root = Path(tempfile.mkdtemp())
        sectors = 40 * 2048  # 40 MiB
        image = local_budget.Image(
            root / "diag.dmg",
            root / "mount",
            sectors=sectors,
            backing_max=sectors * 512 + 1024 * 1024,
            reserve=2 * 1024 * 1024,
        )
        with image.attached() as mount:
            self.assertTrue(os.path.ismount(mount))
            self.assertLessEqual((root / "diag.dmg").stat().st_size, image.backing_max)
            filler = mount / "filler"
            with self.assertRaises(OSError) as raised:
                with filler.open("wb") as out:
                    for _ in range(100):
                        out.write(b"\0" * 1024 * 1024)
                        out.flush()
                        os.fsync(out.fileno())
            self.assertEqual(raised.exception.errno, errno.ENOSPC)
            image.release_reserve()
            (mount / "incomplete.json").write_text('{"evidence": "incomplete"}\n')
        self.assertFalse(os.path.ismount(root / "mount"))
        self.assertLessEqual((root / "diag.dmg").stat().st_size, image.backing_max)


if __name__ == "__main__":
    unittest.main()
