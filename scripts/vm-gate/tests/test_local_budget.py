import errno
import os
import shutil
import signal
import subprocess
import sys
import plistlib
import tempfile
import threading
from contextlib import contextmanager
import unittest
from pathlib import Path

from vm_gate import local_budget
from vm_gate.errors import Infrastructure, Refused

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

    def test_the_first_reading_stays_the_drop_baseline_after_the_image(self):
        observer, signals, _ = pressure(
            Readings(96 * GB, 94.6 * GB, 93.1 * GB, 92.9 * GB)
        )
        observer.begin()
        observer.rebase()
        self.assertEqual(observer.start, 96 * GB)
        self.assertEqual(observer.after_image, 94.6 * GB)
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
    """Scripted hdiutil: records every call; `create` writes a backing file of SIZE bytes; `info -plist` reports
    the images attached, by backing path, as the real tool does. DETACH_KEEPS_DEVICE models a detach that
    unmounts the filesystem but leaves the device attached; INFO_FAILS an unavailable attachment read."""

    def __init__(
        self,
        size=1024,
        fail=(),
        raise_after_attach=False,
        detach_keeps_device=False,
        info_fails=False,
    ):
        self.calls, self.size, self.fail = [], size, set(fail)
        self.raise_after_attach = raise_after_attach
        self.detach_keeps_device, self.info_fails = detach_keeps_device, info_fails
        self.device, self.mounted = None, False

    def info(self):
        images = []
        if self.device:
            images.append(
                {
                    "image-path": str(self.device["image"]),
                    "system-entities": [
                        {"dev-entry": "/dev/disk9"},
                        {"dev-entry": "/dev/disk9s1", "mount-point": "/m"}
                        if self.mounted
                        else {"dev-entry": "/dev/disk9s1"},
                    ],
                }
            )
        images.append(
            {
                "image-path": "/elsewhere/other.dmg",
                "system-entities": [{"dev-entry": "/dev/disk4"}],
            }
        )
        return plistlib.dumps({"images": images}).decode()

    def __call__(self, argv):
        self.calls.append(list(argv))
        verb = argv[1]
        if verb == "info":
            if self.info_fails:
                return subprocess.CompletedProcess(argv, 1, "", "scripted failure")
            return subprocess.CompletedProcess(argv, 0, self.info(), "")
        if verb == "attach":
            self.device, self.mounted = {"image": Path(argv[-1]).resolve()}, True
            Path(argv[argv.index("-mountpoint") + 1]).mkdir(exist_ok=True)
            if self.raise_after_attach:
                raise OSError("the attach took effect, then its runner failed")
        if verb == "detach":
            if self.device and argv[-1] != "/dev/disk9":
                return subprocess.CompletedProcess(argv, 1, "", "not the device")
            self.mounted = False
            if self.detach_keeps_device:
                return subprocess.CompletedProcess(argv, 1, "", "device busy")
        if verb in self.fail:
            return subprocess.CompletedProcess(argv, 1, "", "scripted failure")
        if verb == "detach":
            self.device = None
        if verb == "create":
            path = Path(argv[argv.index("-o") + 1] if "-o" in argv else argv[-1])
            path.write_bytes(b"\0" * self.size)
        return subprocess.CompletedProcess(argv, 0, "", "")


def actions(runner):
    """The hdiutil verbs that act, without the attachment reads between them."""
    return [call[1] for call in runner.calls if call[1] != "info"]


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
        self.assertEqual(actions(runner)[-1], "detach")
        self.assertIsNone(runner.device)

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
                self.assertEqual(actions(runner)[-1], "detach")
                self.assertIsNone(runner.device)

    def test_an_attach_that_took_effect_then_raised_is_still_detached(self):
        runner = Runner(size=2048 * 512, raise_after_attach=True)
        with self.assertRaises(OSError):
            with self.image.attached(runner):
                self.fail("must not run")
        self.assertIn("detach", [call[1] for call in runner.calls])
        self.assertIsNone(runner.device)

    def test_a_detach_that_cannot_be_proved_fails_a_body_that_passed(self):
        runner = Runner(size=2048 * 512, fail=("detach",))
        with self.assertRaises(Infrastructure) as raised:
            with self.image.attached(runner):
                pass
        self.assertIn("detach", str(raised.exception))
        self.assertEqual(actions(runner)[-2:], ["detach", "detach"])

    def test_an_unmounted_but_still_attached_device_is_detached_or_fails(self):
        runner = Runner(size=2048 * 512, detach_keeps_device=True)
        with self.assertRaises(Infrastructure) as raised:
            with self.image.attached(runner):
                pass
        self.assertIn("still attached", str(raised.exception))
        detaches = [call for call in runner.calls if call[1] == "detach"]
        self.assertEqual([call[-1] for call in detaches], ["/dev/disk9", "/dev/disk9"])
        self.assertIn("-force", detaches[1])

    def test_an_attach_that_raised_with_only_its_device_attached_is_detached(self):
        runner = Runner(size=2048 * 512, raise_after_attach=True)
        runner.mounted = False
        with self.assertRaises(OSError) as raised:
            with self.image.attached(runner):
                self.fail("must not run")
        self.assertIsNone(runner.device)
        self.assertFalse(getattr(raised.exception, "__notes__", []))

    def test_an_unavailable_attachment_read_is_unknown_not_absent(self):
        runner = Runner(size=2048 * 512, info_fails=True)
        with self.assertRaises(Infrastructure) as raised:
            with self.image.attached(runner):
                pass
        self.assertIn("unknown", str(raised.exception))

    def test_another_image_s_attachment_is_left_alone(self):
        runner = Runner(size=2048 * 512)
        with self.image.attached(runner):
            pass
        self.assertNotIn(
            "/dev/disk4", [c[-1] for c in runner.calls if c[1] == "detach"]
        )

    def test_a_failed_detach_keeps_the_body_s_own_failure_first(self):
        runner = Runner(size=2048 * 512, fail=("detach",))
        with self.assertRaises(KeyError) as raised:
            with self.image.attached(runner):
                raise KeyError("the body's own failure")
        self.assertTrue(any("detach" in note for note in raised.exception.__notes__))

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
            self.assertTrue(image.attachments())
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
        self.assertEqual(image.attachments(), [])
        self.assertLessEqual((root / "diag.dmg").stat().st_size, image.backing_max)


if __name__ == "__main__":
    unittest.main()


class BoundedRunTests(unittest.TestCase):
    """bounded_run: refusals before any write, the observer before the image, the run's TMPDIR inside the image,
    and a small result outside the image whatever happens inside."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.mount = self.root / "mount"
        self.events = []
        self.spec = {
            "image": str(self.root / "diag.dmg"),
            "mount": str(self.mount),
            "sectors": 2048,
            "backing_max": 2048 * 512 + 4096,
            "reserve": 0,
            "volume": "/System/Volumes/Data",
            "start_floor": 90 * GB,
            "floor": 85 * GB,
            "drop": 3 * GB,
            "interval": 10,
            "allowance": 2 * GB,
            "emergency": str(self.root / "emergency.json"),
        }
        self.config = {
            "state_root": str(self.mount / "state"),
            "ledger": str(self.mount / "ledger/ledger.tsv"),
            "local_budget": self.spec,
        }

    def argv(self, *extra):
        return [
            "--config",
            "/cfg.json",
            "run",
            "--repo",
            str(self.root),
            "--sha",
            "a" * 40,
            "--target",
            "merak",
            "--local-budget",
            *extra,
        ]

    def seams(self, inner=None, begin_error=None):
        events = self.events

        class Pressure:
            def __init__(self, volume, **kwargs):
                self.reason, self.samples = None, [(0, 95 * GB)]
                self.start, self.after_image = None, None

            def begin(self):
                events.append("begin")
                if begin_error:
                    raise begin_error
                self.start = 95 * GB

            def start_thread(self):
                events.append("thread")

            def rebase(self):
                events.append("rebase")

            def close(self):
                events.append("close")

            stopped = threading.Event()

        mount = self.mount

        class Image:
            def __init__(self, path, mount_path, **kwargs):
                self.path = Path(path)

            @contextmanager
            def attached(self):
                events.append("create")
                mount.mkdir(exist_ok=True)
                try:
                    yield mount
                finally:
                    events.append("detach")

            def release_reserve(self):
                events.append("release")

        def default_inner(argv, factory=None, out=None):
            events.append(("inner", tuple(argv), os.environ.get("TMPDIR")))
            print('{"exit": 0, "infrastructure": null}', file=out)
            return 0

        return {
            "inner": inner or default_inner,
            "load": lambda path, repo: self.config,
            "pressure_cls": Pressure,
            "image_cls": Image,
        }

    def run_bounded(self, argv, **seams):
        import io
        import json

        out = io.StringIO()
        code = local_budget.bounded_run(
            argv, factory=None, out=out, parse=cli_parser, **seams
        )
        return code, json.loads(out.getvalue())

    def test_a_route_other_than_a_focused_merak_branch_command_is_refused_before_any_write(
        self,
    ):
        for extra in (
            [],
            ["--stages", "static"],
            ["--command", "true", "--intent", "train"],
        ):
            with self.subTest(extra=extra):
                self.events.clear()
                code, result = self.run_bounded(self.argv(*extra), **self.seams())
                self.assertNotEqual(code, 0)
                self.assertEqual(self.events, [])
                self.assertFalse((self.root / "emergency.json").exists())

    def test_state_outside_the_image_is_refused(self):
        self.config["state_root"] = str(self.root / "elsewhere")
        code, result = self.run_bounded(self.argv("--command", "true"), **self.seams())
        self.assertNotEqual(code, 0)
        self.assertEqual(self.events, [])

    def test_the_observer_starts_before_the_image_and_the_run_writes_inside_it(self):
        code, result = self.run_bounded(self.argv("--command", "true"), **self.seams())
        self.assertEqual(code, 0)
        names = [e if isinstance(e, str) else e[0] for e in self.events]
        self.assertEqual(
            names, ["begin", "thread", "create", "rebase", "inner", "detach", "close"]
        )
        inner = next(e for e in self.events if not isinstance(e, str))
        self.assertNotIn("--local-budget", inner[1])
        self.assertEqual(inner[2], str(self.mount / "tmp"))
        self.assertIn("local_budget", result)
        self.assertTrue((self.root / "emergency.json").exists())

    def test_a_refused_start_creates_no_image(self):
        from vm_gate.errors import Refused as R

        code, result = self.run_bounded(
            self.argv("--command", "true"),
            **self.seams(begin_error=R("under the floor")),
        )
        self.assertNotEqual(code, 0)
        self.assertNotIn("create", self.events)
        self.assertIn("close", self.events)

    def test_a_full_image_still_leaves_a_result_outside_it_and_detaches(self):
        def inner(argv, factory=None, out=None):
            raise OSError(errno.ENOSPC, "No space left on device")

        code, result = self.run_bounded(
            self.argv("--command", "true"), **self.seams(inner)
        )
        self.assertNotEqual(code, 0)
        self.assertIn("release", self.events)
        self.assertEqual(self.events[-2:], ["detach", "close"])
        self.assertIn("OSError", result["error"])
        self.assertTrue((self.root / "emergency.json").exists())


def cli_parser():
    from vm_gate.cli import parser

    return parser()
