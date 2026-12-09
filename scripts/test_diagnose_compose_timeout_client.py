"""Controls for the adzj.15.5 diagnostic's own cleanup and bounds. No Docker."""

import errno
import signal
import subprocess
import sys
import textwrap
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diagnose_compose_timeout_client as diag  # noqa: E402


def alive(pid):
    out = subprocess.run(
        ["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True
    ).stdout.strip()
    return bool(out) and not out.startswith("Z")


class Cleanup(unittest.TestCase):
    def test_a_partial_busy_launch_keeps_and_stops_the_children_it_started(self):
        owned = []
        calls = []

        def flaky(*args, **kwargs):
            calls.append(args)
            if len(calls) == 2:
                raise OSError(errno.EAGAIN, "Resource temporarily unavailable")
            return subprocess.Popen(*args, **kwargs)

        with self.assertRaises(OSError):
            diag.start_busy(3, owned, popen=flaky)
        self.assertEqual(len(owned), 1)
        pid = owned[0].pid
        self.assertTrue(alive(pid))
        self.assertEqual(diag.stop_all(owned), [])
        self.assertFalse(alive(pid))

    def test_one_failing_stop_does_not_skip_the_others(self):
        class Broken:
            pid = -1

            def kill(self):
                raise OSError("kill refused")

            def wait(self, timeout=None):
                raise AssertionError("not reached")

        owned = []
        diag.start_busy(1, owned)
        pid = owned[0].pid
        errors = diag.stop_all([Broken(), *owned])
        self.assertEqual(len(errors), 1)
        self.assertFalse(alive(pid))

    def test_teardown_brings_the_project_down_even_when_stopping_fails(self):
        class Broken:
            pid = -1

            def kill(self):
                raise OSError("kill refused")

        downs = []
        errors = diag.teardown([Broken()], lambda: downs.append("down"))
        self.assertEqual(downs, ["down"])
        self.assertEqual(len(errors), 1)

    def test_teardown_reports_a_failing_down(self):
        def down():
            raise subprocess.CalledProcessError(1, ["docker", "compose", "down"])

        errors = diag.teardown([], down)
        self.assertEqual(len(errors), 1)

    def test_sigterm_runs_the_owned_cleanup(self):
        driver = textwrap.dedent(
            f"""
            import sys, time
            sys.path.insert(0, {str(Path(diag.__file__).parent)!r})
            import diagnose_compose_timeout_client as diag
            diag.install_termination()
            owned = []
            try:
                diag.start_busy(2, owned)
                print(" ".join(str(p.pid) for p in owned), flush=True)
                time.sleep(60)
            finally:
                print("errors", diag.stop_all(owned), flush=True)
            """
        )
        child = subprocess.Popen(
            [sys.executable, "-c", driver],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        pids = [int(p) for p in child.stdout.readline().split()]
        self.assertEqual(len(pids), 2)
        child.send_signal(signal.SIGTERM)
        stdout, stderr = child.communicate(timeout=10)
        self.assertIn("errors []", stdout)
        self.assertNotEqual(child.returncode, 0)
        self.assertIn("Terminated: signal 15", stderr)
        for pid in pids:
            self.assertFalse(alive(pid), pid)


class Rounds(unittest.TestCase):
    def test_a_round_without_both_timeout_and_readiness_is_not_comparable(self):
        self.assertTrue(diag.comparable({"timed_out": True, "ready": True}))
        for result in (
            {"timed_out": False, "ready": True},
            {"timed_out": True, "ready": False},
            {"timed_out": False},
        ):
            self.assertFalse(diag.comparable(result), result)

    def test_the_worker_outlives_every_round_the_run_may_start(self):
        for rounds in (1, 10, 25):
            self.assertGreaterEqual(
                diag.worker_lifetime(rounds),
                2 * rounds * diag.ROUND_BOUND + diag.SETUP_MARGIN,
            )

    def test_no_round_starts_without_a_full_round_of_worker_left(self):
        start = time.monotonic()
        lifetime = 3 * diag.ROUND_BOUND
        self.assertTrue(diag.round_fits(start, lifetime, now=start))
        self.assertFalse(
            diag.round_fits(start, lifetime, now=start + 2 * diag.ROUND_BOUND + 1)
        )


if __name__ == "__main__":
    unittest.main()
