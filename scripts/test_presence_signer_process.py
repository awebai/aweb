"""Presence adapter process ownership, using real local child processes.

These controls neither issue a certificate nor run the host/registry journey.
"""

import asyncio
import contextlib
import importlib.util
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "presence_signer_process_controls", ROOT / "server/tests/presence_signer_process.py"
)
adapter = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = adapter
SPEC.loader.exec_module(adapter)
SignerProcessFailure = adapter.SignerProcessFailure
run_process, run_signer = adapter.run_process, adapter.run_signer


def child(code):
    return [sys.executable, "-u", "-c", code]


def stop_leftover(pid):
    # The adapter always starts this child in its own group on POSIX. Also
    # clean up a deliberately broken implementation during a causal cut.
    with contextlib.suppress(ProcessLookupError):
        if os.name == "posix":
            os.killpg(pid, signal.SIGKILL)
        else:
            os.kill(pid, signal.SIGTERM)


class PresenceProcessTests(unittest.IsolatedAsyncioTestCase):
    async def test_success_retains_both_streams(self):
        result = await run_process(
            child(
                "import sys; print('child ready'); print('diagnostic', file=sys.stderr)"
            ),
            phase="build",
            cwd=ROOT,
            timeout=5,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"child ready", result.stdout)
        self.assertIn(b"diagnostic", result.stderr)

    async def test_build_failure_is_distinct_and_retains_output(self):
        with self.assertRaises(SignerProcessFailure) as caught:
            await run_process(
                child(
                    "import sys; print('compiler detail', file=sys.stderr); sys.exit(7)"
                ),
                phase="build",
                cwd=ROOT,
                timeout=5,
            )
        error = caught.exception
        self.assertEqual(error.phase, "build")
        self.assertEqual(error.output.returncode, 7)
        self.assertFalse(error.timed_out)
        self.assertIn("compiler detail", str(error))

    async def test_timeout_retains_http_phase_and_reaps_child(self):
        with tempfile.TemporaryDirectory() as directory:
            pidfile = Path(directory) / "pid"
            code = (
                "import os,time,pathlib,sys; "
                f"pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid())); "
                "print('presence-signer phase=http-native',flush=True); "
                "print('last stderr',file=sys.stderr,flush=True); time.sleep(60)"
            )
            try:
                with self.assertRaises(SignerProcessFailure) as caught:
                    await run_process(child(code), phase="live", cwd=ROOT, timeout=0.5)
                error = caught.exception
                self.assertEqual(error.phase, "live")
                self.assertTrue(error.timed_out)
                self.assertIsNotNone(error.output.returncode)
                self.assertIn("presence-signer phase=http-native", str(error))
                self.assertIn("last stderr", str(error))
                if os.name == "posix":
                    with self.assertRaises(ProcessLookupError):
                        os.kill(int(pidfile.read_text()), 0)
            finally:
                if pidfile.exists():
                    stop_leftover(int(pidfile.read_text()))

    @unittest.skipUnless(os.name == "posix", "POSIX owns compiler subprocess groups")
    async def test_timeout_also_stops_children_holding_the_pipes(self):
        with tempfile.TemporaryDirectory() as directory:
            pidfile = Path(directory) / "pid"
            code = (
                "import os,time,pathlib,subprocess,sys; "
                f"pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid())); "
                "subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
                "print('compiler child started',flush=True); time.sleep(60)"
            )
            task = asyncio.create_task(
                run_process(child(code), phase="build", cwd=ROOT, timeout=0.5)
            )
            try:
                with self.assertRaises(SignerProcessFailure) as caught:
                    await asyncio.wait_for(asyncio.shield(task), 3)
                self.assertIn("compiler child started", str(caught.exception))
                self.assertTrue(caught.exception.timed_out)
            finally:
                if pidfile.exists():
                    stop_leftover(int(pidfile.read_text()))
                if not task.done():
                    with contextlib.suppress(SignerProcessFailure):
                        await task

    async def test_repeated_cancellation_still_reaps_the_child(self):
        with tempfile.TemporaryDirectory() as directory:
            pidfile = Path(directory) / "pid"
            code = (
                "import os,time,pathlib; "
                f"pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid())); time.sleep(60)"
            )
            task = asyncio.create_task(
                run_process(child(code), phase="live", cwd=ROOT, timeout=30)
            )
            try:
                async with asyncio.timeout(5):
                    while not pidfile.exists():
                        await asyncio.sleep(0.01)
                task.cancel()
                await asyncio.sleep(0)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                if os.name == "posix":
                    with self.assertRaises(ProcessLookupError):
                        os.kill(int(pidfile.read_text()), 0)
            finally:
                if pidfile.exists():
                    stop_leftover(int(pidfile.read_text()))
                if not task.done():
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task

    async def test_live_input_is_required_before_any_child(self):
        with self.assertRaisesRegex(AssertionError, "missing signer input"):
            await run_signer(Path("/does-not-exist"), cwd=ROOT, env={})

    @unittest.skipUnless(os.name == "posix", "executable fixture uses a POSIX shebang")
    async def test_zero_exit_or_skip_is_not_live_success(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "fixture"
            for output, accepted in (
                ("--- SKIP: TestHumanChannelsPresenceLiveSigner", False),
                ("no test ran", False),
                ("presence-signer phase=complete", True),
            ):
                binary.write_text(f"#!{sys.executable}\nprint({output!r})\n")
                binary.chmod(0o700)
                env = dict(os.environ, AW_TEST_P8_SIGNER_INPUT="component-only")
                if accepted:
                    result = await run_signer(binary, cwd=ROOT, env=env)
                    self.assertEqual(result.returncode, 0)
                else:
                    with self.assertRaisesRegex(
                        SignerProcessFailure, "did not complete"
                    ):
                        await run_signer(binary, cwd=ROOT, env=env)


if __name__ == "__main__":
    unittest.main()
