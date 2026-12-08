"""Own the build and execution of the native presence test's subprocesses.

Build before the host creates timestamped signing input. Keep build failure
separate from the existing 60-second live deadline, and retain child output
after stopping and reaping a timed-out or cancelled process.
"""

from __future__ import annotations

import asyncio
import os
import signal
from dataclasses import dataclass
from pathlib import Path
from time import monotonic

BUILD_TIMEOUT = 60
LIVE_TIMEOUT = 60
SIGNER_TEST = "^TestHumanChannelsPresenceLiveSigner$"


@dataclass(frozen=True)
class ProcessOutput:
    pid: int
    returncode: int
    stdout: bytes
    stderr: bytes
    elapsed: float


class SignerProcessFailure(AssertionError):
    def __init__(self, phase, output, *, timed_out=False, reason=None):
        self.phase, self.output, self.timed_out = phase, output, timed_out
        reason = reason or ("deadline exceeded" if timed_out else "child failed")
        super().__init__(
            f"presence-signer phase={phase}: {reason}; "
            f"elapsed={output.elapsed:.3f}s exit={output.returncode}\n"
            f"stdout:\n{output.stdout.decode(errors='replace')}\n"
            f"stderr:\n{output.stderr.decode(errors='replace')}"
        )


async def _stop(process, communication):
    async def stop_and_collect():
        try:
            if os.name == "posix":
                # This group belongs only to the subprocess we started. Go's
                # compiler children can otherwise keep stdout/stderr open.
                os.killpg(process.pid, signal.SIGKILL)
            elif process.returncode is None:
                process.kill()
        except ProcessLookupError:
            pass
        return await communication

    cleanup = asyncio.create_task(stop_and_collect())
    # A second cancellation must not abandon the child or its pipe readers.
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            pass
    return cleanup.result()


async def run_process(command, *, phase, cwd, env=None, timeout):
    started = monotonic()
    print(f"presence-signer phase={phase}: starting", flush=True)
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            cwd=cwd,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=os.name == "posix",
        )
    except OSError as error:
        raise AssertionError(
            f"presence-signer phase={phase}: could not start child"
        ) from error
    communication = asyncio.create_task(process.communicate())
    timed_out = False
    try:
        stdout, stderr = await asyncio.wait_for(asyncio.shield(communication), timeout)
    except TimeoutError:
        timed_out = True
        stdout, stderr = await _stop(process, communication)
    except BaseException:
        await _stop(process, communication)
        raise
    elapsed = monotonic() - started
    output = ProcessOutput(process.pid, process.returncode, stdout, stderr, elapsed)
    if timed_out or output.returncode != 0:
        raise SignerProcessFailure(phase, output, timed_out=timed_out)
    print(
        f"presence-signer phase={phase}: child-exited elapsed={elapsed:.3f}s",
        flush=True,
    )
    return output


async def prepare_signer(root: Path, directory: Path) -> Path:
    binary = directory / "presence-signer.test"
    await run_process(
        ["go", "test", "-c", "-o", str(binary), "./aweb/awid"],
        phase="build",
        cwd=root / "cli/go",
        timeout=BUILD_TIMEOUT,
    )
    if not binary.is_file():
        raise AssertionError(
            "presence-signer phase=build: native test binary is absent"
        )
    return binary


async def run_signer(binary: Path, *, cwd: Path, env):
    if not env.get("AW_TEST_P8_SIGNER_INPUT"):
        raise AssertionError("presence-signer phase=live: missing signer input")
    output = await run_process(
        [str(binary), "-test.run=" + SIGNER_TEST, "-test.count=1", "-test.v"],
        phase="live",
        cwd=cwd,
        env=env,
        timeout=LIVE_TIMEOUT,
    )
    if b"presence-signer phase=complete" not in output.stdout:
        raise SignerProcessFailure(
            "live", output, reason="required native test did not complete"
        )
    return output
