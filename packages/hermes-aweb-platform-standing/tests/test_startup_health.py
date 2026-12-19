"""Real Hermes lifecycle, a controlled `channel stdio` child; no server or identity fixture.

Health comes only from the channel's typed stream_state lines."""

import asyncio
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hermes_output import HermesTestCase, prepare_hermes_home, use_temp_hermes_home

use_temp_hermes_home()

from gateway.config import Platform, PlatformConfig  # noqa: E402
from gateway.platform_registry import PlatformEntry, platform_registry  # noqa: E402
from gateway.run_adapters import GatewayAdapterLifecycleMixin  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "startup_adapter", Path(__file__).resolve().parents[1] / "adapter.py"
)
adapter_module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(adapter_module)
platform_registry.register(
    PlatformEntry(
        name="aweb_standing",
        label="Aweb (standing)",
        adapter_factory=lambda cfg: None,
        check_fn=lambda: True,
    )
)


CONNECTED = '{"type":"stream_state","state":"connected"}'
RECONNECTED = '{"type":"stream_state","state":"reconnected"}'
DISCONNECTED = (
    '{"type":"stream_state","state":"disconnected","cause":"EOF","retry_in_ms":1000}'
)


async def until(predicate):
    async with asyncio.timeout(3):
        while not predicate():
            await asyncio.sleep(0.01)


class StartupHealthTests(HermesTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hermes-startup-unit-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.frames = self.root / "frames"
        self.frames.touch()
        self.child = self.root / "aweb-unit-client"
        self.child.write_text(
            f"#!{sys.executable}\n"
            + """import json, pathlib, sys, time
root = pathlib.Path(__file__).resolve().parent
(root / "argv").write_text(json.dumps(sys.argv[1:]))
with (root / "frames").open() as source:
    while True:
        line = source.readline()
        if line:
            sys.stdout.write(line)
            sys.stdout.flush()
        else:
            time.sleep(.005)
"""
        )
        self.child.chmod(0o700)
        self.env = patch.dict(
            os.environ,
            {
                "HERMES_HOME": str(prepare_hermes_home(self.root / "profile")),
                "AWEB_STANDING_ALLOW_TEAM": "false",
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.adapter = adapter_module.AwebAdapter(
            PlatformConfig(
                extra={"identity_home": str(self.root), "client": str(self.child)}
            )
        )
        self.adapter._write_runtime_status_safe = lambda *a, **k: None
        self.addAsyncCleanup(self.adapter.disconnect)
        self.lifecycle = GatewayAdapterLifecycleMixin()

    def frame(self, text):
        with self.frames.open("a") as output:
            output.write(text + "\n")

    async def connect_snapshot(self, reconnect=False):
        connected = await self.lifecycle._connect_adapter_with_timeout(
            self.adapter,
            Platform(adapter_module.PLATFORM),
            is_reconnect=reconnect,
            initial=not reconnect,
        )
        return connected, self.adapter.send_path_degraded

    async def test_connected_and_reconnected_states_prove_health_before_return(self):
        for reconnect, frame in ((False, CONNECTED), (True, RECONNECTED)):
            with self.subTest(reconnect=reconnect):
                operation = asyncio.create_task(self.connect_snapshot(reconnect))
                try:
                    await until(lambda: self.adapter._proc is not None)
                    self.frame(frame)
                    connected, degraded = await asyncio.wait_for(operation, 3)
                    self.assertTrue(connected)
                    self.assertFalse(degraded, "connect must await parsed health proof")
                    self.assertEqual(
                        json.loads((self.root / "argv").read_text()),
                        ["--identity-home", str(self.root), "channel", "stdio"],
                    )
                finally:
                    operation.cancel()
                    await asyncio.gather(operation, return_exceptions=True)
                    await self.adapter.disconnect()
                    self.frames.write_text("")

    async def test_silent_stream_times_out_once_and_recovers_in_background(self):
        started = asyncio.get_running_loop().time()
        with self.assertLogs(adapter_module.logger, level="WARNING") as logs:
            connected, degraded = await self.connect_snapshot()
        elapsed = asyncio.get_running_loop().time() - started
        self.assertEqual(
            logs.output,
            [
                f"WARNING:{adapter_module.__name__}:Aweb: no connected stream "
                "state within 5.0s; background reconnect continues"
            ],
        )
        self.assertTrue(connected)
        self.assertTrue(degraded)
        self.assertGreaterEqual(elapsed, 4.9)
        self.assertLess(elapsed, 6.5)
        self.assertFalse(self.adapter._stream_task.done())
        self.frame(RECONNECTED)
        await until(lambda: not self.adapter.send_path_degraded)

    async def test_only_a_typed_connected_state_admits_health_and_disconnected_revokes_it(
        self,
    ):
        # Internal constant patch accelerates the same deadline; no operator knob.
        with patch.object(adapter_module, "CONNECT_TIMEOUT", 0.15, create=True):
            operation = asyncio.create_task(self.connect_snapshot())
            await until(lambda: self.adapter._proc is not None)
            for line in (
                "not json",
                '{"type":"connected"}',
                '{"type":"heartbeat"}',
                '{"type":"stream_state","state":"connected","retry_in_ms":-1}',
                '{"kind":"room","content":"connected","deliveryIntent":"wake","meta":{}}',
                DISCONNECTED,
            ):
                self.frame(line)
            with self.assertLogs(adapter_module.logger, level="WARNING") as logs:
                connected, degraded = await operation
            self.assertEqual(
                logs.output,
                [
                    f"WARNING:{adapter_module.__name__}:Aweb: no connected stream "
                    "state within 0.1s; background reconnect continues"
                ],
            )
            self.assertTrue(connected)
            self.assertTrue(degraded)
            self.assertFalse(self.adapter._stream_task.done())
        self.frame(CONNECTED)
        await until(lambda: not self.adapter.send_path_degraded)
        # The channel's stderr is a diagnostic, never a state.
        diagnostic = asyncio.StreamReader()
        diagnostic.feed_data(b"aweb channel: reconnecting after EOF\n")
        diagnostic.feed_eof()
        await self.adapter._log_stderr(diagnostic)
        self.assertFalse(self.adapter.send_path_degraded)
        self.frame(DISCONNECTED)
        await until(lambda: self.adapter.send_path_degraded)

    async def test_a_malformed_line_is_ignored_by_the_same_child(self):
        operation = asyncio.create_task(self.connect_snapshot())
        await until(lambda: self.adapter._proc is not None)
        self.frame(CONNECTED)
        connected, degraded = await asyncio.wait_for(operation, 3)
        self.assertTrue(connected)
        self.assertFalse(degraded)
        child = self.adapter._proc
        for line in (
            '{"type":"stream_state","state":[]}',
            '{"type":"stream_state","state":{}}',
            '{"kind":[],"content":"x","deliveryIntent":"wake","meta":{}}',
            '{"kind":"mail","content":"x","deliveryIntent":{},"meta":{}}',
        ):
            self.frame(line)
        # The next valid state is read by the same child: nothing was restarted.
        self.frame(DISCONNECTED)
        await until(lambda: self.adapter.send_path_degraded)
        self.assertIs(self.adapter._proc, child)
        self.assertIsNone(child.returncode)
        self.frame(CONNECTED)
        await until(lambda: not self.adapter.send_path_degraded)
        self.assertIs(self.adapter._proc, child)

    async def test_cancelling_connect_joins_its_child_and_tasks(self):
        # Hermes lifecycle detaches cancelled connect tasks; test adapter cleanup
        # by awaiting its own cancellation boundary.
        operation = asyncio.create_task(self.adapter.connect())
        await until(lambda: self.adapter._proc is not None)
        child = self.adapter._proc
        operation.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await operation
        self.assertFalse(self.adapter._running)
        self.assertIsNotNone(child.returncode)
        self.assertIsNone(self.adapter._stream_task)
        self.assertIsNone(self.adapter._stderr_task)

    async def test_disconnect_interrupts_startup_wait(self):
        operation = asyncio.create_task(self.connect_snapshot())
        await until(lambda: self.adapter._proc is not None)
        await self.adapter.disconnect()
        connected, _ = await asyncio.wait_for(operation, 0.5)
        self.assertFalse(connected)

    async def test_disconnect_during_team_lookup_invalidates_pending_start(self):
        self.adapter._allow_team = True
        entered, release = asyncio.Event(), asyncio.Event()
        starts = []

        async def lookup(*args):
            entered.set()
            await release.wait()
            return {"selected_team": "demo:example.test"}

        async def stream():
            starts.append(True)
            self.adapter._stream_health(True)
            await asyncio.Event().wait()

        self.adapter._run_client_json = lookup
        self.adapter._run_event_stream = stream
        operation = asyncio.create_task(self.adapter.connect())
        try:
            await asyncio.wait_for(entered.wait(), 1)
            await self.adapter.disconnect()
            release.set()
            self.assertFalse(await asyncio.wait_for(operation, 1))
            self.assertFalse(self.adapter._running)
            self.assertEqual(starts, [])
        finally:
            release.set()
            operation.cancel()
            await asyncio.gather(operation, return_exceptions=True)

    async def test_lookup_cleanup_spends_original_five_second_budget(self):
        self.adapter._allow_team = True
        self.child.write_text(
            f"#!{sys.executable}\n"
            + """import os, pathlib, signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
(pathlib.Path(__file__).resolve().parent / "query-pid").write_text(str(os.getpid()))
while True:
    time.sleep(.01)
"""
        )
        self.child.chmod(0o700)
        started = asyncio.get_running_loop().time()
        with self.assertLogs(adapter_module.logger, level="WARNING") as logs:
            self.assertFalse(await self.adapter.connect())
        elapsed = asyncio.get_running_loop().time() - started
        self.assertEqual(
            [record.getMessage() for record in logs.records],
            [
                "Aweb: cannot establish the selected canonical team; "
                "refusing strict-mode connect"
            ],
        )
        self.assertIsInstance(logs.records[0].exc_info[1], TimeoutError)
        self.assertEqual(self.adapter.fatal_error_code, "team_unavailable")
        pid = int((self.root / "query-pid").read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertGreaterEqual(elapsed, 4.9)
        self.assertLess(
            elapsed,
            5.8,
            "lookup termination added a fresh grace after the connect budget",
        )
