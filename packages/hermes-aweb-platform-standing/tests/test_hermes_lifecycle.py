"""Run against Hermes's own locked environment: make test-hermes-platform."""

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest


from hermes_output import HermesTestCase, use_temp_hermes_home

use_temp_hermes_home()

from gateway.config import Platform, PlatformConfig  # noqa: E402
from gateway.platform_registry import platform_registry  # noqa: E402
from gateway.run_adapters import GatewayAdapterLifecycleMixin  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "aweb_lifecycle_adapter", Path(__file__).resolve().parents[1] / "adapter.py"
)
adapter_module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(adapter_module)


class HermesLifecycleTests(HermesTestCase):
    async def test_initial_and_reconnect_reach_adapter_validation(self):
        # Register with Hermes itself: this checks the real PlatformEntry kwargs too.
        from hermes_cli.plugins import PluginContext, PluginManifest, PluginManager

        manager = PluginManager()
        context = PluginContext(PluginManifest(name="aweb-lifecycle-test"), manager)
        adapter_module.register(context)
        platform = Platform(adapter_module.PLATFORM)
        lifecycle = GatewayAdapterLifecycleMixin()
        with tempfile.TemporaryDirectory() as root:
            # An absent standing home makes real adapter validation fail before
            # any client subprocess starts. No gateway method or transport is
            # substituted.
            config = PlatformConfig(
                extra={
                    "identity_home": str(Path(root) / "absent"),
                    "client": sys.executable,
                }
            )
            for reconnect in (False, True):
                with self.subTest(is_reconnect=reconnect):
                    adapter = platform_registry.create_adapter(
                        adapter_module.PLATFORM, config
                    )
                    self.assertIsInstance(adapter, adapter_module.AwebAdapter)
                    connected = await lifecycle._connect_adapter_with_timeout(
                        adapter, platform, is_reconnect=reconnect, initial=not reconnect
                    )
                    self.assertFalse(connected)
                    self.assertEqual(adapter.fatal_error_code, "identity_home_missing")
                    self.assertIsNone(adapter._stream_task)
                    await lifecycle._safe_adapter_disconnect(adapter, platform)


if __name__ == "__main__":
    unittest.main()
