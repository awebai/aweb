"""Run against Hermes's own locked environment: make test-hermes-platform."""

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


from hermes_output import HermesTestCase, use_temp_hermes_home

use_temp_hermes_home()

from gateway.config import Platform, PlatformConfig  # noqa: E402
from gateway.platform_registry import platform_registry  # noqa: E402
from gateway.run_adapters import GatewayAdapterLifecycleMixin  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "aweb_lifecycle_adapter", Path(__file__).resolve().parents[1] / "adapter.py"
)
adapter_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter_module)


class HermesLifecycleTests(HermesTestCase):
    async def test_initial_and_reconnect_reach_adapter_validation(self):
        # Hermes probes requirements before it reads the platform config.
        self.enterContext(patch.dict("os.environ", AWEB_PLATFORM_AW_BIN=sys.executable))
        # Register with Hermes itself: this checks the real PlatformEntry kwargs too.
        from hermes_cli.plugins import PluginContext, PluginManifest, PluginManager

        manager = PluginManager()
        context = PluginContext(PluginManifest(name="aweb-lifecycle-test"), manager)
        adapter_module.register(context)
        platform = Platform("aweb")
        lifecycle = GatewayAdapterLifecycleMixin()
        with tempfile.TemporaryDirectory() as root:
            # An absent workdir makes real adapter validation fail before any aw
            # subprocess starts. No gateway method or transport is substituted.
            config = PlatformConfig(
                extra={"aw_bin": sys.executable, "workdir": str(Path(root) / "absent")}
            )
            for reconnect in (False, True):
                with self.subTest(is_reconnect=reconnect):
                    adapter = platform_registry.create_adapter("aweb", config)
                    self.assertIsInstance(adapter, adapter_module.AwebAdapter)
                    connected = await lifecycle._connect_adapter_with_timeout(
                        adapter, platform, is_reconnect=reconnect, initial=not reconnect
                    )
                    self.assertFalse(connected)
                    self.assertEqual(adapter.fatal_error_code, "workdir_missing")
                    self.assertIsNone(adapter._stream_task)
                    await lifecycle._safe_adapter_disconnect(adapter, platform)


if __name__ == "__main__":
    unittest.main()
