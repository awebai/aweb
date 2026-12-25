import asyncio
import importlib.util
import sys
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()

from hermes_output import HermesTestCase, use_temp_hermes_home  # noqa: E402

use_temp_hermes_home()

if "yaml" not in sys.modules:
    yaml_stub = types.ModuleType("yaml")
    yaml_stub.safe_load = lambda *args, **kwargs: None
    yaml_stub.safe_dump = lambda *args, **kwargs: ""
    sys.modules["yaml"] = yaml_stub

from gateway.config import PlatformConfig  # noqa: E402
from gateway.platform_registry import PlatformEntry, platform_registry  # noqa: E402

ADAPTER_PATH = HERE.parents[1] / "adapter.py"
spec = importlib.util.spec_from_file_location("aweb_platform_adapter", ADAPTER_PATH)
adapter_mod = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(adapter_mod)

# Platform("aweb") is accepted only after the plugin registry knows the name.
platform_registry.register(
    PlatformEntry(
        name="aweb",
        label="Aweb",
        adapter_factory=lambda cfg: None,
        check_fn=lambda: True,
    )
)


class FakeAwebAdapter(adapter_mod.AwebAdapter):
    def __init__(self):
        super().__init__(
            PlatformConfig(extra={"aw_bin": "aw", "workdir": str(HERE.parents[1])})
        )
        self.commands = []
        self.delivered = []
        self.payloads = {}
        self.verification = "verified"
        self._running = True

    async def _run_aw_json(self, *args):
        self.commands.append(args)
        key = args[:3]
        if key == ("mail", "show", "--message-id"):
            return {
                "messages": [
                    {
                        "message_id": args[3],
                        "conversation_id": "conv-1",
                        "from_address": "team.example/alice",
                        "from_stable_id": "did:aw:sender",
                        "verification_status": self.verification,
                        "subject": "Review",
                        "body": "please review",
                        "created_at": "2026-05-27T00:00:00Z",
                    }
                ]
            }
        if key == ("chat", "history", "--session-id"):
            return {
                "messages": [
                    {
                        "message_id": "chat-1",
                        "conversation_id": "sess-1",
                        "from_agent": "alice",
                        "from_address": "team.example/alice",
                        "from_stable_id": "did:aw:sender",
                        "verification_status": self.verification,
                        "body": "ping",
                        "timestamp": "2026-05-27T00:00:00Z",
                    }
                ]
            }
        if args[:2] == ("mail", "reply"):
            return {"message_id": "reply-1"}
        if args[:2] == ("mail", "ack"):
            return {"message_id": args[2], "acknowledged_at": "now"}
        if args[:2] == ("chat", "send"):
            return {"message_id": "reply-chat-1", "delivered": True}
        if args[:2] == ("chat", "send-and-leave"):
            return {
                "session_id": "sess-1",
                "events": [{"message_id": "legacy-reply-chat-1"}],
            }
        if args[:2] == ("chat", "read"):
            return {"success": True, "messages_marked": 1}
        return {}

    async def handle_message(self, event):
        self.delivered.append(event)


class AwebAdapterTests(HermesTestCase):
    async def test_mail_event_fetches_body_and_records_reply_route(self):
        adapter = FakeAwebAdapter()
        await adapter._dispatch_mail_event(
            {
                "type": "actionable_mail",
                "message_id": "mail-1",
                "conversation_id": "conv-1",
                "from_address": "team.example/alice",
                "from_stable_id": "did:aw:sender",
                "verification_status": "verified",
            }
        )

        for _ in range(50):
            if adapter.delivered:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(len(adapter.delivered), 1)
        event = adapter.delivered[0]
        self.assertEqual(event.source.chat_id, "mail:conv-1")
        self.assertEqual(event.source.user_id, "did:aw:sender")
        self.assertIn("Subject: Review", event.text)
        self.assertIn("please review", event.text)
        self.assertEqual(adapter._route_for_event(event).message_id, "mail-1")
        await adapter.disconnect()

    async def test_an_unverified_message_stays_unread_until_it_verifies(self):
        async def settled(condition):
            async with asyncio.timeout(5):
                while not condition():
                    await asyncio.sleep(0.01)

        mail = {
            "type": "actionable_mail",
            "message_id": "mail-1",
            "conversation_id": "conv-1",
        }
        chat = {"type": "actionable_chat", "session_id": "sess-1"}
        for kind, event, dispatch in (
            ("mail", mail, "_dispatch_mail_event"),
            ("chat", chat, "_dispatch_chat_event"),
        ):
            with self.subTest(kind):
                adapter = FakeAwebAdapter()
                adapter.verification = "failed"
                with self.assertLogs(adapter_mod.logger, "WARNING") as logs:
                    await getattr(adapter, dispatch)(event)
                    await settled(lambda: logs.output)
                self.assertIn("its sender is not verified (failed)", logs.output[0])
                self.assertEqual(adapter.delivered, [])
                self.assertFalse(
                    [c for c in adapter.commands if c[1] in ("ack", "read")],
                    "it was marked read",
                )
                adapter.verification = "verified"
                await getattr(adapter, dispatch)(event)
                await settled(lambda: adapter.delivered)
                self.assertEqual(adapter.delivered[0].source.user_id, "did:aw:sender")
                await adapter.disconnect()

    async def test_mail_reply_acks_only_after_send(self):
        adapter = FakeAwebAdapter()
        result = await adapter.send("mail:conv-1", "done", reply_to="mail-1")

        self.assertTrue(result.success, result.error)
        self.assertEqual(adapter.commands[0][:2], ("mail", "reply"))
        self.assertEqual(adapter.commands[1], ("mail", "ack", "mail-1"))

    async def test_chat_reply_marks_read_after_send(self):
        adapter = FakeAwebAdapter()
        result = await adapter.send("chat:sess-1", "pong", reply_to="chat-1")

        self.assertTrue(result.success, result.error)
        send_cmd = adapter.commands[0]
        self.assertEqual(
            send_cmd[:6],
            ("chat", "send", "--session-id", "sess-1", "--plaintext", "--body-file"),
        )
        self.assertNotIn("pong", send_cmd)
        self.assertIn("hermes-aweb-", Path(send_cmd[6]).name, send_cmd)
        self.assertFalse(
            Path(send_cmd[6]).exists(), "temporary chat body file should be removed"
        )
        self.assertEqual(send_cmd[7:], ("--leave",))
        self.assertEqual(
            adapter.commands[1],
            ("chat", "read", "--session-id", "sess-1", "--message-id", "chat-1"),
        )


if __name__ == "__main__":
    unittest.main()
