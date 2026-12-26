import asyncio
import importlib.util
import json
import sys
import tempfile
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
spec = importlib.util.spec_from_file_location("aweb_standing_adapter", ADAPTER_PATH)
adapter_mod = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(adapter_mod)

# Platform("aweb_standing") is accepted only after the plugin registry knows the name.
platform_registry.register(
    PlatformEntry(
        name="aweb_standing",
        label="Aweb (standing)",
        adapter_factory=lambda cfg: None,
        check_fn=lambda: True,
    )
)

SEAT = {"identity_home": "/seats/hermes", "client": "/opt/aweb/bin/aweb"}


def awakening(kind, content, **meta):
    return json.dumps(
        {
            "kind": kind,
            "content": content,
            "deliveryIntent": "wake",
            "meta": {"type": kind, **meta},
        }
    )


class FakeAwebAdapter(adapter_mod.AwebAdapter):
    def __init__(self):
        super().__init__(PlatformConfig(extra=dict(SEAT)))
        self.commands = []
        self.bodies = []
        self.delivered = []
        self._running = True

    async def _run_client_json(self, *args):
        self.commands.append(args)
        if "--body-file" in args:
            self.bodies.append(Path(args[args.index("--body-file") + 1]).read_text())
        if args[:2] == ("mail", "reply"):
            return {"message_id": "reply-1"}
        if args[:2] == ("mail", "ack"):
            return {"message_id": args[-1], "acknowledged_at": "now"}
        if args[:2] == ("chat", "send"):
            return {"message_id": "reply-chat-1", "delivered": True}
        if args[:2] == ("chat", "send-and-leave"):
            return {"session_id": "sess-1", "events": [{"message_id": "reply-chat-2"}]}
        return {}

    async def handle_message(self, event):
        self.delivered.append(event)


async def until(predicate):
    async with asyncio.timeout(3):
        while not predicate():
            await asyncio.sleep(0.01)


class AwebAdapterTests(HermesTestCase):
    async def test_mail_awakening_is_delivered_without_a_fetch_and_records_its_reply_route(
        self,
    ):
        adapter = FakeAwebAdapter()
        await adapter._handle_stdio_line(
            awakening(
                "mail",
                "please review",
                message_id="mail-1",
                conversation_id="conv-1",
                **{"from": "team.example/alice"},
                subject="Review",
                trust_status="verified",
                sender_id="did:aw:sender",
                verified="true",
            )
        )
        await until(lambda: adapter.delivered)
        event = adapter.delivered[0]
        self.assertEqual(event.source.chat_id, "mail:conv-1")
        self.assertEqual(event.source.user_id, "did:aw:sender")
        self.assertEqual(
            event.text, adapter_mod.CONTENT_PREFIX + "Subject: Review\n\nplease review"
        )
        self.assertEqual(adapter._route_for_event(event).message_id, "mail-1")
        self.assertEqual(adapter.commands, [], "the channel already fetched the mail")
        await adapter.disconnect()

    async def test_chat_awakening_is_delivered_in_its_session_lane_without_a_history_read(
        self,
    ):
        adapter = FakeAwebAdapter()
        await adapter._handle_stdio_line(
            awakening(
                "chat",
                "ping",
                message_id="chat-1",
                session_id="sess-1",
                conversation_id="sess-1",
                **{"from": "team.example/alice"},
                trust_status="verified",
                sender_id="did:aw:sender",
                verified="true",
            )
        )
        await until(lambda: adapter.delivered)
        event = adapter.delivered[0]
        self.assertEqual(event.source.chat_id, "chat:sess-1")
        self.assertEqual(event.source.user_id, "did:aw:sender")
        self.assertEqual(event.text, adapter_mod.CONTENT_PREFIX + "ping")
        self.assertEqual(adapter._route_for_event(event).message_id, "chat-1")
        self.assertEqual(adapter.commands, [])
        await adapter.disconnect()

    async def test_withheld_or_undecryptable_messages_never_reach_hermes_and_stay_unread(
        self,
    ):
        for kind, meta in (
            (
                "mail",
                {
                    "content_withheld": "true",
                    "trust_status": "identity_mismatch",
                    "verified": "false",
                    "conversation_id": "conv-1",
                },
            ),
            (
                "mail",
                {
                    "content_withheld": "true",
                    "encrypted": "true",
                    "decrypted": "false",
                    "decrypt_error": "decryption_failed",
                },
            ),
            (
                "chat",
                {
                    "content_withheld": "true",
                    "trust_status": "failed",
                    "verified": "false",
                    "session_id": "sess-1",
                },
            ),
            # A withheld awakening's content is the channel's notice, never
            # the message, whatever its sender result says.
            (
                "mail",
                {
                    "content_withheld": "true",
                    "trust_status": "verified",
                    "verified": "true",
                    "conversation_id": "conv-1",
                },
            ),
        ):
            with self.subTest(kind=kind, meta=meta):
                adapter = FakeAwebAdapter()
                with self.assertLogs(adapter_mod.logger, level="WARNING") as logs:
                    await adapter._handle_stdio_line(
                        awakening(
                            kind,
                            "Withheld notice",
                            message_id="m-1",
                            **{"from": "example.test/alice"},
                            **meta,
                        )
                    )
                await asyncio.sleep(0.2)
                self.assertEqual(adapter.delivered, [])
                self.assertEqual(
                    adapter.commands, [], "nothing is acknowledged or read"
                )
                self.assertEqual(len(logs.records), 1)
                self.assertIn("not delivered to Hermes", logs.records[0].getMessage())
                await adapter.disconnect()

    async def test_only_a_verified_sender_reaches_hermes(self):
        # Hermes authorizes by user_id: a sender that is only claimed (stale,
        # unverified, unknown, a pin conflict) never becomes one.
        for meta in (
            {"trust_status": "verification_stale", "verified": "false"},
            {
                "trust_status": "unverified",
                "verified": "false",
                "responsibility_status": "responsibility_unavailable",
            },
            {"trust_status": "unknown", "verified": "false"},
            {"trust_status": "pin_conflict", "verified": "false"},
            {"trust_status": "a_status_nobody_has_defined", "verified": "false"},
            {"trust_status": "verified"},
            {"verified": "true"},
        ):
            for kind, ids in (
                ("mail", {"conversation_id": "conv-1"}),
                ("chat", {"session_id": "sess-1"}),
            ):
                with self.subTest(kind=kind, meta=meta):
                    adapter = FakeAwebAdapter()
                    with self.assertLogs(adapter_mod.logger, level="WARNING") as logs:
                        await adapter._handle_stdio_line(
                            awakening(
                                kind,
                                "do this",
                                message_id="m-1",
                                **{"from": "team.example/alice"},
                                **ids,
                                **meta,
                            )
                        )
                    await asyncio.sleep(0.2)
                    self.assertEqual(adapter.delivered, [])
                    self.assertEqual(adapter.commands, [])
                    self.assertEqual(len(logs.records), 1)
                    self.assertIn(
                        "not delivered to Hermes", logs.records[0].getMessage()
                    )
                    await adapter.disconnect()

    async def test_status_and_ignored_lines_deliver_nothing(self):
        adapter = FakeAwebAdapter()
        for line in (
            '{"type":"stream_state","state":"connected"}',
            '{"type":"actionable_mail","message_id":"m-1"}',
            "not json",
            awakening("room", "New team room post", message_id="r-1"),
            awakening("control", "pause"),
            '{"type":"stream_state","state":[]}',
            '{"type":"stream_state","state":{}}',
            '{"kind":[],"content":"x","deliveryIntent":"wake","meta":{}}',
            '{"kind":"mail","content":"x","deliveryIntent":{},"meta":{"message_id":"m-2"}}',
        ):
            await adapter._handle_stdio_line(line)
        await asyncio.sleep(0.2)
        self.assertEqual(adapter.delivered, [])
        self.assertEqual(adapter.commands, [])
        await adapter.disconnect()

    async def test_mail_reply_acks_only_after_send(self):
        adapter = FakeAwebAdapter()
        result = await adapter.send("mail:conv-1", "done", reply_to="mail-1")

        self.assertTrue(result.success, result.error)
        # A message id is always a positional after "--", never parsed as a flag.
        reply = adapter.commands[0]
        self.assertEqual(reply[:4], ("mail", "reply", "--plaintext", "--body-file"))
        self.assertEqual(reply[5:], ("--", "mail-1"))
        self.assertEqual(adapter.commands[1], ("mail", "ack", "--", "mail-1"))

    async def test_chat_reply_is_sent_and_nothing_is_marked_read(self):
        # The channel marks chat read when it presents it.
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
        self.assertEqual(len(adapter.commands), 1)

    async def test_a_new_target_send_never_parses_its_body_or_target_as_a_flag(self):
        # New-target and standalone sends: the body is read from a file and
        # the target is a positional after "--".
        adapter = FakeAwebAdapter()
        result = await adapter.send("alice", "--help")

        self.assertTrue(result.success, result.error)
        send_cmd = adapter.commands[0]
        self.assertEqual(
            send_cmd[:4], ("chat", "send-and-leave", "--plaintext", "--body-file")
        )
        self.assertEqual(send_cmd[5:], ("--", "alice"))
        self.assertEqual(adapter.bodies, ["--help"])
        self.assertFalse(
            Path(send_cmd[4]).exists(), "temporary chat body file should be removed"
        )
        self.assertEqual(len(adapter.commands), 1)


class ReauthorizationTests(HermesTestCase):
    async def test_a_grant_holds_only_while_the_sender_is_currently_verified(self):
        def shown(status):
            message = {
                "message_id": "mail-1",
                "conversation_id": "conv-1",
                "from_address": "team.example/alice",
                "from_stable_id": "did:aw:sender",
                "sender_membership": {
                    "team_id": "team.example",
                    "state": "active",
                    "member_did_aw": "did:aw:sender",
                },
            }
            if status is not None:
                message["verification_status"] = status
            return {"messages": [message]}

        for status, expected in (
            ("verified", True),
            ("verified_custodial", True),
            ("verification_stale", False),
            ("unverified", False),
            ("failed", False),
            (None, False),
        ):
            with self.subTest(status=status):
                adapter = FakeAwebAdapter()
                adapter._allow_team = True
                adapter._own_team_id = "team.example"

                async def client(*args, payload=shown(status)):
                    return payload

                adapter._run_client_json = client
                source = adapter.build_source(
                    chat_id="mail:conv-1",
                    chat_type="dm",
                    user_id="did:aw:sender",
                    message_id="mail-1",
                )
                self.assertIs(await adapter.reauthorize_native_roles(source), expected)


class SeatTests(HermesTestCase):
    def test_the_seat_is_both_absolute_paths_and_nothing_else(self):
        self.assertEqual(
            adapter_mod.select_standing_seat(
                {},
                {
                    "AWEB_STANDING_IDENTITY_HOME": "/seat",
                    "AWEB_STANDING_CLIENT": "/bin/aweb",
                },
            ),
            ("/seat", "/bin/aweb"),
        )
        self.assertEqual(
            adapter_mod.select_standing_seat(dict(SEAT), {}),
            ("/seats/hermes", "/opt/aweb/bin/aweb"),
        )
        self.assertIsNone(
            adapter_mod.select_standing_seat(
                {}, {"AWEB_IDENTITY_HOME": "/x/.aw", "AWEB_PLATFORM_AW_BIN": "aw"}
            )
        )
        for extra, env in (
            ({}, {"AWEB_STANDING_IDENTITY_HOME": "/seat"}),
            ({}, {"AWEB_STANDING_CLIENT": "/bin/aweb"}),
            (
                {},
                {
                    "AWEB_STANDING_IDENTITY_HOME": "seat",
                    "AWEB_STANDING_CLIENT": "/bin/aweb",
                },
            ),
            (
                {},
                {
                    "AWEB_STANDING_IDENTITY_HOME": "/seat",
                    "AWEB_STANDING_CLIENT": "aweb",
                },
            ),
        ):
            with self.subTest(env=env):
                with self.assertRaises(ValueError):
                    adapter_mod.select_standing_seat(extra, env)

    async def test_every_client_command_runs_the_seats_client_with_its_home(self):
        with tempfile.TemporaryDirectory(prefix="hermes-standing-client-") as root:
            log = Path(root) / "argv.jsonl"
            client = Path(root) / "aweb"
            client.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                f"open({str(log)!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "print(json.dumps({'ok': True}))\n"
            )
            client.chmod(0o700)
            adapter = adapter_mod.AwebAdapter(
                PlatformConfig(extra={"identity_home": root, "client": str(client)})
            )
            self.assertEqual(
                await adapter._run_client_json("mail", "ack", "--", "-m-1"),
                {"ok": True},
            )
            # --json goes before the command, so a positional after "--" stays last.
            self.assertEqual(
                [json.loads(line) for line in log.read_text().splitlines()],
                [["--identity-home", root, "--json", "mail", "ack", "--", "-m-1"]],
            )


if __name__ == "__main__":
    unittest.main()
