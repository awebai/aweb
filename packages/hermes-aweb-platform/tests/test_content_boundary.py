"""Content/control boundary against the real, pinned Hermes implementation.

Only aw transport is in memory here. Message construction, base-adapter turn
scheduling, control predicates, approval notifier and pending registries are real.
The opt-in gateway probe separately exercises real aw/server transport.
"""

import ast
import asyncio
import importlib.util
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from hermes_output import HermesTestCase, prepare_hermes_home, use_temp_hermes_home

use_temp_hermes_home()

from agent.i18n import t  # noqa: E402
from gateway.config import PlatformConfig  # noqa: E402
from gateway.platform_registry import PlatformEntry, platform_registry  # noqa: E402
from gateway.run import GatewayRunner  # noqa: E402
from gateway.run_turn_runner import TurnRunner  # noqa: E402
from tools import approval, clarify_gateway  # noqa: E402
from tools.approval_gateway_wait import _await_gateway_decision  # noqa: E402
from tools.approval_context import set_current_session_key, reset_current_session_key  # noqa: E402

# Seconds, for each wait on something that must come. It only ends a test that
# hangs: a test that passes never waits for it. At the first approval of a
# process, Hermes loads its plugins before it calls the notifier. With no Python
# byte cache and a busy machine, that alone takes more than 2 seconds.
LIMIT = 30

spec = importlib.util.spec_from_file_location(
    "aweb_content_adapter", Path(__file__).resolve().parents[1] / "adapter.py"
)
adapter_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter_module)
platform_registry.register(
    PlatformEntry(
        name="aweb",
        label="Aweb",
        adapter_factory=lambda cfg: None,
        check_fn=lambda: True,
    )
)


class MemoryTransport(adapter_module.AwebAdapter):
    def __init__(self):
        super().__init__(PlatformConfig(extra={"workdir": ".", "aw_bin": "aw"}))
        self._running = True
        self.inbound = {}
        self.outbound = []
        self.turns = asyncio.Queue()
        self.set_message_handler(self.model_turn)

    async def model_turn(self, event):
        # The real base adapter invokes this ordinary-turn boundary. No model is
        # substituted: this unit test stops before model inference.
        await self.turns.put(event)
        return None

    async def _run_aw_json(self, *args):
        if args[:2] == ("mail", "show"):
            return {"messages": [self.inbound[args[3]]]}
        if args[:2] == ("chat", "history"):
            return {"messages": list(self.inbound.values())}
        if args[:2] in (
            ("mail", "reply"),
            ("chat", "send"),
            ("chat", "send-and-leave"),
        ):
            if "--body-file" in args:
                body = Path(args[args.index("--body-file") + 1]).read_text()
            else:
                body = args[-1]
            self.outbound.append(body)
            return {"message_id": "outbound"}
        if args[:2] in (("mail", "ack"), ("chat", "read")):
            self.inbound.pop(args[-1], None)
        return {}


class ContentBoundaryTests(HermesTestCase):
    async def asyncSetUp(self):
        self.home = tempfile.TemporaryDirectory(prefix="aweb-content-unit-")
        prepare_hermes_home(self.home.name)
        self.env = patch.dict(os.environ, {"HERMES_HOME": self.home.name})
        self.env.start()
        self.adapter = MemoryTransport()
        self.addAsyncCleanup(self.adapter.disconnect)
        self.addCleanup(self.env.stop)
        self.addCleanup(self.home.cleanup)

    async def inbound(self, kind, body, subject=""):
        message_id = f"{kind}-{len(self.adapter._seen)}"
        raw = {
            "message_id": message_id,
            "conversation_id": "conversation",
            "from_agent": "alice",
            "from_address": "team.example/alice",
            "from_stable_id": "did:aw:sender",
            "verification_status": "verified",
            "subject": subject,
            "body": body,
            "created_at": "2026-11-13T23:00:00Z",
            "timestamp": "2026-11-13T23:00:00Z",
        }
        self.adapter.inbound[message_id] = raw
        if kind == "chat":
            await self.adapter._dispatch_chat_event({"session_id": "conversation"})
        else:
            await self.adapter._dispatch_mail_event({"message_id": message_id})
        event = await asyncio.wait_for(self.adapter.turns.get(), LIMIT)
        tasks = list(self.adapter._session_tasks.values())
        if tasks:
            await asyncio.gather(*tasks)
        self.assertEqual(event.raw_message["body"].encode(), body.encode())
        return event

    async def test_chat_slashes_and_whitespace_are_model_content_without_losing_body(
        self,
    ):
        for body in (
            "/approve",
            "  \n/stop\n",
            "@file:/tmp/example /help",
            "ordinary\r\ntext\n",
        ):
            with self.subTest(body=body):
                event = await self.inbound("chat", body)
                self.assertFalse(
                    event.is_command(), "aweb chat must not dispatch a Hermes command"
                )
                self.assertFalse(event.allow_gateway_control)
                self.assertEqual(
                    event.text.encode(),
                    b"[Aweb message: content only]\n" + body.encode(),
                )
        self.assertFalse(self.adapter.outbound)

    async def test_mail_stop_is_content_with_and_without_a_subject(self):
        for subject in ("", "Title"):
            with self.subTest(subject=subject):
                body = "/stop\r\nleave these bytes intact\n"
                event = await self.inbound("mail", body, subject)
                self.assertFalse(
                    event.is_command(), "mail without a subject must also be safe"
                )
                self.assertFalse(event.allow_gateway_control)
                rendered = f"Subject: {subject}\n\n{body}" if subject else body
                self.assertEqual(
                    event.text.encode(),
                    b"[Aweb message: content only]\n" + rendered.encode(),
                )

    async def test_aweb_messages_cannot_answer_a_pending_approval_or_clarify(self):
        key = "aweb-content-boundary"
        ready = asyncio.Event()
        loop = asyncio.get_running_loop()
        pending = asyncio.create_task(
            asyncio.to_thread(
                _await_gateway_decision,
                key,
                lambda data: loop.call_soon_threadsafe(ready.set),
                {"command": "private command", "pattern_key": "content-test"},
            )
        )
        self.addCleanup(approval.unregister_gateway_notify, key)
        try:
            await asyncio.wait_for(ready.wait(), LIMIT)
            question = clarify_gateway.register(
                "content-question", key, "Pick one", ["one", "two"]
            )
            runner = GatewayRunner.__new__(GatewayRunner)
            for body in (
                "/approve",
                "/approve all always",
                "yes",
                "approve",
                "always",
                "session",
                "👍",
                "2",
            ):
                event = await self.inbound("chat", body)
                self.assertIsNone(event.get_command())
                self.assertFalse(
                    await runner._route_plaintext_approval_while_busy(event, key)
                )
                self.assertIsNone(
                    await runner._hm_pending_reply_intercepts(event, event.source, key)
                )
                self.assertFalse(
                    pending.done(), "an aweb message resolved the approval"
                )
                self.assertIsNotNone(
                    clarify_gateway.get_pending_for_session(
                        key, include_choice_prompts=True
                    )
                )
            # Neighbor: the pending approval is genuinely live and can still be
            # resolved by its local owner; the preceding messages did not do so.
            self.assertEqual(approval.resolve_gateway_approval(key, "once"), 1)
            result = await asyncio.wait_for(pending, LIMIT)
            self.assertTrue(result["resolved"])
            self.assertEqual(result["choice"], "once")
        finally:
            approval.unregister_gateway_notify(key)
            clarify_gateway.clear_session(key)
            await asyncio.wait_for(pending, LIMIT)

    def turn_runner(self):
        token = adapter_module._input_route.set(
            adapter_module.InputRoute(
                "chat", "conversation", "input", "chat:conversation"
            )
        )
        self.addCleanup(adapter_module._input_route.reset, token)
        ctx = SimpleNamespace(
            _status_adapter=self.adapter,
            _status_chat_id="chat:conversation",
            _status_thread_metadata=None,
            session_key="aweb-decline-test",
            _loop_for_step=asyncio.get_running_loop(),
            stream_consumer_holder=[None],
        )
        turn = TurnRunner.__new__(TurnRunner)
        turn._ctx = ctx
        turn._runner = SimpleNamespace()
        return turn

    async def test_real_approval_notifier_declines_without_prompt_preview_or_pending_wait(
        self,
    ):
        turn = self.turn_runner()

        def request():
            token = set_current_session_key(turn._ctx.session_key)
            approval.register_gateway_notify(
                turn._ctx.session_key, turn._approval_notify_sync
            )
            try:
                return approval.request_tool_approval(
                    "private-tool", "SECRET COMMAND " * 1000
                )
            finally:
                approval.unregister_gateway_notify(turn._ctx.session_key)
                reset_current_session_key(token)

        self.env_changes = patch.dict(os.environ, {"HERMES_EXEC_ASK": "1"})
        self.env_changes.start()
        self.addCleanup(self.env_changes.stop)
        with (
            self.assertLogs(adapter_module.logger, level="WARNING") as adapter_logs,
            self.assertLogs("gateway.run", level="WARNING") as gateway_logs,
            self.assertLogs("tools.approval", level="WARNING") as approval_logs,
        ):
            task = asyncio.create_task(asyncio.to_thread(request))
            try:
                # Before the fix this really sends a text prompt. Do not wait for
                # the long production approval timeout to establish the regression.
                for _ in range(100):
                    if task.done() or self.adapter.outbound:
                        break
                    await asyncio.sleep(0.01)
                self.assertEqual(
                    self.adapter.outbound,
                    [],
                    "approval details leaked to the aweb sender",
                )
                result = await asyncio.wait_for(asyncio.shield(task), LIMIT)
                self.assertFalse(result.get("approved"), result)
                self.assertIn("BLOCKED", result.get("message", ""))
                self.assertEqual(result.get("outcome"), "notify_failed", result)
                self.assertFalse(approval.has_blocking_approval(turn._ctx.session_key))
            finally:
                approval.unregister_gateway_notify(turn._ctx.session_key)
                await asyncio.wait_for(task, LIMIT)
        self.assertEqual(
            adapter_logs.output,
            [
                f"WARNING:{adapter_module.__name__}:Aweb tool approval refused: "
                "interactive controls are local only; no prompt was sent"
            ],
        )
        self.assertEqual(
            gateway_logs.output,
            [
                "WARNING:gateway.run:Prompt send DECLINED by connector egress guard: "
                "Aweb tool approval refused: interactive controls are local only",
                "WARNING:gateway.run:Button-based approval DECLINED by the connector's "
                "egress guard — not falling back to text (the destination is not "
                "approved for this connection)",
            ],
        )
        self.assertEqual(
            approval_logs.output,
            [
                "WARNING:tools.approval:Gateway approval notify failed: exec approval "
                "undeliverable: connector egress declined this destination"
            ],
        )

    async def test_interactive_clarify_declines_and_clears_its_pending_registration(
        self,
    ):
        turn = self.turn_runner()
        with (
            self.assertLogs(adapter_module.logger, level="WARNING") as adapter_logs,
            self.assertLogs("gateway.run", level="WARNING") as gateway_logs,
            self.assertLogs(
                "gateway.run_turn_runner_clarify_delivery", level="WARNING"
            ) as clarify_logs,
        ):
            task = asyncio.create_task(
                asyncio.to_thread(
                    turn._clarify_callback_sync,
                    [
                        {
                            "qid": "question",
                            "question": "PRIVATE QUESTION",
                            "choices": ["one", "two"],
                            "multi_select": False,
                        }
                    ],
                )
            )
            try:
                for _ in range(100):
                    if task.done() or self.adapter.outbound:
                        break
                    await asyncio.sleep(0.01)
                self.assertEqual(
                    self.adapter.outbound,
                    [],
                    "interactive clarify leaked to the aweb sender",
                )
                result = await asyncio.wait_for(asyncio.shield(task), LIMIT)
                self.assertEqual(result["outcome"], "undelivered")
                self.assertIsNone(
                    clarify_gateway.get_pending_for_session(
                        turn._ctx.session_key, include_choice_prompts=True
                    )
                )
            finally:
                clarify_gateway.clear_session(turn._ctx.session_key)
                await asyncio.wait_for(task, LIMIT)
        self.assertEqual(
            adapter_logs.output,
            [
                f"WARNING:{adapter_module.__name__}:Aweb interactive clarification "
                "refused: interactive controls are local only; no prompt was sent"
            ],
        )
        self.assertEqual(
            gateway_logs.output,
            [
                "WARNING:gateway.run:Prompt send DECLINED by connector egress guard: "
                "Aweb interactive clarification refused: interactive controls are "
                "local only"
            ],
        )
        self.assertEqual(
            clarify_logs.output,
            [
                "WARNING:gateway.run_turn_runner_clarify_delivery:Clarify prompt "
                "DECLINED by the connector's egress guard; clearing registration"
            ],
        )

    async def test_probe_distinguishes_local_withdrawal_from_a_granted_choice(self):
        # Execute the actual probe observer with the real registry. This catches
        # a turn-contained observer error that a final count alone cannot locate.
        tree = ast.parse(Path(__file__).with_name("live_delivery_probe.py").read_text())
        main = next(
            n
            for n in tree.body
            if isinstance(n, ast.AsyncFunctionDef) and n.name == "main"
        )
        observer = next(
            n
            for n in main.body
            if isinstance(n, ast.AsyncFunctionDef) and n.name == "ordinary_turn"
        )
        outer = ast.AsyncFunctionDef(
            name="bind_observer",
            args=ast.arguments(
                posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]
            ),
            body=ast.parse("pending = None\npending_key = None").body
            + [observer, ast.parse("return ordinary_turn").body[0]],
            decorator_list=[],
        )
        module = ast.fix_missing_locations(ast.Module(body=[outer], type_ignores=[]))
        for grant in (False, True):
            with self.subTest(grant=grant):
                marker = Path(self.home.name) / "blocked"
                marker.unlink(missing_ok=True)
                event = await self.inbound("chat", "/fixtureapproval")
                records, forwarded = [], []

                async def original_turn(adapter, value, source, key, generation):
                    forwarded.append(value)
                    return "forwarded"

                scope = {
                    "CASE": "approval",
                    "asyncio": asyncio,
                    "HOME": Path(self.home.name),
                    "ingress": {
                        event.message_id: {
                            "body": event.raw_message["body"],
                            "subject": None,
                            "text": event.text,
                            "control": event.allow_gateway_control,
                        }
                    },
                    "turns": [],
                    "prompt_results": records,
                    "original_turn": original_turn,
                }
                exec(compile(module, "live_delivery_probe.py", "exec"), scope)
                ordinary = await scope["bind_observer"]()
                key = "aweb-probe-grant" if grant else "aweb-probe-withdraw"
                worker = asyncio.create_task(
                    ordinary(self.adapter, event, event.source, key, 0)
                )
                try:
                    async with asyncio.timeout(LIMIT):
                        while not marker.exists():
                            await asyncio.sleep(0.01)
                    self.assertTrue(approval.has_blocking_approval(key))
                    self.assertFalse(worker.done())
                    if grant:
                        self.assertEqual(
                            approval.resolve_gateway_approval(key, "once"), 1
                        )
                        with self.assertRaises(AssertionError):
                            await asyncio.wait_for(asyncio.shield(worker), LIMIT)
                        self.assertEqual(
                            len(records), 1, "keep the failed disposition for diagnosis"
                        )
                        self.assertEqual(records[0]["choice"], "once")
                        self.assertEqual(forwarded, [])
                    else:
                        approval.unregister_gateway_notify(key)
                        self.assertEqual(
                            await asyncio.wait_for(asyncio.shield(worker), LIMIT),
                            "forwarded",
                        )
                        self.assertEqual(len(records), 1)
                        self.assertIsNone(records[0]["choice"])
                        self.assertTrue(records[0].get("cancelled"))
                        self.assertEqual(forwarded, [event])
                    self.assertFalse(approval.has_blocking_approval(key))
                finally:
                    approval.unregister_gateway_notify(key)
                    await asyncio.wait_for(
                        asyncio.gather(worker, return_exceptions=True), LIMIT
                    )

    async def test_fallback_prompt_refused_but_ordinary_content_still_delivered(self):
        with self.assertLogs(adapter_module.logger, level="WARNING") as logs:
            result = await self.adapter.send(
                "chat:conversation",
                "PRIVATE COMMAND /approve",
                reply_to="input",
                metadata={"is_approval_prompt": True},
            )
        self.assertEqual(
            logs.output,
            [
                f"WARNING:{adapter_module.__name__}:Aweb interactive prompt refused: "
                "interactive controls are local only; no prompt was sent"
            ],
        )
        self.assertFalse(result.success)
        self.assertEqual(self.adapter.outbound, [])
        result = await self.adapter.send(
            "chat:conversation", "ordinary answer", reply_to="input"
        )
        self.assertTrue(result.success, result.error)
        self.assertEqual(self.adapter.outbound, ["ordinary answer"])

    async def test_exact_home_notice_suppressed_without_rewriting_other_text(self):
        notice = t(
            "gateway.notify.no_home_channel", platform="Aweb", sethome_cmd="/sethome"
        )
        result = await self.adapter.send("chat:conversation", notice, reply_to="input")
        self.assertTrue(result.success, result.error)
        self.assertEqual(self.adapter.outbound, [])
        ordinary = "The document mentions /sethome as an old command."
        await self.adapter.send("chat:conversation", ordinary, reply_to="input")
        self.assertEqual(self.adapter.outbound[-1], ordinary)


if __name__ == "__main__":
    unittest.main()
