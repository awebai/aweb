"""Real Hermes, standing client and server probes for content-only delivery,
sender trust and prompt refusal, run in the user-paths stack's client
container against the actors scripts/e2e/user_paths_hermes_world.py made.

Observers delay the real ordinary-turn entry or completed client operations,
and always forward to the original implementation. Prompt probes call the
actual Hermes notifier/registry on that turn; no tool executes and no model is
replaced. Missing-provider replies are expected without model credentials:
they are Hermes's own response. Outcomes are read back from the stack's store
with user_paths_aweb.server_row.
"""

import asyncio
import json
import logging
import os
from pathlib import Path
import sys
import tempfile
import time

CASE = sys.argv[1]
SOURCE = Path(os.environ["HERMES_AGENT_SOURCE"]).resolve()
WORLD_FILE = Path(os.environ["HERMES_LIVE_WORLD"]).resolve()
WORLD = json.loads(WORLD_FILE.read_text())
CLIENT = WORLD["client"]
RECEIVER = WORLD["hermes"]
SENDER = WORLD["alice"]
PLUGIN = Path(
    os.environ.get("HERMES_LIVE_PLUGIN_SOURCE", Path(__file__).resolve().parents[1])
).resolve()
# The disposable stack's own registry; never a shared or hosted one.
assert WORLD["env"]["AWID_REGISTRY_URL"] == "http://awid:8010", WORLD["env"]
sys.path.insert(0, str(SOURCE))
# The lane's own store read-back (user_paths_aweb.server_row); it reads AWEB_BIN.
sys.path.insert(1, str(WORLD_FILE.parent))
import user_paths_aweb as lane  # noqa: E402

TEMP = tempfile.TemporaryDirectory(prefix="hermes-delivery-")
HOME = Path(TEMP.name)
ENV = {
    k: v
    for k, v in os.environ.items()
    if not k.startswith(("AWEB_", "AWID_", "HERMES_"))
    and not k.endswith(("API_KEY", "TOKEN"))
}
# Every actor's client on this stack carries the stack's settings
# (user_paths_aweb.global_member), the receiver's own included.
ENV.update(WORLD["env"])
os.environ.clear()
os.environ.update(
    ENV,
    HERMES_HOME=str(HOME),
    HERMES_SKIP_UPDATE_CHECK="1",
    AWEB_STANDING_PLATFORM_ENABLED="true",
    AWEB_STANDING_IDENTITY_HOME=RECEIVER["home"],
    AWEB_STANDING_CLIENT=CLIENT,
    AWEB_STANDING_ALLOWED_USERS=SENDER["did"],
    AWEB_STANDING_ALLOW_ALL_USERS="false",
)
# As `hermes plugins install` lays an installed plugin out.
(HOME / "plugins").mkdir(parents=True)
(HOME / "plugins/aweb-platform-standing").symlink_to(PLUGIN)
(HOME / "config.yaml").write_text(
    "_config_version: 12\nplugins:\n  enabled: [aweb-platform-standing]\ngateway:\n  unauthorized_dm_behavior: ignore\n  platforms:\n    aweb_standing:\n      enabled: true\n      gateway_restart_notification: false\n"
)
if CASE == "team":
    os.environ.update(
        AWEB_STANDING_ALLOW_TEAM="true",
        AWEB_STANDING_ALLOWED_USERS="",
        AWEB_STANDING_ALLOW_ALL_USERS="false",
        GATEWAY_ALLOW_ALL_USERS="false",
        GATEWAY_ALLOWED_USERS="",
    )
if CASE != "home_notice":
    os.environ["AWEB_STANDING_HOME_CHANNEL"] = "alice"
logging.basicConfig(level=logging.INFO)
from hermes_cli.plugins import discover_plugins

discover_plugins()
from gateway.run import GatewayRunner
from gateway.config import Platform
from gateway.platform_registry import platform_registry


class Refused(RuntimeError):
    """A command that failed. With --json the client's refusal is on stdout."""

    def __init__(self, argv, out, err):
        super().__init__(f"{argv[:3]}: {err}{out}")
        self.out = out


async def command(argv, *, cwd=None, env=None):
    proc = await asyncio.create_subprocess_exec(
        *argv,
        cwd=cwd,
        env=ENV if env is None else env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await asyncio.wait_for(proc.communicate(), 12)
    if proc.returncode:
        raise Refused(argv, out.decode(), err.decode())
    return out.decode()


async def client(actor, *args):
    return json.loads(
        await command([CLIENT, "--identity-home", actor["home"], "--json", *args])
    )


async def row(query, *args):
    """One row of the stack's store, read independently of every client."""
    return await asyncio.to_thread(lane.server_row, query, *args)


async def until(predicate, description, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if hasattr(value, "__await__"):
            value = await value
        if value:
            return value
        await asyncio.sleep(0.04)
    raise AssertionError(description)


async def send(text, session=None, sender=SENDER, to="hermes"):
    path = HOME / "body"
    path.write_text(text)
    if session:
        return await client(
            sender,
            "chat",
            "send",
            "--session-id",
            session,
            "--plaintext",
            "--leave",
            "--body-file",
            str(path),
        )
    return await client(
        sender,
        "chat",
        "send-and-leave",
        "--plaintext",
        "--start-conversation",
        "--body-file",
        str(path),
        "--",
        to,
    )


async def mail(text, conversation=None, sender=SENDER, to=None):
    path = HOME / "body"
    path.write_text(text)
    args = ["mail", "send", "--plaintext", "--body-file", str(path)]
    if conversation:
        args += ["--conversation-id", conversation]
    elif to:
        args += ["--to-address", to, "--subject", "Live delivery probe"]
    else:
        args += ["--to", "hermes", "--subject", "Live delivery probe"]
    return await client(sender, *args)


async def history(session):
    return (await client(SENDER, "chat", "history", "--session-id", session))[
        "messages"
    ]


async def mail_row(message_id):
    return await row(
        "SELECT message_id, conversation_id, from_alias, read_at, created_at"
        " FROM aweb.messages WHERE message_id = $1::uuid",
        message_id,
    )


async def chat_read_count(message_ids):
    found = await row(
        "SELECT count(DISTINCT message_id) AS n FROM aweb.chat_message_reads"
        " WHERE message_id = ANY(string_to_array($1, ',')::uuid[])",
        ",".join(message_ids),
    )
    return found["n"]


PLATFORM = "aweb_standing"
# The statuses the adapter delivers to Hermes (adapter.VERIFIED_STATUSES).
VERIFIED = {"verified", "verified_legacy", "verified_custodial"}
OUTAGE_FILE = WORLD_FILE.with_name("hermes-outage.json")
# Written by the outage case once it has seen what a gateway does without the
# registry: the run owner then gives the registry back.
OUTAGE_SEEN = WORLD_FILE.with_name("hermes-outage-seen")


async def queue_for_outage():
    """Two mails that the server accepts while the registry is available and no
    gateway runs: one of the sender Hermes lists, one of a member it doesn't.
    The receiver's own read, which the outage case sees refused, succeeds here;
    the run owner then takes the registry away."""
    queued = {}
    for name, sender in (("listed", SENDER), ("unlisted", WORLD["addressless"])):
        sent = await mail(f"waiting through the outage: {name}", sender=sender)
        stored = await mail_row(sent["message_id"])
        assert stored is not None and stored["read_at"] is None, stored
        queued[name] = {k: sent[k] for k in ("message_id", "conversation_id")}
    await receiver_reads()
    OUTAGE_FILE.write_text(json.dumps(queued))
    print(json.dumps({"case": CASE, "queued": queued}))


async def receiver_reads():
    return await client(RECEIVER, "mail", "inbox", "--count-only")


# What the server answers with 503 when it can't check who asks: the key's
# binding (service_errors.IdentityBindingCode), or the ID's current status,
# too old or not to be had (docs/id-certificates.md). Which one is met first
# depends on what the server read last.
UNCHECKABLE = {"identity_binding_unavailable", "status_expired", "evidence_unavailable"}


async def refused_without_the_registry():
    """The refusal of the receiver's own read once the server can't check it,
    or None while it goes on with what it read before, for up to 60 seconds.
    Any other failure is raised as it is."""
    try:
        await receiver_reads()
    except Refused as refused:
        error = json.loads(refused.out)["error"]
        if error.get("http_status") == 503 and error.get("detail") in UNCHECKABLE:
            return error
        raise
    return None


async def observe_connect(original, adapter, measurements, *, is_reconnect=False):
    """Time the actual adapter call, preserving its arguments/result/cancellation."""
    started = time.monotonic()
    sample = {"is_reconnect": is_reconnect, "completed": False}
    try:
        result = await original(adapter, is_reconnect=is_reconnect)
        sample.update(completed=True, returned=result)
        return result
    finally:
        sample["adapter_connect_seconds"] = time.monotonic() - started
        sample["degraded_after"] = adapter.send_path_degraded
        measurements.append(sample)


async def prepare_team_senders():
    """The world's other-team actors, each a global identity in a team of its
    own: other, and contact, which hermes adds as a contact. hermes opens its
    inbound mode so the real server delivers each of them; otherwise a server
    refusal would say nothing about the plugin's strict intake policy."""
    actors = {name: WORLD[name] for name in ("other", "contact")}
    scope = ["--team", RECEIVER["team_id"]]

    async def listed():
        contacts = await client(RECEIVER, *scope, "contacts", "list")
        return any(
            c.get("contact_address") == actors["contact"]["address"]
            for c in contacts["contacts"]
        )

    # An earlier case on the same world may have added it already.
    if not await listed():
        await client(RECEIVER, *scope, "contacts", "add", actors["contact"]["address"])
    assert await listed()
    opened = await client(RECEIVER, *scope, "inbound-mode", "open")
    assert opened["inbound_mode"] == "open", opened
    return actors


async def main():
    upstream = (await command(["git", "rev-parse", "HEAD"], cwd=SOURCE)).strip()
    await command(["git", "diff", "--exit-code"], cwd=SOURCE)
    print(json.dumps({"upstream_hermes": upstream, "plugin": str(PLUGIN)}), flush=True)
    if CASE == "outage_send":
        await queue_for_outage()
        return
    if CASE == "outage":
        refusal = await until(
            refused_without_the_registry,
            "the server went on without the registry",
            90,
        )
    team_senders = (
        await prepare_team_senders() if CASE in {"team", "unauthorized"} else {}
    )
    runner = GatewayRunner()
    # Obtain the actual installed plugin class. Probes wrap the real I/O, never
    # fabricate its return values or bypass the gateway handler.
    adapter = platform_registry.create_adapter(
        PLATFORM, runner.config.platforms[Platform(PLATFORM)]
    )
    cls = type(adapter)
    parse_line = sys.modules[cls.__module__].parse_stdio_line
    original_connect = cls.connect
    original_io = cls._run_client_json
    original_line = cls._handle_stdio_line
    original_turn = GatewayRunner._handle_message_with_agent
    original_handle = cls.handle_message
    original_send = cls.send
    original_authorized = GatewayRunner._is_user_authorized_for_source
    release = asyncio.Event()
    connected = asyncio.Event()
    fault = asyncio.Event()
    target = None
    failing = CASE == "mail_failed"
    replies = []
    chat_replies = []
    failures = []
    calls = []
    lines = []
    connections = 0
    turns = []
    ingress = {}
    prompt_results = []
    pending = None
    pending_key = None
    connect_measurements = []
    client_sends = []
    home_notice_results = []
    home_logs = []
    authorizations = []

    class HomeHintLog(logging.Handler):
        def emit(self, record):
            if "AWEB_STANDING_HOME_CHANNEL" in record.getMessage():
                home_logs.append(
                    {"level": record.levelname, "text": record.getMessage()}
                )

    home_log = HomeHintLog()
    plugin_logger = logging.getLogger(cls.__module__)
    if CASE == "home_notice":
        plugin_logger.addHandler(home_log)

    def body_of(args):
        return Path(args[args.index("--body-file") + 1]).read_text()

    async def observe_send(self, chat_id, content, reply_to=None, metadata=None):
        result = await original_send(
            self, chat_id, content, reply_to=reply_to, metadata=metadata
        )
        if CASE == "home_notice":
            from agent.i18n import t

            if content == t(
                "gateway.notify.no_home_channel",
                platform=PLATFORM.title(),
                sethome_cmd="/sethome",
            ):
                home_notice_results.append(
                    {"chat_id": chat_id, "success": result.success}
                )
        return result

    async def connect(self, *, is_reconnect=False):
        return await observe_connect(
            original_connect, self, connect_measurements, is_reconnect=is_reconnect
        )

    def runtime_state():
        status = HOME / "gateway_state.json"
        if not status.exists():
            return None
        return (
            json.loads(status.read_text())
            .get("platforms", {})
            .get(PLATFORM, {})
            .get("state")
        )

    async def io(self, *args):
        calls.append(list(args))
        if (
            failing
            and args[:2] == ("mail", "reply")
            and ingress.get(args[-1], {}).get("body") == "failed handling"
        ):
            failures.append(args[-1])
            fault.set()
            # Injected: the reply command is not run, so nothing is persisted
            # and handling fails as an unreachable client would make it fail.
            raise ConnectionError("acceptance probe: reply command not run")
        result = await original_io(self, *args)
        if CASE == "home_notice" and args[:2] in (
            ("mail", "reply"),
            ("chat", "send"),
            ("chat", "send-and-leave"),
        ):
            client_sends.append(
                {"message_id": result.get("message_id"), "body": body_of(args)}
            )
        if args[:2] == ("mail", "reply"):
            replies.append(
                {
                    "input": args[-1],
                    "message_id": result.get("message_id"),
                    "body": body_of(args),
                }
            )
        if args[:2] == ("chat", "send") and "--session-id" in args:
            chat_replies.append(
                {
                    "session_id": args[args.index("--session-id") + 1],
                    "message_id": result.get("message_id"),
                }
            )
        return result

    async def line(self, text):
        nonlocal connections
        kind, value = parse_line(text)
        if kind == "stream_state":
            lines.append({"stream_state": value["state"]})
            if value["state"] in {"connected", "reconnected"}:
                connections += 1
                if CASE == "health" and not connected.is_set():
                    connected.set()
                    await release.wait()  # hold the first real healthy state
        elif kind == "awakening":
            # Presentation metadata only, never the content.
            lines.append(
                {
                    "kind": value["kind"],
                    **{
                        k: value["meta"][k]
                        for k in (
                            "message_id",
                            "session_id",
                            "trust_status",
                            "verified",
                            "content_withheld",
                            "decrypted",
                            "responsibility_status",
                            "sender_membership_state",
                        )
                        if k in value["meta"]
                    },
                }
            )
        return await original_line(self, text)

    async def ingress_event(self, value):
        # Observe the actual presented awakening here, then correlate its
        # unchanged message id at ordinary-turn entry; never fabricate one.
        awakening = value.raw_message
        ingress[value.message_id] = {
            "body": awakening["content"],
            "subject": awakening["meta"].get("subject")
            if str(value.source.chat_id).startswith("mail:")
            else None,
            "text": value.text,
            "control": value.allow_gateway_control,
            "membership": cls._awakening_membership(awakening["meta"]).get(
                "sender_membership"
            ),
            "role_authorized": value.source.role_authorized,
        }
        return await original_handle(self, value)

    def authorization(self, source, **kwargs):
        # Hermes's own source-aware decision, recorded as it returns.
        authorized = original_authorized(self, source, **kwargs)
        authorizations.append(
            {
                "chat_id": source.chat_id,
                "user_id": source.user_id,
                "authorized": authorized,
            }
        )
        return authorized

    async def ordinary_turn(self, value, source, key, generation):
        nonlocal pending, pending_key
        original = ingress[value.message_id]
        body = original["body"]
        turns.append(
            {
                "message_id": value.message_id,
                "body": body,
                "text": value.text,
                "subject": original["subject"],
                "ingress_text": original["text"],
                "ingress_control": original["control"],
                "control": value.allow_gateway_control,
                "command": value.get_command(),
            }
        )
        if CASE in {"stop", "mail_routes"} and body in {"/fixturehold", "unfinished"}:
            target_marker = HOME / "blocked"
            target_marker.write_text(source.chat_id)
            await release.wait()  # delay, never replace, the real ordinary turn
        if CASE == "approval" and body == "/fixtureapproval":
            from tools.approval_gateway_wait import _await_gateway_decision

            pending_key = key
            loop = asyncio.get_running_loop()
            pending = asyncio.create_task(
                asyncio.to_thread(
                    _await_gateway_decision,
                    key,
                    lambda data: loop.call_soon_threadsafe(
                        lambda: (HOME / "blocked").write_text(source.chat_id)
                    ),
                    {
                        "command": "PRIVATE APPROVAL DETAILS",
                        "pattern_key": "boundary-pending",
                    },
                )
            )
            result = await pending
            # resolved means the waiter woke, not that the user consented.
            # Keep the disposition even when an assertion fails inside a turn.
            prompt_results.append(result)
            assert result["choice"] is None and result.get("cancelled"), result
        if body in {"require-approval", "require-clarify"}:
            from types import SimpleNamespace
            from gateway.run_turn_runner import TurnRunner
            from tools import approval
            from tools.approval_context import (
                set_current_session_key,
                reset_current_session_key,
            )

            ctx = SimpleNamespace(
                _status_adapter=adapter,
                _status_chat_id=source.chat_id,
                _status_thread_metadata=None,
                session_key=key,
                source=source,
                _loop_for_step=asyncio.get_running_loop(),
                stream_consumer_holder=[None],
            )
            turn = TurnRunner.__new__(TurnRunner)
            turn._runner, turn._ctx = self, ctx
            if body == "require-approval":

                def ask():
                    from gateway.session_context import (
                        set_session_vars,
                        clear_session_vars,
                    )

                    session_tokens = set_session_vars(
                        platform=PLATFORM, session_key=key, chat_id=source.chat_id
                    )
                    token = set_current_session_key(key)
                    approval.register_gateway_notify(key, turn._approval_notify_sync)
                    try:
                        return approval.request_tool_approval(
                            "fixture-noop", "PRIVATE APPROVAL DETAILS " * 1000
                        )
                    finally:
                        approval.unregister_gateway_notify(key)
                        reset_current_session_key(token)
                        clear_session_vars(session_tokens)

                result = await asyncio.to_thread(ask)
                assert not result.get("approved"), result
                assert "BLOCKED" in result.get("message", ""), result
                assert result.get("outcome") == "notify_failed", result
                assert not approval.has_blocking_approval(key), (
                    "decline left a pending approval"
                )
            else:
                from tools import clarify_gateway

                result = await asyncio.to_thread(
                    turn._clarify_callback_sync,
                    [
                        {
                            "qid": "fixture",
                            "question": "PRIVATE CLARIFY DETAILS",
                            "choices": ["one", "two"],
                            "multi_select": False,
                        }
                    ],
                )
                assert result["outcome"] == "undelivered", result
                assert (
                    clarify_gateway.get_pending_for_session(
                        key, include_choice_prompts=True
                    )
                    is None
                )
            prompt_results.append(
                {
                    k: result[k]
                    for k in ("approved", "outcome", "message", "notice")
                    if k in result
                }
            )
        return await original_turn(self, value, source, key, generation)

    def assert_content(ids):
        selected = [row for row in turns if row["message_id"] in ids]
        assert [row["message_id"] for row in selected] == list(ids), selected
        for row in selected:
            assert (
                row["ingress_control"] is False
                and row["control"] is False
                and row["command"] is None
            ), row
            assert row["ingress_text"] == row["text"], row
            # Mail retains its subject before the exact original body; chat
            # has only the unconditional prefix. Neither strips original bytes.
            rendered = (
                f"Subject: {row['subject']}\n\n{row['body']}"
                if row["subject"]
                else row["body"]
            )
            assert (
                row["text"].encode()
                == b"[Aweb message: content only]\n" + rendered.encode()
            ), row

    async def finish_chat(session, inputs):
        """The inputs' ordinary handling has completed in the adapter. The
        channel marked each read when it presented it, not the plugin."""
        await until(
            lambda: all(f"chat:{session}:{mid}" in adapter._seen for mid in inputs),
            "ordinary content did not finish",
            20,
        )
        assert await chat_read_count(inputs) == len(inputs), inputs
        return await history(session)

    def report(**fields):
        # The channel marks a chat read when it presents it; the plugin never does.
        assert not any(call[:2] == ["chat", "read"] for call in calls), calls
        print(
            json.dumps(
                {
                    "case": CASE,
                    **fields,
                    "client_commands": sorted({" ".join(c[:2]) for c in calls}),
                },
                default=str,
            ),
            flush=True,
        )

    async def start(gateway):
        started = time.monotonic()
        assert await gateway.start(), "real gateway failed startup"
        return time.monotonic() - started

    cls.connect = connect
    cls._run_client_json = io
    cls.handle_message = ingress_event
    cls.send = observe_send
    GatewayRunner._handle_message_with_agent = ordinary_turn
    GatewayRunner._is_user_authorized_for_source = authorization
    cls._handle_stdio_line = line
    try:
        runner_start_seconds = await start(runner)
        adapter = runner.adapters[Platform(PLATFORM)]
        print(
            json.dumps(
                {
                    "measurement": "gateway_start",
                    "runner_start_seconds": runner_start_seconds,
                    "connect_calls": connect_measurements,
                }
            ),
            flush=True,
        )
        assert connect_measurements and connect_measurements[0]["completed"], (
            connect_measurements
        )
        assert connect_measurements[0]["returned"] is True, connect_measurements
        adapter_connect_seconds = connect_measurements[0]["adapter_connect_seconds"]
        assert adapter_connect_seconds < 5.25, connect_measurements
        if CASE not in {"health", "outage"}:
            assert not adapter.send_path_degraded, (
                "healthy server did not prove startup health"
            )

        if CASE == "health":
            await until(connected.is_set, "no real healthy state line")
            assert adapter_connect_seconds >= 4.9, connect_measurements
            assert adapter.send_path_degraded, (
                "reports healthy before its first healthy state is accepted"
            )
            await until(
                lambda: runtime_state() == "retrying",
                "unproven receive path not exposed in Hermes status",
            )
            release.set()
            await until(
                lambda: not adapter.send_path_degraded, "stream never became healthy"
            )
            await until(
                lambda: runtime_state() == "connected",
                "live receive path not exposed in Hermes status",
            )
            old = adapter._proc
            old.terminate()
            await old.wait()
            await until(
                lambda: adapter.send_path_degraded,
                "dead stream still reports healthy",
                1,
            )
            await until(
                lambda: runtime_state() == "retrying",
                "stream failure not exposed in Hermes status",
                1,
            )
            await until(
                lambda: (
                    adapter._proc
                    and adapter._proc.pid != old.pid
                    and not adapter.send_path_degraded
                ),
                "stream did not recover",
                12,
            )
            await until(
                lambda: runtime_state() == "connected",
                "recovery not exposed in Hermes status",
            )
            report(
                old_pid=old.pid,
                new_pid=adapter._proc.pid,
                states=["retrying", "connected", "retrying", "connected"],
                stream_states=[entry for entry in lines if "stream_state" in entry],
                runner_start_seconds=runner_start_seconds,
                adapter_connect_seconds=adapter_connect_seconds,
                connect_calls=connect_measurements,
            )
        elif CASE == "team":
            teammate_chat = await send("strict teammate chat")
            await finish_chat(
                teammate_chat["session_id"], [teammate_chat["message_id"]]
            )
            teammate_mail = await mail("strict teammate mail")

            async def admitted_mail():
                stored = await mail_row(teammate_mail["message_id"])
                return stored if stored["read_at"] else None

            await until(admitted_mail, "strict teammate mail not read", 20)
            assert_content([teammate_chat["message_id"], teammate_mail["message_id"]])
            own_team = (await client(RECEIVER, "workspace", "status"))["selected_team"]
            assert own_team == RECEIVER["team_id"], own_team
            for mid in (teammate_chat["message_id"], teammate_mail["message_id"]):
                assert ingress[mid]["role_authorized"] is True, ingress[mid]
                assert ingress[mid]["membership"]["state"] == "active", ingress[mid]
                assert ingress[mid]["membership"]["team_id"] == own_team, ingress[mid]
            refusals = []
            for actor_name, actor in team_senders.items():
                text = "ordinary strict-mode negative " + actor_name
                sent = await mail(text, sender=actor, to=RECEIVER["address"])
                mid = sent["message_id"]
                await until(
                    lambda mid=mid: "mail:" + mid in adapter._ignored,
                    "strict negative not refused: " + actor_name,
                    20,
                )
                stored = await mail_row(mid)
                assert stored["read_at"] is None, stored
                assert mid not in ingress and not any(
                    row["message_id"] == mid for row in turns
                )
                assert not any(reply["input"] == mid for reply in replies)
                refusals.append(
                    {
                        "actor": actor_name,
                        "transport": "mail",
                        "message_id": mid,
                        "presented": [
                            entry for entry in lines if entry.get("message_id") == mid
                        ],
                        "unread": True,
                        "ordinary_turn": False,
                        "reply": False,
                    }
                )
                chat_sent = await send(text, sender=actor, to=RECEIVER["address"])
                sid, cid = chat_sent["session_id"], chat_sent["message_id"]
                await until(
                    lambda sid=sid, cid=cid: f"chat:{sid}:{cid}" in adapter._ignored,
                    "strict chat negative not refused: " + actor_name,
                    20,
                )
                assert cid not in ingress and not any(
                    row["message_id"] == cid for row in turns
                )
                assert not any(r["session_id"] == sid for r in chat_replies)
                refusals.append(
                    {
                        "actor": actor_name,
                        "transport": "chat",
                        "message_id": cid,
                        "presented": [
                            entry for entry in lines if entry.get("message_id") == cid
                        ],
                        # The channel marked it read when it presented it.
                        "read_on_presentation": await chat_read_count([cid]) == 1,
                        "ordinary_turn": False,
                        "reply": False,
                    }
                )
            assert len(refusals) == 4, refusals
            report(
                own_team=own_team,
                turns=turns,
                admitted=[
                    ingress[teammate_chat["message_id"]],
                    ingress[teammate_mail["message_id"]],
                ],
                refusals=refusals,
                runner_start_seconds=runner_start_seconds,
                adapter_connect_seconds=adapter_connect_seconds,
            )
        elif CASE == "clarify":
            first = await send("require-clarify")
            session = first["session_id"]
            await finish_chat(session, [first["message_id"]])
            second = await send("2", session)
            third = await send("/help", session)
            ids = [r["message_id"] for r in (first, second, third)]
            rows = await finish_chat(session, ids)
            assert_content(ids)
            assert (
                len(prompt_results) == 1
                and prompt_results[0]["outcome"] == "undelivered"
            ), prompt_results
            outgoing = [r for r in rows if r["message_id"] not in ids]
            assert outgoing, rows
            assert all("PRIVATE CLARIFY DETAILS" not in r["body"] for r in outgoing), (
                rows
            )
            report(rows=rows, turns=turns, prompt_results=prompt_results)
        elif CASE == "approval":
            first = await send("/fixtureapproval")
            session = first["session_id"]
            await until(
                lambda: (HOME / "blocked").exists(),
                "local pending approval not registered",
            )
            inputs = [
                await send(text, session) for text in ("/approve", "yes", "/deny")
            ]
            await until(
                lambda: all(
                    r["message_id"] in adapter._lanes["chat:" + session].pending
                    for r in inputs
                ),
                "pending approval replies were not presented",
            )
            assert pending is not None and not pending.done(), (
                "aweb resolved the pending approval"
            )
            assert len(turns) == 1, "remote control bypassed the ordinary input lane"
            ids = [r["message_id"] for r in inputs]
            from tools import approval

            pending_barrier = {
                "registry_pending": approval.has_blocking_approval(pending_key),
                "thread_pending": not pending.done(),
                "queued_ids": list(ids),
                # Presented and so marked read by the channel, yet not handled.
                "read_on_presentation": await chat_read_count(ids),
            }
            assert pending_barrier["registry_pending"], pending_barrier
            approval.unregister_gateway_notify(
                pending_key
            )  # LOCAL withdrawal, never an aweb command
            ids.insert(0, first["message_id"])
            await finish_chat(session, ids)
            blocked = await send("require-approval", session)
            ids.append(blocked["message_id"])
            rows = await finish_chat(session, ids)
            assert_content(ids)
            assert len(prompt_results) == 2 and not prompt_results[-1]["approved"], (
                prompt_results
            )
            assert prompt_results[0]["choice"] is None and prompt_results[0].get(
                "cancelled"
            ), prompt_results
            outgoing = [r for r in rows if r["message_id"] not in ids]
            assert all("PRIVATE APPROVAL DETAILS" not in r["body"] for r in outgoing), (
                rows
            )
            report(
                rows=rows,
                turns=turns,
                pending_barrier=pending_barrier,
                prompt_results=prompt_results,
            )
        elif CASE == "stop":
            first = await send("/fixturehold")
            session = first["session_id"]
            await until(
                lambda: (HOME / "blocked").exists(), "ordinary turn did not reach hold"
            )
            stop = await send("/stop", session)
            await until(
                lambda: stop["message_id"] in adapter._lanes["chat:" + session].pending,
                "queued /stop was not presented",
            )
            assert len(turns) == 1, "aweb /stop interrupted the ordinary turn"
            release.set()  # LOCAL test owner releases the delay
            ids = [first["message_id"], stop["message_id"]]
            await finish_chat(session, ids)
            assert_content(ids)
            release.clear()
            (HOME / "blocked").unlink(missing_ok=True)
            # Shutdown leaves unfinished mail unread (a chat was read when presented).
            unfinished = await mail("unfinished")
            await until(
                lambda: (HOME / "blocked").exists(),
                "follow-up ordinary hold not reached",
            )
            await runner.stop()
            stored = await mail_row(unfinished["message_id"])
            assert stored["read_at"] is None, "shutdown consumed unfinished mail"
            assert not any(r["input"] == unfinished["message_id"] for r in replies)
            report(input_ids=ids, turns=turns, unfinished=stored)
        elif CASE == "mail_routes":
            first = await mail("/fixturehold")
            chat_id = "mail:" + first["conversation_id"]
            await until(
                lambda: (HOME / "blocked").exists(), "mail did not enter ordinary turn"
            )
            second = await mail("/stop", first["conversation_id"])
            await until(
                lambda: second["message_id"] in adapter._lanes[chat_id].pending,
                "queued mail body was not presented",
            )
            assert len(turns) == 1 and not replies, (
                "mail body bypassed the ordinary lane"
            )
            stored = await mail_row(second["message_id"])
            assert stored["read_at"] is None, "queued slash-bearing mail was consumed"
            release.set()
            ids = [first["message_id"], second["message_id"]]
            await until(lambda: len(replies) >= 2, "ordinary mail replies missing", 20)
            assert [r["input"] for r in replies] == ids, replies
            assert_content(ids)

            async def acknowledged():
                rows = [await mail_row(mid) for mid in ids]
                return rows if all(r["read_at"] for r in rows) else None

            inputs = await until(acknowledged, "replied mail not acknowledged", 20)
            # The native reply acknowledges its source itself once the reply
            # is sent (mail_reply.go); the plugin's own ack follows the reply.
            for mid in ids:
                reply_at = next(
                    i
                    for i, c in enumerate(calls)
                    if c[:2] == ["mail", "reply"] and c[-1] == mid
                )
                ack_at = calls.index(["mail", "ack", "--", mid])
                assert reply_at < ack_at, calls
            routes = []
            for stored, reply in zip(inputs, replies):
                answer_row = await mail_row(reply["message_id"])
                # The reply is in the input's conversation and exists before
                # the input is acknowledged.
                assert answer_row["conversation_id"] == stored["conversation_id"], (
                    answer_row,
                    stored,
                )
                assert answer_row["created_at"] <= stored["read_at"], (
                    answer_row,
                    stored,
                )
                routes.append({"input": stored, "reply": answer_row})
            report(input_ids=ids, routes=routes, turns=turns)
        elif CASE == "mail_failed":
            first = await mail("failed handling")
            target = first["message_id"]
            await until(fault.is_set, "reply fault was not exercised", 20)
            # Hermes's send and its plain-text fallback both fail.
            await until(
                lambda: len(failures) >= 2, "the plain-text fallback was not tried", 20
            )
            during = await mail_row(target)
            assert during["read_at"] is None, "failed handling acknowledged the mail"
            await runner.stop()
            after_stop = await mail_row(target)
            assert after_stop["read_at"] is None, after_stop
            # A fresh gateway on the same seat: the channel does not present
            # the mail again, and it stays unread.
            failing = False
            presented_before, lines_before = len(ingress), len(lines)
            runner = GatewayRunner()
            await start(runner)
            adapter = runner.adapters[Platform(PLATFORM)]
            await until(
                lambda: not adapter.send_path_degraded, "restarted stream not healthy"
            )
            await asyncio.sleep(5)
            assert len(ingress) == presented_before, ingress
            assert not any(
                entry.get("message_id") == target for entry in lines[lines_before:]
            )
            after_restart = await mail_row(target)
            assert after_restart["read_at"] is None, after_restart
            # Explicit recovery by the seat's owner, through the client.
            shown = await client(RECEIVER, "mail", "show", "--message-id", target)
            await client(RECEIVER, "mail", "ack", "--", target)
            recovered = await mail_row(target)
            assert recovered["read_at"] is not None, recovered
            assert set(failures) == {target}, failures
            replied = await row(
                "SELECT count(*) AS n FROM aweb.messages"
                " WHERE conversation_id = $1::uuid AND from_alias = 'hermes'",
                during["conversation_id"],
            )
            assert replied["n"] == 0, replied
            report(
                input=target,
                fault="reply command not run (injected), on every attempt",
                attempts=len(failures),
                persisted_replies=replied["n"],
                unread_during=True,
                unread_after_stop=True,
                unread_after_restart=True,
                recovered=recovered,
                shown_ids=[m["message_id"] for m in shown["messages"]],
            )
        elif CASE == "home_notice":
            inputs, histories = [], []

            async def first_response(session, ids):
                rows = await history(session)
                return rows if any(r["message_id"] not in ids for r in rows) else None

            for text in ("first plain message", "second new conversation"):
                first = await send(text)
                inputs.append(first)
                await finish_chat(first["session_id"], [first["message_id"]])
                rows = await until(
                    lambda s=first["session_id"], m=first["message_id"]: first_response(
                        s, [m]
                    ),
                    "real provider response missing",
                )
                outgoing = [r for r in rows if r["message_id"] != first["message_id"]]
                assert len(outgoing) == 1, rows
                assert "AWEB_STANDING_HOME_CHANNEL" not in outgoing[0]["body"], outgoing
                histories.append(rows)
            assert len(client_sends) == 2, client_sends
            assert len(home_notice_results) == 2 and all(
                r["success"] for r in home_notice_results
            ), home_notice_results
            assert len(home_logs) == 1 and home_logs[0]["level"] == "INFO", home_logs
            assert (
                "optional" in home_logs[0]["text"] and "restart" in home_logs[0]["text"]
            ), home_logs
            os.environ["AWEB_STANDING_HOME_CHANNEL"] = "alice"
            third = await send("home configured locally")
            inputs.append(third)
            await finish_chat(third["session_id"], [third["message_id"]])
            rows = await until(
                lambda: first_response(third["session_id"], [third["message_id"]]),
                "configured-home response missing",
            )
            assert len([r for r in rows if r["message_id"] != third["message_id"]]) == 1
            histories.append(rows)
            assert (
                len(client_sends) == 3
                and len(home_notice_results) == 2
                and len(home_logs) == 1
            )
            from agent.i18n import t

            quote = "Quoted text:\n" + t(
                "gateway.notify.no_home_channel",
                platform=PLATFORM.title(),
                sethome_cmd="/sethome",
            )
            result = await adapter.send(
                "chat:" + third["session_id"], quote, reply_to=third["message_id"]
            )
            assert result.success and client_sends[-1]["body"] == quote, client_sends
            assert len(client_sends) == 4 and len(home_logs) == 1
            assert_content([r["message_id"] for r in inputs])
            report(
                histories=histories,
                client_sends=client_sends,
                home_notice_results=home_notice_results,
                home_logs=home_logs,
                turns=turns,
            )
        elif CASE == "unauthorized":
            # Strict team mode is off: only alice's ID is allowed. The
            # other-team sender is verified and admitted by the server, so
            # only Hermes's own authorization stands between it and a turn.
            unlisted = team_senders["other"]
            sent = await mail(
                "verified unlisted sender", sender=unlisted, to=RECEIVER["address"]
            )
            mid, conversation = sent["message_id"], sent["conversation_id"]
            stored = await mail_row(mid)
            assert stored is not None and stored["from_alias"], stored
            await until(
                lambda: "mail:" + mid in adapter._ignored,
                "the unlisted sender's mail was not refused",
                20,
            )
            presented = [entry for entry in lines if entry.get("message_id") == mid]
            assert len(presented) == 1, presented
            assert presented[0].get("verified") == "true", presented
            assert presented[0].get("trust_status") in VERIFIED, presented
            assert mid in ingress, "the verified mail never reached Hermes"
            decisions = [
                a for a in authorizations if a["chat_id"] == "mail:" + conversation
            ]
            assert decisions and not any(a["authorized"] for a in decisions), decisions
            neighbour = await mail("allowed neighbour")
            await until(
                lambda: any(r["input"] == neighbour["message_id"] for r in replies),
                "the allowed neighbour was not answered",
                20,
            )

            async def neighbour_read():
                found = await mail_row(neighbour["message_id"])
                return found if found["read_at"] else None

            neighbour_row = await until(
                neighbour_read, "the allowed neighbour was not acknowledged", 20
            )
            assert any(
                a["chat_id"] == "mail:" + neighbour["conversation_id"]
                and a["authorized"]
                for a in authorizations
            ), authorizations
            stored = await mail_row(mid)
            assert stored["read_at"] is None, stored
            answered = await row(
                "SELECT count(*) AS n FROM aweb.messages"
                " WHERE conversation_id = $1::uuid AND from_alias = 'hermes'",
                conversation,
            )
            assert answered["n"] == 0, answered
            assert not any(t["message_id"] == mid for t in turns), turns
            assert not any(r["input"] == mid for r in replies), replies
            report(
                input=stored,
                presented=presented,
                decisions=decisions,
                hermes_replies_in_conversation=answered["n"],
                neighbour=neighbour_row,
                ordinary_turn=False,
                reply=False,
            )
        elif CASE == "outage":
            queued = json.loads(OUTAGE_FILE.read_text())

            async def unread(name):
                stored = await mail_row(queued[name]["message_id"])
                return stored["read_at"] is None

            # Without the registry: said to be retrying, and nothing taken.
            assert adapter.send_path_degraded, "healthy without the registry"
            await until(
                lambda: runtime_state() == "retrying",
                "a stream that can't open is not exposed in Hermes status",
            )
            assert not ingress and not turns, (ingress, turns)
            assert await unread("listed") and await unread("unlisted"), queued
            OUTAGE_SEEN.touch()
            # The registry is back: the same process recovers by itself, with
            # at most 15 seconds between its tries, and the mail is there.
            await until(
                lambda: not adapter.send_path_degraded,
                "the agent did not recover when the registry came back",
                60,
            )
            await until(
                lambda: runtime_state() == "connected",
                "the recovery is not exposed in Hermes status",
            )

            async def handled():
                return not await unread("listed")

            await until(handled, "the mail that waited was not read", 30)
            assert_content([queued["listed"]["message_id"]])
            mid = queued["unlisted"]["message_id"]
            conversation = queued["unlisted"]["conversation_id"]
            await until(
                lambda: "mail:" + mid in adapter._ignored,
                "the unlisted sender's mail that waited was not refused",
                30,
            )
            decisions = [
                a for a in authorizations if a["chat_id"] == "mail:" + conversation
            ]
            assert decisions and not any(a["authorized"] for a in decisions), decisions
            assert not any(t["message_id"] == mid for t in turns), turns
            assert not any(r["input"] == mid for r in replies), replies
            assert await unread("unlisted"), queued
            report(
                queued=queued,
                refusal=refusal,
                decisions=decisions,
                states=["retrying", "connected"],
                stream_states=[entry for entry in lines if "stream_state" in entry],
            )
        else:
            raise AssertionError("unknown case " + CASE)
    finally:
        release.set()
        (HOME / "release").touch()
        if pending_key:
            from tools import approval

            approval.unregister_gateway_notify(pending_key)
        if pending is not None:
            await asyncio.wait_for(asyncio.gather(pending, return_exceptions=True), 2)
        await runner.stop()
        cls.connect = original_connect
        cls._run_client_json = original_io
        cls._handle_stdio_line = original_line
        cls.handle_message = original_handle
        GatewayRunner._handle_message_with_agent = original_turn
        GatewayRunner._is_user_authorized_for_source = original_authorized
        cls.send = original_send
        plugin_logger.removeHandler(home_log)


try:
    asyncio.run(main())
finally:
    TEMP.cleanup()
