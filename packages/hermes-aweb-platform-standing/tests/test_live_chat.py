"""Opt-in integration test: real Hermes, the standing client and the
user-paths stack's server and PostgreSQL, run in the stack's client container.

Requires HERMES_AGENT_SOURCE and HERMES_LIVE_WORLD, the actors
scripts/e2e/user_paths_hermes_world.py made. Run with the Hermes dependency
environment; no other gateway may consume the receiver.
"""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest


REQUIRED = ("HERMES_AGENT_SOURCE", "HERMES_LIVE_WORLD")
# The stack's store, as user_paths_aweb.server_row reaches it.
STORE = "postgresql://aweb:disposable@postgres:5432/aweb"


@unittest.skipUnless(
    all(os.environ.get(k) for k in REQUIRED),
    "requires the user-paths stack's Hermes world",
)
class LiveChatTests(unittest.TestCase):
    def test_unread_burst_and_stream_restart(self):
        source = Path(os.environ["HERMES_AGENT_SOURCE"]).resolve()
        world_file = Path(os.environ["HERMES_LIVE_WORLD"]).resolve()
        world = json.loads(world_file.read_text())
        # The disposable stack's own registry; never a shared or hosted one.
        self.assertEqual(world["env"]["AWID_REGISTRY_URL"], "http://awid:8010")
        sys.path.insert(0, str(world_file.parent))
        import user_paths_aweb as lane

        receiver, sender = world["hermes"], world["alice"]
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("AWEB_", "AWID_", "HERMES_"))
            and not k.endswith(("API_KEY", "TOKEN"))
        }
        # Every actor's client on this stack carries the stack's settings.
        env.update(world["env"])

        def client(actor, *args):
            return json.loads(
                subprocess.run(
                    [
                        world["client"],
                        "--identity-home",
                        actor["home"],
                        "--json",
                        *args,
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=20,
                ).stdout
            )

        def rows(session):
            found = lane.server_row(
                "SELECT coalesce(json_agg(x ORDER BY x.created_at), '[]') AS rows"
                " FROM (SELECT m.message_id, m.session_id, m.from_alias, m.created_at,"
                " (SELECT r.read_at FROM aweb.chat_message_reads r"
                " WHERE r.message_id = m.message_id AND r.did <> m.from_did LIMIT 1)"
                " AS read_at FROM aweb.chat_messages m WHERE m.session_id = $1::uuid) x",
                session,
            )
            return json.loads(found["rows"])

        def replies_elsewhere(session, since):
            found = lane.server_row(
                "SELECT count(*) AS n FROM aweb.chat_messages"
                " WHERE from_alias = 'hermes' AND session_id <> $1::uuid"
                " AND created_at >= $2::text::timestamptz",
                session,
                since,
            )
            return found["n"]

        def until(predicate, description, timeout):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                value = predicate()
                if value:
                    return value
                time.sleep(0.1)
            self.fail(description)

        def hermes_rows(current):
            return [r for r in current if r["from_alias"] == "hermes"]

        started_at = lane.server_row("SELECT now()::text AS now")["now"]
        with tempfile.TemporaryDirectory(prefix="hermes-aweb-live-") as temp:
            temp = Path(temp)
            body = temp / "body.md"

            def send(text, session=None):
                body.write_text(text)
                if session:
                    return client(
                        sender,
                        "chat",
                        "send",
                        "--session-id",
                        session,
                        "--plaintext",
                        "--leave",
                        "--body-file",
                        str(body),
                    )
                return client(
                    sender,
                    "chat",
                    "send-and-leave",
                    "--plaintext",
                    "--start-conversation",
                    "--body-file",
                    str(body),
                    "--",
                    "hermes",
                )

            first = send("/help first")
            session = first["session_id"]
            second = send("/help second", session)
            ids = [first["message_id"], second["message_id"]]

            # Hold the second read receipt at the REAL database FK boundary so
            # the stream can be restarted deterministically in the middle of the burst.
            lock = subprocess.Popen(
                ["psql", STORE, "-At"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            lock.stdin.write(
                f"BEGIN; SELECT message_id FROM aweb.chat_messages WHERE message_id='{ids[1]}' FOR UPDATE;\n\\echo LOCKED\n"
            )
            lock.stdin.flush()
            while lock.stdout.readline().strip() != "LOCKED":
                if lock.poll() is not None:
                    self.fail("local database lock failed")

            # As `hermes plugins install` lays an installed plugin out.
            (temp / "plugins").mkdir()
            (temp / "plugins/aweb-platform-standing").symlink_to(
                Path(__file__).resolve().parents[1]
            )
            (temp / "config.yaml").write_text(
                "_config_version: 12\nplugins:\n  enabled: [aweb-platform-standing]\ngateway:\n  unauthorized_dm_behavior: ignore\n  platforms:\n    aweb_standing:\n      enabled: true\n      gateway_restart_notification: false\n"
            )
            env.update(
                HERMES_HOME=str(temp),
                PYTHONPATH=str(source),
                AWEB_STANDING_PLATFORM_ENABLED="true",
                AWEB_STANDING_IDENTITY_HOME=receiver["home"],
                AWEB_STANDING_CLIENT=world["client"],
                AWEB_STANDING_ALLOWED_USERS=receiver["domain"] + "/alice",
                AWEB_STANDING_ALLOW_ALL_USERS="false",
                AWEB_STANDING_HOME_CHANNEL="alice",
            )
            log = open(temp / "gateway.log", "w+")
            gateway = subprocess.Popen(
                [sys.executable, "-m", "hermes_cli.main", "gateway", "run"],
                cwd=temp,
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
            )

            def streams():
                processes = subprocess.check_output(
                    ["ps", "-axo", "pid=,ppid=,command="], text=True
                )
                return {
                    int(p[0])
                    for line in processes.splitlines()
                    if len(p := line.split(None, 2)) == 3
                    and int(p[1]) == gateway.pid
                    and "channel stdio" in p[2]
                }

            try:
                # Both inputs are presented and answered while the second one's
                # read is held: the channel reads on presentation, and the reply
                # does not wait for it.
                current = until(
                    lambda: (c := rows(session)) and len(hermes_rows(c)) >= 2 and c,
                    "the burst was not answered while its second read was held",
                    40,
                )
                self.assertIsNone(
                    next(r for r in current if r["message_id"] == ids[1])["read_at"]
                )
                held = current
                stream_pid = next(iter(streams()))
                os.kill(stream_pid, signal.SIGTERM)
                replacement = until(
                    lambda: streams() - {stream_pid},
                    "gateway did not restart its channel",
                    10,
                )
                lock.stdin.write("COMMIT;\n\\q\n")
                lock.stdin.flush()
                lock.communicate(timeout=5)
                current = until(
                    lambda: (
                        (c := rows(session))
                        and all(r["read_at"] for r in c if r["message_id"] in ids)
                        and c
                    ),
                    "burst reads did not complete after the channel restarted",
                    20,
                )
                # The replacement channel does not present either input again.
                time.sleep(3)
                current = rows(session)
                self.assertEqual(
                    len(hermes_rows(current)),
                    2,
                    "each inbound gets exactly one real gateway reply",
                )
                third = send("/help after restart", session)
                ids.append(third["message_id"])
                current = until(
                    lambda: (c := rows(session)) and len(hermes_rows(c)) == 3 and c,
                    "new input was not delivered through the replacement channel",
                    20,
                )
                self.assertTrue(
                    next(r for r in current if r["message_id"] == ids[-1])["read_at"]
                )
                # Now ordinary content, never a remote Hermes command.
                slash_content = send("/start", session)
                ids.append(slash_content["message_id"])
                current = until(
                    lambda: (c := rows(session)) and len(hermes_rows(c)) == 4 and c,
                    "slash-prefixed content was not processed",
                    20,
                )
                # Every reply is in the original session.
                self.assertEqual(replies_elsewhere(session, started_at), 0)
                print(
                    json.dumps(
                        {
                            "case": "chat",
                            "session_id": session,
                            "input_ids": ids,
                            "held": held,
                            "rows": current,
                            "restarted_stream_pid": stream_pid,
                            "replacement_stream_pid": next(iter(replacement)),
                        },
                        default=str,
                    )
                )
            except BaseException:
                log.flush()
                agent_log = temp / "logs/agent.log"
                if agent_log.exists():
                    print(agent_log.read_text()[-12000:])
                else:
                    log.seek(0)
                    print(log.read()[-6000:])
                raise
            finally:
                if lock.poll() is None:
                    lock.stdin.write("ROLLBACK;\n\\q\n")
                    lock.stdin.flush()
                    lock.communicate(timeout=5)
                gateway.send_signal(signal.SIGINT)
                try:
                    gateway.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    gateway.kill()
                    gateway.wait(timeout=5)
                log.close()


if __name__ == "__main__":
    unittest.main()
