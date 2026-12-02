#!/usr/bin/env python3
"""User-path cases through the built aweb, run inside the lane's client container.

The stack runs this file in its `cli` container, on the stack's network, with
AWEB_BIN naming the head's own aweb build and USER_PATHS_SOURCE_SHA the source
it must have been built from. Each case is a named function in CASES. It runs
real aweb commands and checks their effect against the store or the registry,
not only the command's own output; it returns its evidence, or raises.

An aweb head that adds a provisioning or messaging command adds its case here,
and its name to REQUIRED_CASES in user_paths_result.py.
"""

import contextlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import time
import sys

AWEB = os.environ["AWEB_BIN"]
# Prepares a member's standing home on this stack until aweb can do it itself:
# a test tool only. Task aweb-aedb deletes it when aweb id create --local and
# aweb id team create land, and seat() then makes members through them.
SEAT = "/opt/user-paths/user-paths-seat"
SERVER_PYTHON = "/opt/candidate-browser/server/.venv/bin/python"
REGISTRY = "http://awid:8010"
# The server's public origin: a team server record may name it (see the stack).
SERVICE = "http://server.localhost:8000"
WORK = Path("/work")


def aweb(*args, timeout=60, cwd=None, env=None):
    return subprocess.run(
        [AWEB, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd,
        env=None if env is None else dict(os.environ, **env),
    )


def answer(result, command):
    if result.returncode != 0:
        raise AssertionError(f"{command} exited {result.returncode}: {result.stderr}")
    return json.loads(result.stdout)


def seat(name, teammates=()):
    """A member's standing home on this stack, made by the seat tool, with any
    teammates admitted to the same team, each with its own home."""
    result = subprocess.run(
        [
            SEAT,
            "--home",
            str(WORK / "aweb" / name),
            "--zone",
            str(WORK / "dns/test.zone"),
            "--registry",
            REGISTRY,
            "--service",
            SERVICE,
            "--alias",
            name,
            "--teammates",
            ",".join(teammates),
        ],
        capture_output=True,
        text=True,
        timeout=150,
    )
    return answer(result, "user-paths-seat")


def server_row(sql, *args):
    """One row read from the server's own database, as the store holds it."""
    result = subprocess.run(
        [
            SERVER_PYTHON,
            "-c",
            "import asyncio,json,sys,asyncpg\n"
            "async def main():\n"
            " c=await asyncpg.connect('postgresql://aweb:disposable@postgres:5432/aweb')\n"
            " row=await c.fetchrow(sys.argv[1],*sys.argv[2:])\n"
            " print(json.dumps(dict(row) if row else None,default=str))\n"
            " await c.close()\n"
            "asyncio.run(main())",
            sql,
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return answer(result, "server read-back")


def head_build():
    """The binary under test is the head's own build, not an installed client."""
    reported = answer(aweb("version", "--json"), "aweb version")
    if reported.get("commit") != os.environ["USER_PATHS_SOURCE_SHA"]:
        raise AssertionError(
            f"aweb under test was built from {reported.get('commit')!r}, "
            f"not the source {os.environ['USER_PATHS_SOURCE_SHA']!r}"
        )
    return reported


def workspace_connect_and_status():
    """A member connects its standing home and sees itself in its team's roster."""
    member = seat("member")
    home = ["--json", "--identity-home", member["home"]]
    connected = answer(
        aweb(
            *home,
            "workspace",
            "connect",
            "--service",
            SERVICE,
            "--team",
            member["team_id"],
        ),
        "aweb workspace connect",
    )
    if (connected["team_id"], connected["alias"]) != (
        member["team_id"],
        member["alias"],
    ):
        raise AssertionError(f"connect answered {connected}, not the member {member}")
    status = answer(aweb(*home, "workspace", "status"), "aweb workspace status")
    if status["selected_team"] != member["team_id"]:
        raise AssertionError(f"status selected {status['selected_team']!r}")
    if (status["workspace"]["alias"], status["workspace"]["workspace_id"]) != (
        member["alias"],
        connected["workspace_id"],
    ):
        raise AssertionError(
            f"status shows {status['workspace']}, not the connected workspace"
        )
    stored = server_row(
        "SELECT team_id, alias FROM aweb.workspaces "
        "WHERE workspace_id = $1::uuid AND deleted_at IS NULL",
        connected["workspace_id"],
    )
    if stored != {"team_id": member["team_id"], "alias": member["alias"]}:
        raise AssertionError(f"the server stores {stored} for the connected workspace")
    return dict(seat=member, connect=connected, status=status, stored=stored)


def init_unsupported_zero_effects():
    """The two specified unsupported admission forms refuse without state changes."""
    # These are independent real-store read-backs, including updates as well as
    # inserts. Only counts and fingerprints leave the store, never key material.
    tables = (
        "aweb.agents",
        "aweb.teams",
        "aweb.workspaces",
        "awid.dns_namespaces",
        "awid.id_identities",
        "awid.did_aw_mappings",
        "awid.public_addresses",
        "awid.team_certificates",
        "awid.teams",
    )

    def stored():
        fields = []
        for index, table in enumerate(tables):
            fields.append(
                f"(SELECT jsonb_build_object('rows', count(*), 'digest', "
                f"md5(COALESCE(string_agg(row_to_json(t)::text, '' "
                f"ORDER BY row_to_json(t)::text), ''))) FROM {table} t) AS s{index}"
            )
        return server_row("SELECT " + ", ".join(fields))

    def files(root):
        return {
            str(path.relative_to(root)): (
                path.stat().st_mode,
                path.read_bytes() if path.is_file() else None,
            )
            for path in root.rglob("*")
        }

    forms = (
        (
            "init_global_resident",
            ["init", "--global", "--name", "resident", "--json"],
            "This client cannot create a global resident from a setup key. "
            "Ask the organisation owner to prepare the resident identity or provide a standing invitation.",
        ),
        (
            "init_new_account",
            [
                "init",
                "--new-account",
                "--username",
                "fixture",
                "--name",
                "member",
                "--json",
            ],
            "This client cannot create a hosted account. "
            "Ask the organisation owner for a standing invitation.",
        ),
    )
    evidence = []
    for name, args, message in forms:
        for explicit in (False, True):
            for json_output in (True, False):
                with tempfile.TemporaryDirectory(
                    prefix="init-refusal-", dir=WORK / "aweb"
                ) as directory:
                    root = Path(directory)
                    (root / "keep.txt").write_text("user content\n")
                    env = dict(
                        HOME=str(root / "user"),
                        XDG_CONFIG_HOME=str(root / "config"),
                        XDG_STATE_HOME=str(root / "state"),
                        AWEB_STANDING_IDENTITY_HOME="",
                        AWEB_IDENTITY_HOME="",
                        AWID_REGISTRY_URL=REGISTRY,
                        AWEB_URL=SERVICE,
                    )
                    before_files, before_store = files(root), stored()
                    selector = (
                        ["--identity-home", str(root / "fresh home")]
                        if explicit
                        else []
                    )
                    run_args = args if json_output else args[:-1]
                    result = aweb(*selector, *run_args, cwd=root, env=env)
                    expected = {
                        "error": {
                            "code": "standing_owner_unavailable",
                            "message": message,
                        }
                    }
                    if result.returncode != 2:
                        raise AssertionError(
                            f"{name} exit={result.returncode}, stderr={result.stderr!r}"
                        )
                    reported = None
                    if json_output:
                        if result.stderr.strip():
                            raise AssertionError(
                                f"{name} JSON refusal wrote stderr: {result.stderr!r}"
                            )
                        reported = json.loads(result.stdout)
                        if reported != expected:
                            raise AssertionError(
                                f"{name} answered {reported}, expected {expected}"
                            )
                    elif result.stdout or result.stderr != message + "\n":
                        raise AssertionError(
                            f"{name} did not print a readable refusal: {result}"
                        )
                    if files(root) != before_files:
                        raise AssertionError(f"{name} changed local files")
                    after_store = stored()
                    if after_store != before_store:
                        raise AssertionError(f"{name} changed server or registry state")
                    evidence.append(
                        dict(
                            scenario=name,
                            mode="json" if json_output else "human",
                            selector="explicit" if explicit else "default",
                            exit=result.returncode,
                            answer=reported,
                            human_message=result.stderr.strip()
                            if not json_output
                            else None,
                            files_unchanged=True,
                            stores_unchanged=True,
                        )
                    )
    return dict(controls=evidence, checked_tables=tables)


def connect(home, team_id):
    return answer(
        aweb(
            "--json",
            "--identity-home",
            home,
            "workspace",
            "connect",
            "--service",
            SERVICE,
            "--team",
            team_id,
        ),
        "aweb workspace connect",
    )


def connected(name):
    """A member's standing home on this stack, connected to the service."""
    member = seat(name)
    connect(member["home"], member["team_id"])
    return member


def key_command(member, *args):
    return aweb(
        "--json",
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
        "id",
        "encryption-key",
        *args,
    )


def published_keys(member):
    """The member's encryption keys as the service stores them, newest first."""
    return server_row(
        "SELECT count(*) AS keys, "
        "(array_agg(encryption_key_id ORDER BY assertion_created_at DESC))[1] AS key_id, "
        "(array_agg(encryption_public_key ORDER BY assertion_created_at DESC))[1] AS public_key, "
        "(array_agg(previous_encryption_key_id ORDER BY assertion_created_at DESC))[1] AS previous "
        "FROM aweb.agent_encryption_keys "
        "WHERE identity_did = $1 AND team_id = $2 AND revoked_at IS NULL",
        member["did"],
        member["team_id"],
    )


def home_files(member):
    """Every file under the member's home with its size and modification time."""
    root = Path(member["home"])
    return {
        str(path.relative_to(root)): (path.stat().st_size, path.stat().st_mtime_ns)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def encryption_key_setup():
    """setup creates the member's key and publishes it to the service; a repeat
    publishes the same key. Before it, show refuses a home with no keyring."""
    member = connected("keyholder")
    before = home_files(member)
    refused = key_command(member, "show")
    if (
        refused.returncode != 2
        or "no local E2E encryption key state" not in refused.stdout
    ):
        raise AssertionError(
            f"show with no keyring: {refused.returncode} {refused.stdout}"
        )
    if home_files(member) != before:
        raise AssertionError("show with no keyring changed the home")

    created = answer(key_command(member, "setup"), "aweb id encryption-key setup")
    if created["status"] != "created" or "aweb-service" not in created["published"]:
        raise AssertionError(f"setup answered {created}")
    if "awid: local identity has no did:aw" not in created.get("publish_skipped", []):
        raise AssertionError(
            f"setup did not report the local identity's skipped registry: {created}"
        )
    stored = published_keys(member)
    if (stored["key_id"], stored["public_key"]) != (
        created["key_id"],
        created["public_key"],
    ):
        raise AssertionError(
            f"the service stores {stored}, not the created key {created}"
        )
    mode = os.stat(created["private_key_path"]).st_mode & 0o777
    if mode != 0o600:
        raise AssertionError(f"the private key file has mode {oct(mode)}")

    again = answer(key_command(member, "setup"), "aweb id encryption-key setup, again")
    if again["status"] != "published" or again["key_id"] != created["key_id"]:
        raise AssertionError(f"a repeated setup answered {again}")
    if published_keys(member)["key_id"] != created["key_id"]:
        raise AssertionError("a repeated setup changed the service's key")
    return dict(
        seat=member, created=created, again=again, stored=stored, mode=oct(mode)
    )


def encryption_key_rotate():
    """rotate makes a new key active and publishes it, naming the old one as its
    predecessor, and keeps the old key's file."""
    member = connected("rotator")
    first = answer(key_command(member, "setup"), "aweb id encryption-key setup")
    rotated = answer(key_command(member, "rotate"), "aweb id encryption-key rotate")
    if rotated["status"] != "rotated" or rotated["key_id"] == first["key_id"]:
        raise AssertionError(f"rotate answered {rotated} after {first}")
    stored = published_keys(member)
    if (stored["key_id"], stored["public_key"], stored["previous"]) != (
        rotated["key_id"],
        rotated["public_key"],
        first["key_id"],
    ):
        raise AssertionError(f"the service stores {stored} after the rotation")
    if not Path(first["private_key_path"]).is_file():
        raise AssertionError("rotate did not keep the old key's file")
    return dict(seat=member, first=first, rotated=rotated, stored=stored)


def encryption_key_show():
    """show reports the key setup made, from the home alone: it changes neither
    the home nor the service's keys."""
    member = connected("inspector")
    created = answer(key_command(member, "setup"), "aweb id encryption-key setup")
    files, stored = home_files(member), published_keys(member)
    shown = answer(key_command(member, "show"), "aweb id encryption-key show")
    for field in (
        "key_id",
        "public_key",
        "private_key_path",
        "state_path",
        "assertion_path",
    ):
        if shown[field] != created[field]:
            raise AssertionError(
                f"show's {field} is {shown[field]!r}, setup's {created[field]!r}"
            )
    if shown["status"] != "present":
        raise AssertionError(f"show answered {shown}")
    if home_files(member) != files or published_keys(member) != stored:
        raise AssertionError("show changed the home or the service's keys")
    return dict(seat=member, shown=shown)


def correspondents(name):
    """A connected member and a connected teammate of the same team, who sends
    the member mail through aweb."""
    member = seat(name, teammates=("sender",))
    sender = dict(member["teammates"][0], team_id=member["team_id"])
    connect(member["home"], member["team_id"])
    connect(sender["home"], member["team_id"])
    return member, sender


def send(sender, *args, body):
    path = WORK / "aweb" / f"body-{os.getpid()}-{len(body)}-{abs(hash(body))}.md"
    path.write_text(body + "\n")
    return answer(
        aweb(
            "--json",
            "--identity-home",
            sender["home"],
            "--team",
            sender["team_id"],
            "mail",
            "send",
            *args,
            "--body-file",
            str(path),
        ),
        "aweb mail send",
    )


def mail(member, *args):
    return aweb(
        "--json",
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
        "mail",
        *args,
    )


def unread_rows(*conversation_ids):
    """How many messages of the conversations the service holds unread."""
    return server_row(
        "SELECT count(*) AS unread FROM aweb.messages "
        "WHERE conversation_id = ANY(string_to_array($1, ',')::uuid[]) AND read_at IS NULL",
        ",".join(conversation_ids),
    )["unread"]


def mail_show_conversation():
    """mail show --conversation-id returns the conversation's messages, oldest
    first, as the service holds them, and --limit windows it from the oldest."""
    member, sender = correspondents("reader")
    first = send(sender, "--to", member["alias"], "--subject", "plans", body="one")
    for body in ("two", "three"):
        send(sender, "--conversation-id", first["conversation_id"], body=body)
    shown = answer(
        mail(member, "show", "--conversation-id", first["conversation_id"]),
        "aweb mail show --conversation-id",
    )
    bodies = [message["body"] for message in shown["messages"]]
    if bodies != ["one", "two", "three"]:
        raise AssertionError(f"the conversation read as {bodies}")
    stored = server_row(
        "SELECT count(*) AS messages FROM aweb.messages WHERE conversation_id = $1::uuid",
        first["conversation_id"],
    )
    if stored["messages"] != len(bodies):
        raise AssertionError(f"the service holds {stored} for the conversation")
    window = answer(
        mail(
            member,
            "show",
            "--conversation-id",
            first["conversation_id"],
            "--limit",
            "2",
        ),
        "aweb mail show --conversation-id --limit 2",
    )
    if [message["body"] for message in window["messages"]] != ["one", "two"]:
        raise AssertionError(f"a window of two read as {window['messages']}")
    return dict(member=member, conversation=first, bodies=bodies, stored=stored)


def mail_threads():
    """mail threads lists the member's conversations with their titles, and
    listing marks nothing read."""
    member, sender = correspondents("lister")
    threads = [
        send(sender, "--to", member["alias"], "--subject", subject, body=subject)
        for subject in ("first thread", "second thread")
    ]
    ids = [thread["conversation_id"] for thread in threads]
    before = unread_rows(*ids)
    listed = answer(mail(member, "threads"), "aweb mail threads")
    titles = {
        thread["conversation_id"]: thread["title"] for thread in listed["conversations"]
    }
    if [titles.get(i) for i in ids] != ["first thread", "second thread"]:
        raise AssertionError(f"threads listed {titles}")
    after = unread_rows(*ids)
    if (before, after) != (2, 2):
        raise AssertionError(f"unread before and after listing: {before}, {after}")
    return dict(member=member, threads=threads, titles=titles)


def mail_unread_count():
    """mail inbox --count-only counts the member's unread mail as the service
    holds it, and acknowledges none of it."""
    member, sender = correspondents("counter")
    sent = [
        send(sender, "--to", member["alias"], "--subject", subject, body=subject)
        for subject in ("one", "two", "three")
    ]
    ids = [message["conversation_id"] for message in sent]
    counted = answer(
        mail(member, "inbox", "--count-only"), "aweb mail inbox --count-only"
    )
    stored = unread_rows(*ids)
    if counted["unread_count"] != stored or stored != 3:
        raise AssertionError(f"counted {counted}, the service holds {stored} unread")
    again = answer(
        mail(member, "inbox", "--count-only"), "aweb mail inbox --count-only, again"
    )
    if again["unread_count"] != 3 or unread_rows(*ids) != 3:
        raise AssertionError("counting acknowledged mail")
    return dict(member=member, counted=counted, stored=stored)


def body_file(body):
    path = WORK / "aweb" / f"chat-{os.getpid()}-{abs(hash(body))}.md"
    path.write_text(body + "\n")
    return str(path)


def chat_args(member, *args):
    return [
        "--json",
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
        "chat",
        *args,
    ]


def chat_rows(session_id):
    """A chat session's messages as the service stores them, oldest first."""
    row = server_row(
        "SELECT json_agg(json_build_object('message_id', message_id, 'from', from_alias, "
        "'body', body, 'leaving', sender_leaving) ORDER BY created_at) AS messages "
        "FROM aweb.chat_messages WHERE session_id = $1::uuid",
        session_id,
    )
    return json.loads(row["messages"] or "[]")


def bound_message_id(reply, row, command):
    """The command's answered message ID, which must be the stored row's."""
    message_id = reply.get("message_id") if isinstance(reply, dict) else None
    if not message_id:
        raise AssertionError(f"{command} answered no message_id: {reply}")
    if message_id != row["message_id"]:
        raise AssertionError(
            f"{command} answered message {message_id}, but the service stores it as {row['message_id']}"
        )
    return message_id


@contextlib.contextmanager
def launched(args):
    """A process running args; whatever happens while it is in use, it is
    stopped if still running, its pipes are closed, and it is reaped before
    the next case."""
    # Popen's own context closes both pipes and waits for the process.
    with subprocess.Popen(
        args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    ) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.kill()


def chat_session_of(alias, body):
    """The session of the newest message alias sent with body."""
    return server_row(
        "SELECT session_id FROM aweb.chat_messages WHERE from_alias = $1 AND body = $2 "
        "ORDER BY created_at DESC LIMIT 1",
        alias,
        body,
    )


def chat_send_and_leave():
    """chat send-and-leave reaches the teammate in a new session, and the
    service stores the message as the sender's leaving one."""
    member, sender = correspondents("listener")
    sent = answer(
        aweb(
            *chat_args(
                sender,
                "send-and-leave",
                member["alias"],
                "--body-file",
                body_file("hello"),
            )
        ),
        "aweb chat send-and-leave",
    )
    rows = chat_rows(sent["session_id"])
    if len(rows) != 1 or (rows[0]["from"], rows[0]["body"], rows[0]["leaving"]) != (
        sender["alias"],
        "hello",
        True,
    ):
        raise AssertionError(f"the service stores {rows} for the session")
    return dict(member=member, sent=sent, rows=rows)


def chat_send():
    """chat send --session-id continues an exact session: the member's message
    joins the session the teammate started."""
    member, sender = correspondents("continuer")
    started = answer(
        aweb(
            *chat_args(
                sender,
                "send-and-leave",
                member["alias"],
                "--body-file",
                body_file("start"),
            )
        ),
        "aweb chat send-and-leave",
    )
    continued = answer(
        aweb(
            *chat_args(
                member,
                "send",
                "--session-id",
                started["session_id"],
                "--body-file",
                body_file("continued"),
            )
        ),
        "aweb chat send --session-id",
    )
    rows = chat_rows(started["session_id"])
    if [(row["from"], row["body"]) for row in rows] != [
        (sender["alias"], "start"),
        (member["alias"], "continued"),
    ]:
        raise AssertionError(f"the service stores {rows} for the session")
    bound_message_id(continued, rows[1], "aweb chat send --session-id")
    return dict(member=member, continued=continued, rows=rows)


def chat_send_and_wait():
    """chat send-and-wait waits in its session for the teammate's reply and
    answers with it; the teammate replies with chat send --session-id."""
    member, sender = correspondents("waiter")
    args = [
        AWEB,
        *chat_args(
            member,
            "send-and-wait",
            sender["alias"],
            "--wait",
            "90",
            "--body-file",
            body_file("ping"),
        ),
    ]
    with launched(args) as waiting:
        session = None
        for _ in range(300):
            session = chat_session_of(member["alias"], "ping")
            if session or waiting.poll() is not None:
                break
            time.sleep(0.2)
        if not session:
            raise AssertionError("send-and-wait never sent its message")
        replied = answer(
            aweb(
                *chat_args(
                    sender,
                    "send",
                    "--session-id",
                    session["session_id"],
                    "--body-file",
                    body_file("pong"),
                )
            ),
            "aweb chat send --session-id (the reply)",
        )
        out, err = waiting.communicate(timeout=120)
    waited = answer(
        subprocess.CompletedProcess(args, waiting.returncode, out, err),
        "aweb chat send-and-wait",
    )
    if waited["reply"] != "pong" or waited["session_id"] != session["session_id"]:
        raise AssertionError(f"send-and-wait answered {waited}")
    rows = chat_rows(session["session_id"])
    if [(row["from"], row["body"]) for row in rows] != [
        (member["alias"], "ping"),
        (sender["alias"], "pong"),
    ]:
        raise AssertionError(f"the service stores {rows} for the session")
    bound_message_id(replied, rows[1], "aweb chat send --session-id (the reply)")
    return dict(member=member, waited=waited, rows=rows)


def read_ids(*conversation_ids):
    """The IDs of the conversations' messages the service holds as read."""
    return set(
        server_row(
            "SELECT COALESCE(array_agg(message_id::text ORDER BY message_id), '{}') AS read "
            "FROM aweb.messages WHERE conversation_id = ANY(string_to_array($1, ',')::uuid[]) "
            "AND read_at IS NOT NULL",
            ",".join(conversation_ids),
        )["read"]
    )


def mail_inbox():
    """mail inbox lists the member's unread mail a page at a time, and after
    each page the service holds exactly the presented messages as read; its
    cursor, which its text continuation line carries with the selected home and
    team, continues the same listing without overlap."""
    member, sender = correspondents("inboxer")
    sent = [
        send(sender, "--to", member["alias"], "--subject", subject, body=subject)
        for subject in ("one", "two", "three")
    ]
    ids = [message["conversation_id"] for message in sent]
    if read_ids(*ids):
        raise AssertionError("mail was read before the listing")
    first = answer(mail(member, "inbox", "--limit", "2"), "aweb mail inbox --limit 2")
    presented = {message["message_id"] for message in first["messages"]}
    if (
        len(first["messages"]) != 2
        or len(presented) != 2
        or not first["has_more"]
        or not first["next_cursor"]
    ):
        raise AssertionError(f"a page of two answered {first}")
    if read_ids(*ids) != presented:
        raise AssertionError(
            f"after the first page the service holds {read_ids(*ids)} read, not {presented}"
        )
    rest = answer(
        mail(member, "inbox", "--limit", "2", "--cursor", first["next_cursor"]),
        "aweb mail inbox --cursor",
    )
    presented |= {message["message_id"] for message in rest["messages"]}
    if len(rest["messages"]) != 1 or rest["has_more"]:
        raise AssertionError(f"the continuation answered {rest}")
    if read_ids(*ids) != presented or presented != {m["message_id"] for m in sent}:
        raise AssertionError(
            f"after the listing the service holds {read_ids(*ids)} read, presented {presented}"
        )

    # --show-all keeps every message in the selection, so a cursor that is not
    # followed would repeat a page: follow the text continuation line.
    text = aweb(
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
        "mail",
        "inbox",
        "--show-all",
        "--limit",
        "2",
    )
    if text.returncode != 0:
        raise AssertionError(
            f"the text listing exited {text.returncode}: {text.stderr}"
        )
    lines = [
        line
        for line in text.stdout.splitlines()
        if line.startswith("Continue with: aweb mail inbox")
    ]
    if len(lines) != 1:
        raise AssertionError(
            f"the text listing has no continuation line: {text.stdout}"
        )
    continuation = shlex.split(lines[0].removeprefix("Continue with: aweb "))
    for flag, value in (
        ("--identity-home", member["home"]),
        ("--team", member["team_id"]),
        ("--limit", "2"),
    ):
        if (
            flag not in continuation
            or continuation[continuation.index(flag) + 1] != value
        ):
            raise AssertionError(
                f"the continuation line does not repeat {flag} {value}: {lines[0]}"
            )
    if "--show-all" not in continuation or "--cursor" not in continuation:
        raise AssertionError(
            f"the continuation line lacks --show-all or its cursor: {lines[0]}"
        )
    shown = [
        line.strip().removeprefix("Message ID: ")
        for line in text.stdout.splitlines()
        if line.strip().startswith("Message ID: ")
    ]
    if len(shown) != 2:
        raise AssertionError(f"the text page shows {shown}, not two messages")
    page_two = answer(aweb(*continuation, "--json"), "the text continuation line")
    listed = shown + [m["message_id"] for m in page_two["messages"]]
    if listed != [m["message_id"] for m in reversed(sent)] or page_two["has_more"]:
        raise AssertionError(f"the --show-all pages listed {listed}, sent {sent}")
    return dict(member=member, first=first, rest=rest, listed=listed)


def seat_files(home):
    """A grant seat's files as stored: its grant.yaml and its session key's
    did:key, read independently of aweb."""
    result = subprocess.run(
        [
            SERVER_PYTHON,
            "-c",
            "import base64,json,sys,yaml\n"
            "from pathlib import Path\n"
            "from awid.did import did_key_from_signing_key\n"
            "home=Path(sys.argv[1])\n"
            "pem=(home/'grant-signing.key').read_text().splitlines()\n"
            "assert pem[0]=='-----BEGIN ED25519 PRIVATE KEY-----', pem[0]\n"
            "seed=base64.b64decode(''.join(pem[1:-1]))\n"
            "grant=yaml.safe_load((home/'grant.yaml').read_text())\n"
            "print(json.dumps(dict(grant=grant,session_did=did_key_from_signing_key(seed))))",
            str(home),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return answer(result, "grant seat read-back")


def id_grant_mint():
    """A connected resident mints a grant: the seat holds aw's grant home under
    the standing marker, naming the verified service and team key, and the
    server holds the grant for the seat's own session key."""
    member = seat("resident")
    home = ["--json", "--identity-home", member["home"]]
    answer(
        aweb(
            *home,
            "workspace",
            "connect",
            "--service",
            SERVICE,
            "--team",
            member["team_id"],
        ),
        "aweb workspace connect",
    )
    out = WORK / "aweb" / "resident-grant-seat"
    minted = answer(
        aweb(
            *home,
            "--team",
            member["team_id"],
            "id",
            "grant",
            "mint",
            "--scope",
            "mail.read",
            "--ttl",
            "5m",
            "--label",
            "user-paths",
            "--out",
            str(out),
        ),
        "aweb id grant mint",
    )
    if (minted["team_id"], minted["out"], minted["alias"]) != (
        member["team_id"],
        str(out),
        member["alias"],
    ) or (minted["apps"], minted["skipped_apps"]) != ([], []):
        raise AssertionError(f"mint answered {minted}")
    names = sorted(os.listdir(out))
    if names != ["grant-signing.key", "grant.yaml", "standing-home.json"]:
        raise AssertionError(f"the grant seat holds {names}")
    files = seat_files(out)
    grant = files["grant"]
    team = server_row(
        "SELECT team_did_key FROM aweb.teams WHERE team_id = $1", member["team_id"]
    )
    expected = dict(
        grant_id=minted["grant_id"],
        team_id=member["team_id"],
        aweb_url=SERVICE,
        team_did_key=team and team["team_did_key"],
    )
    if {key: grant.get(key) for key in expected} != expected:
        raise AssertionError(f"grant.yaml holds {grant}, want {expected}")
    if (grant["subject"]["alias"], grant["subject"]["did_key"]) != (
        member["alias"],
        member["did"],
    ):
        raise AssertionError(f"grant.yaml names subject {grant['subject']}")
    stored = server_row(
        "SELECT team_id, grant_did_key, scopes, label, revoked_at "
        "FROM aweb.identity_session_grants WHERE grant_id = $1::uuid",
        minted["grant_id"],
    )
    if stored != dict(
        team_id=member["team_id"],
        grant_did_key=files["session_did"],
        scopes=["mail.read"],
        label="user-paths",
        revoked_at=None,
    ):
        raise AssertionError(
            f"the server stores {stored} for the grant, not the seat's session key "
            f"{files['session_did']}"
        )
    return dict(seat=member, mint=minted, grant=grant, stored=stored)


def id_grant_list_show_revoke():
    """A resident lists, shows and revokes its own grant: each answer matches
    the server's stored grant, and the revoke's release is confirmed only
    when the server records the revocation."""
    member = seat("revoker")
    home = ["--json", "--identity-home", member["home"]]
    answer(
        aweb(
            *home,
            "workspace",
            "connect",
            "--service",
            SERVICE,
            "--team",
            member["team_id"],
        ),
        "aweb workspace connect",
    )
    team = ["--team", member["team_id"], "id", "grant"]
    minted = answer(
        aweb(
            *home,
            *team,
            "mint",
            "--scope",
            "mail.read",
            "--out",
            str(WORK / "aweb" / "revoker-grant-seat"),
        ),
        "aweb id grant mint",
    )
    grant_id = minted["grant_id"]
    listed = answer(aweb(*home, *team, "list"), "aweb id grant list")
    if [grant["grant_id"] for grant in listed["grants"]] != [grant_id]:
        raise AssertionError(f"list answered {listed}, not the one minted grant")
    shown = answer(aweb(*home, *team, "show", grant_id), "aweb id grant show")
    stored = server_row(
        "SELECT grant_did_key, scopes, revoked_at "
        "FROM aweb.identity_session_grants WHERE grant_id = $1::uuid",
        grant_id,
    )
    if (
        shown["grant_id"],
        shown["team_id"],
        shown["status"],
        shown["grant_did_key"],
        shown["scopes"],
    ) != (
        grant_id,
        member["team_id"],
        "active",
        stored and stored["grant_did_key"],
        ["mail.read"],
    ) or stored["revoked_at"] is not None:
        raise AssertionError(f"show answered {shown}; the server stores {stored}")
    revoked = answer(
        aweb(*home, *team, "revoke", grant_id, "--expect-subject", member["alias"]),
        "aweb id grant revoke",
    )
    release = revoked["release"]
    if (
        revoked["status"],
        revoked["grant_id"],
        release["effect"],
        release["team_id"],
        release["subject"]["alias"],
        release["subject"]["did"],
        release["target"],
        release["outcome"],
        release["code"],
        release["next_step"],
    ) != (
        "revoked",
        grant_id,
        "revoke_grant",
        member["team_id"],
        member["alias"],
        member["did"],
        {"grant_id": grant_id},
        "confirmed",
        "",
        "",
    ):
        raise AssertionError(f"revoke answered {revoked}")
    after = server_row(
        "SELECT revoked_at FROM aweb.identity_session_grants WHERE grant_id = $1::uuid",
        grant_id,
    )
    if not after or after["revoked_at"] is None:
        raise AssertionError(f"the server stores {after} after a confirmed revoke")
    repeated = answer(
        aweb(*home, *team, "revoke", grant_id), "aweb id grant revoke (repeat)"
    )
    if (repeated["revoked_at"], repeated["release"]["outcome"]) != (
        revoked["revoked_at"],
        "confirmed",
    ):
        raise AssertionError(
            f"a repeated revoke answered {repeated}, not the original revocation"
        )
    return dict(seat=member, list=listed, show=shown, revoke=revoked, stored=after)


def app_tables():
    """The server's app installation state, as counts and digests only."""
    tables = (
        "aweb.team_app_installs",
        "aweb.app_installation_requests",
        "aweb.app_event_subscriptions",
        "aweb.app_install_admin_audit",
    )
    fields = [
        f"(SELECT jsonb_build_object('rows', count(*), 'digest', "
        f"md5(COALESCE(string_agg(row_to_json(t)::text, '' "
        f"ORDER BY row_to_json(t)::text), ''))) FROM {table} t) AS s{index}"
        for index, table in enumerate(tables)
    ]
    return server_row("SELECT " + ", ".join(fields))


def tree(root):
    """Every entry under root with its mode and, for a file, its bytes."""
    root = Path(root)
    return {
        str(path.relative_to(root)): (
            path.stat().st_mode,
            path.read_bytes() if path.is_file() else None,
        )
        for path in root.rglob("*")
    }


def plugin_install_refusals():
    """A connected resident lists no apps. An executable plugin source is
    refused, and so is any install from the resident's own grant seat. Neither
    refusal changes the resident's home, the seat or the server's app state."""
    member = connected("app-resident")
    resident = [
        "--json",
        "--identity-home",
        member["home"],
        "--team",
        member["team_id"],
    ]
    listed = answer(aweb(*resident, "plugin", "list"), "aweb plugin list")
    if listed != {"plugins": []}:
        raise AssertionError(f"a fresh resident lists {listed}")
    seat_home = WORK / "aweb" / "app-resident-grant-seat"
    minted = answer(
        aweb(
            *resident,
            "id",
            "grant",
            "mint",
            "--scope",
            "mail.read",
            "--ttl",
            "5m",
            "--out",
            str(seat_home),
        ),
        "aweb id grant mint",
    )
    refusals = (
        (
            "executable source",
            resident,
            "./aw-notes",
            "executable_plugin_refused",
        ),
        (
            "grant seat",
            ["--json", "--identity-home", str(seat_home)],
            "https://folio.example.test",
            "app_management_denied",
        ),
    )
    evidence = []
    for name, selector, source, code in refusals:
        before = (tree(member["home"]), tree(seat_home), app_tables())
        result = aweb(*selector, "plugin", "install", source)
        if result.returncode != 2:
            raise AssertionError(
                f"{name}: exit {result.returncode}, stdout {result.stdout!r}, "
                f"stderr {result.stderr!r}"
            )
        refused = json.loads(result.stdout)["error"]
        if refused["code"] != code:
            raise AssertionError(f"{name}: refused {refused}, want {code}")
        if (tree(member["home"]), tree(seat_home), app_tables()) != before:
            raise AssertionError(f"{name}: a refused install changed state")
        evidence.append(dict(refusal=name, error=refused, unchanged=True))
    for name in ("app-approvals.json", "plugins", "grants"):
        if (Path(member["home"]) / name).exists():
            raise AssertionError(
                f"the resident home holds {name} with no app installed"
            )
    return dict(seat=member, listed=listed, grant=minted["grant_id"], refusals=evidence)


CASES = {
    "aweb/version/head-build": head_build,
    "aweb/workspace/connect-and-status": workspace_connect_and_status,
    "aweb/init/unsupported-zero-effects": init_unsupported_zero_effects,
    "aweb/encryption-key/setup": encryption_key_setup,
    "aweb/encryption-key/rotate": encryption_key_rotate,
    "aweb/encryption-key/show": encryption_key_show,
    "aweb/mail/show-conversation": mail_show_conversation,
    "aweb/mail/threads": mail_threads,
    "aweb/mail/unread-count": mail_unread_count,
    "aweb/mail/inbox": mail_inbox,
    "aweb/chat/send-and-leave": chat_send_and_leave,
    "aweb/chat/send-and-wait": chat_send_and_wait,
    "aweb/chat/send": chat_send,
    "aweb/id-grant/mint": id_grant_mint,
    "aweb/id-grant/list-show-revoke": id_grant_list_show_revoke,
    "aweb/plugin/install-refusals": plugin_install_refusals,
}


def main(output: Path) -> int:
    output.mkdir(parents=True, exist_ok=True)
    outcomes = []
    for name, case in CASES.items():
        try:
            outcomes.append(dict(case=name, status="PASSED", evidence=case()))
        except Exception as error:
            outcomes.append(dict(case=name, status="FAILED", error=repr(error)))
    (output / "results.json").write_text(
        json.dumps(dict(outcomes=outcomes), indent=2) + "\n"
    )
    return 0 if all(row["status"] == "PASSED" for row in outcomes) else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
