"""A continued chat send reads its recipients' facts set-based (aweb-aegq.4.23).

The statements a send runs do not grow with the session's participants, and
every per-recipient decision is the one the per-recipient reads made: the
same refusal, with the same status and message, at the same recipient.
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from pgdbm import AsyncDatabaseManager
from pgdbm.core import TransactionManager

from aweb.auth_context import MessagingAuth
from aweb.identity_auth_deps import get_messaging_auth
from did_key_fixtures import named_did_key
from member_rows import member_name_prefix
from test_chat_http import _build_test_app

TEAM = "backend:acme.com"
_METHODS = (
    "execute",
    "execute_many",
    "executemany",
    "fetch_all",
    "fetch_one",
    "fetch_val",
    "fetch_value",
)


class _Statements:
    """Counts every statement the database managers and transactions run."""

    def __init__(self, monkeypatch):
        self.recording = False
        self.count = 0
        for cls in (AsyncDatabaseManager, TransactionManager):
            for name in _METHODS:
                if not hasattr(cls, name):
                    continue

                def wrap(original):
                    async def observed(manager, sql, *args, **kwargs):
                        if self.recording:
                            self.count += 1
                        return await original(manager, sql, *args, **kwargs)

                    return observed

                monkeypatch.setattr(cls, name, wrap(getattr(cls, name)))


async def _team(db) -> None:
    await db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'backend', $2)
        """,
        TEAM,
        named_did_key("zSetReadsTeam"),
    )


async def _member(
    db,
    session_id,
    alias: str,
    *,
    inbound_mode: str = "open",
    human: bool = False,
    retired: bool = False,
    did_aw: str | None = None,
) -> None:
    did_key = named_did_key(f"zSetReads{alias}")
    # A row whose stable DID is not a did:aw has no readable inbound policy;
    # it takes part by its key.
    stable = did_aw if did_aw is not None else f"did:aw:{alias}"
    participant = stable if stable.startswith("did:aw:") else did_key
    await db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_aw, did_key, alias, address, inbound_mode,
             did_aw_verified_key, name_prefix, agent_type, human_verified_key, deleted_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $4, $8, $9, $10, $11)
        """,
        uuid4(),
        TEAM,
        stable,
        did_key,
        alias,
        f"acme.com/{alias}",
        inbound_mode,
        member_name_prefix(alias),
        "human" if human else "agent",
        did_key if human else None,
        datetime.now(timezone.utc) if retired else None,
    )
    await db.execute(
        "INSERT INTO {{tables.chat_participants}} (session_id, did, alias) VALUES ($1, $2, $3)",
        session_id,
        participant,
        alias,
    )


async def _session(db) -> object:
    session_id = uuid4()
    await db.execute(
        "INSERT INTO {{tables.chat_sessions}} (session_id, created_by) VALUES ($1, 'alice')",
        session_id,
    )
    await db.execute(
        "INSERT INTO {{tables.chat_participants}} (session_id, did, alias) VALUES ($1, 'did:aw:alice', 'alice')",
        session_id,
    )
    return session_id


def _app(db):
    app = _build_test_app(db, AsyncMock())

    async def _alice():
        return MessagingAuth(
            did_key=named_did_key("z6MkAliceCurrent"),
            did_aw="did:aw:alice",
            address="acme.com/alice",
        )

    app.dependency_overrides[get_messaging_auth] = _alice
    return app


async def _send(app, session_id):
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        return await client.post(
            f"/v1/chat/sessions/{session_id}/messages", json={"body": "hello"}
        )


@pytest.mark.asyncio
async def test_a_send_runs_the_same_statements_at_any_participant_count(
    aweb_cloud_db, monkeypatch
):
    db = aweb_cloud_db.aweb_db
    await _team(db)
    app = _app(db)
    statements = _Statements(monkeypatch)
    counts = {}
    for size in (2, 20, 200):
        session_id = await _session(db)
        for n in range(size - 1):
            await _member(db, session_id, f"p{size}x{n:03d}")
        statements.count = 0
        statements.recording = True
        response = await _send(app, session_id)
        statements.recording = False
        assert response.status_code == 200, response.text
        counts[size] = statements.count
    assert counts[2] == counts[20] == counts[200], counts


# Each group has one recipient that fails, between two that do not, so a
# set read that misattributed one recipient's rows to another would answer
# differently. The expected answers are the per-recipient reads' answers.
REFUSALS = {
    "unreadable inbound policy": (
        {"did_aw": "bravo-legacy"},
        403,
        {
            "detail": "Recipient inbound policy is unavailable. Ask the recipient to reconnect or the server operator to check the recipient's policy.",
            "reason": "recipient_policy_rejected",
        },
    ),
    "contacts-only inbound policy": (
        {"inbound_mode": "contacts_only"},
        403,
        {
            "detail": "Recipient only accepts messages from exact active contacts. Ask the recipient to add your exact address as a contact or check their inbound policy.",
            "reason": "recipient_policy_rejected",
        },
    ),
    "retired human": (
        {"human": True, "retired": True},
        410,
        {
            "detail": {
                "code": "participant_retired",
                "message": "bravo has moved; start a new mail to bravo in backend:acme.com",
            }
        },
    ),
    "live verified human": (
        {"human": True},
        422,
        {
            "detail": "bravo is a person; aweb reaches people by mail: aw mail send --to bravo"
        },
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("case", sorted(REFUSALS))
async def test_one_failing_recipient_in_a_group_is_refused_as_before(
    aweb_cloud_db, case
):
    db = aweb_cloud_db.aweb_db
    await _team(db)
    session_id = await _session(db)
    attributes, status, body = REFUSALS[case]
    await _member(db, session_id, "amber")
    await _member(db, session_id, "bravo", **attributes)
    await _member(db, session_id, "cyan")
    response = await _send(_app(db), session_id)
    assert (response.status_code, response.json()) == (status, body)


@pytest.mark.asyncio
async def test_every_verified_human_in_a_group_is_named_in_order(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    await _team(db)
    session_id = await _session(db)
    await _member(db, session_id, "amber", human=True)
    await _member(db, session_id, "bravo")
    await _member(db, session_id, "cyan", human=True)
    response = await _send(_app(db), session_id)
    assert (response.status_code, response.json()) == (
        422,
        {
            "detail": "amber, cyan are people; aweb reaches people by mail: aw mail send --to amber"
        },
    )


@pytest.mark.asyncio
async def test_a_group_with_no_failing_recipient_is_delivered(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    await _team(db)
    session_id = await _session(db)
    for alias in ("amber", "bravo", "cyan"):
        await _member(db, session_id, alias)
    response = await _send(_app(db), session_id)
    assert response.status_code == 200, response.text
    assert response.json()["delivered"] is True


@pytest.mark.asyncio
async def test_the_agent_chat_check_reads_every_recipients_kind_at_once(
    aweb_cloud_db, monkeypatch
):
    """Without locked rows, the check reads each recipient's kind: a verified
    human by its stable DID and one by its key alone are both refused and
    named in order, in one statement."""
    from aweb.messaging.chat_policy import HumanChatRefused, require_agent_chat

    db = aweb_cloud_db.aweb_db
    await _team(db)
    session_id = await _session(db)
    await _member(db, session_id, "amber", human=True)
    await _member(db, session_id, "bravo")
    await _member(db, session_id, "cyan", human=True)

    class _Db:
        def get_manager(self, name="aweb"):
            return db

    recipients = [
        {"did_aw": "did:aw:amber", "alias": "amber"},
        {"did_aw": "did:aw:bravo", "alias": "bravo"},
        {"did_key": named_did_key("zSetReadscyan"), "alias": "cyan"},
    ]
    statements = _Statements(monkeypatch)
    statements.recording = True
    with pytest.raises(HumanChatRefused) as refused:
        await require_agent_chat(_Db(), recipients)
    statements.recording = False
    assert refused.value.recipients == ["amber", "cyan"]
    assert statements.count == 1
