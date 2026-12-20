"""One count per incoming unread message, independent of peer multiplicity."""

import pytest
from test_messages_http import _make_keypair, _signed_identity_headers
from test_mcp_mail_conversation_parity import mail_server  # noqa: F401
from test_participant_identity_migration import seed_thread

__all__ = ["mail_server"]


@pytest.mark.asyncio
async def test_total_unread_is_distinct_scoped_historical_and_read_only(mail_server):
    env, db = mail_server, mail_server.db
    cid, mids = await seed_thread(env, "mail")
    await seed_thread(env, "mail")
    await db.execute(
        """INSERT INTO {{tables.conversation_participants}}
        (conversation_id,did,alias,transport_hint) VALUES ($1,'did:aw:third','third','local')""",
        cid,
    )
    await db.execute(
        """INSERT INTO {{tables.messages}} (from_did,to_did,body,conversation_id)
        VALUES ($1,$2,'own send',$3),($2,$4,'already read',$3)""",
        env.pilot_did,
        env.human_stable,
        cid,
        env.pilot_stable,
    )
    await db.execute(
        "UPDATE {{tables.messages}} SET read_at=now() WHERE body='already read'"
    )
    headers = _signed_identity_headers(
        env.pilot_key, env.pilot_did, env.pilot_stable, b""
    )
    before = [
        dict(r)
        for r in await db.fetch_all(
            "SELECT * FROM {{tables.messages}} ORDER BY message_id"
        )
    ]
    count = await env.client.get("/v1/messages/unread-count", headers=headers)
    assert count.status_code == 200, count.text
    assert count.json() == {"unread_count": 2}
    peers = await env.client.get(
        "/v1/conversations/unread-counts",
        params=[
            ("participant_did", env.human_stable),
            ("participant_did", "did:aw:third"),
        ],
        headers=headers,
    )
    assert sum(row["unread_count"] for row in peers.json()["counts"]) == 3
    key, _, did = _make_keypair()
    outsider = await env.client.get(
        "/v1/messages/unread-count", headers=_signed_identity_headers(key, did, "", b"")
    )
    assert outsider.status_code == 200 and outsider.json() == {"unread_count": 0}, (
        outsider.text
    )
    assert [
        dict(r)
        for r in await db.fetch_all(
            "SELECT * FROM {{tables.messages}} ORDER BY message_id"
        )
    ] == before
    for _ in range(2):
        ack = await env.client.post(f"/v1/messages/{mids[0]}/ack", headers=headers)
        assert ack.status_code == 200, ack.text
        after = await env.client.get("/v1/messages/unread-count", headers=headers)
        assert after.json() == {"unread_count": 1}
