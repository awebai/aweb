"""A revocations page reads only its own rows, however long the team's history.

The list covers every team ever created under a name and pages by
(revoked_at, id).
The route's own page SQL is observed from a product-built team, then run over
a disposable relation created LIKE team_certificates INCLUDING INDEXES, so it
carries the schema's real indexes, holding a history of two sizes ten times
apart. A plan control, not a product write: only the distribution matters.
The page's buffer work must stay small and must not grow with the history.
"""

import json

import httpx
import pytest
from awid.did import did_from_public_key
from awid.signing import canonical_json_bytes, sign_message
from awid_service.testing import REGISTRY_URL, running_registry
from nacl.signing import SigningKey

DOMAIN = "history.example"
NAME = "ops"
SMALL, LARGE = 2_000, 20_000


def _did_key(key: SigningKey) -> str:
    return did_from_public_key(bytes(key.verify_key))


def _certificate(team_key: SigningKey, certificate_id: str) -> dict:
    cert = {
        "version": 1,
        "certificate_id": certificate_id,
        "team_id": f"{NAME}:{DOMAIN}",
        "team_did_key": _did_key(team_key),
        "member_did_key": _did_key(SigningKey.generate()),
        "alias": certificate_id,
        "lifetime": "persistent",
        "issued_at": "2026-01-01T00:00:00Z",
    }
    cert["signature"] = sign_message(bytes(team_key), canonical_json_bytes(cert))
    return cert


async def _observed_page_sql(registry, monkeypatch):
    """The SQL the route runs for a page after the first, with its arguments."""
    team_key = SigningKey.generate()
    await registry.add_team(f"{NAME}:{DOMAIN}", _did_key(team_key))
    for certificate_id in ("first", "second"):
        await registry.add_certificate(
            _certificate(team_key, certificate_id), team_key=team_key
        )
        await registry.revoke(certificate_id)
    db = registry.db
    calls = []
    fetch_all = db.fetch_all

    async def record(query, *args):
        if "{{tables.team_certificates}}" in query and "revoked_at" in query:
            calls.append((query, args))
        return await fetch_all(query, *args)

    path = f"/v1/namespaces/{DOMAIN}/teams/{NAME}/revocations"
    async with httpx.AsyncClient(
        transport=registry.transport, base_url=REGISTRY_URL
    ) as client:
        first = await client.get(path, params={"limit": 1})
        assert first.status_code == 200, first.text
        with monkeypatch.context() as observe:
            observe.setattr(db, "fetch_all", record)
            second = await client.get(
                path, params={"limit": 1, "cursor": first.json()["next_cursor"]}
            )
        assert second.status_code == 200, second.text
        assert [r["certificate_id"] for r in second.json()["revocations"]] == ["second"]
    assert len(calls) == 1, calls
    query, args = calls[0]
    # The page's parameters: domain, name, the cursor pair, then the limit.
    assert args[:2] == (DOMAIN, NAME) and len(args) == 5, args
    return query


async def _page_buffers(db, conn, team_uuid, query, rows):
    """Buffers the route's page SQL touches over `rows` revoked rows."""
    await conn.execute("DROP TABLE IF EXISTS ctl_history")
    create = db.prepare_query(
        "CREATE TEMP TABLE ctl_history"
        " (LIKE {{tables.team_certificates}} INCLUDING DEFAULTS INCLUDING INDEXES)"
    )
    await conn.execute(create)  # nonliteral-call: the schema's table, as a temp copy
    await conn.execute(
        """
        INSERT INTO ctl_history (team_uuid, certificate_id, member_did_key, alias,
                                 revoked_at, revoked_domain, revoked_team_name)
        SELECT $1, 'c-' || n, 'did:key:zhistory' || n, 'a' || n,
               now() - (n || ' milliseconds')::interval, $2, $3
        FROM generate_series(1, $4::int) n
        """,
        team_uuid,
        DOMAIN,
        NAME,
        rows,
    )
    await conn.execute("ANALYZE ctl_history")
    # An early page: its cursor is the 200th row of the history.
    cursor = await conn.fetchrow(
        "SELECT revoked_at, id FROM ctl_history ORDER BY revoked_at, id OFFSET 199 LIMIT 1"
    )
    page = db.prepare_query(
        query.replace("{{tables.team_certificates}}", "ctl_history")
    )
    plan = (
        await conn.fetchval(  # nonliteral-call: EXPLAIN the observed revocations page
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + page,
            DOMAIN,
            NAME,
            cursor["revoked_at"],
            cursor["id"],
            201,
        )
    )
    top = (json.loads(plan) if isinstance(plan, str) else plan)[0]["Plan"]
    assert top["Actual Rows"] == 201, top
    return sum(
        top.get(field, 0)
        for field in (
            "Shared Hit Blocks",
            "Shared Read Blocks",
            "Local Hit Blocks",
            "Local Read Blocks",
        )
    )


@pytest.mark.asyncio
async def test_a_revocations_page_does_not_read_the_rest_of_the_history(
    test_db_factory, monkeypatch
):
    database = await test_db_factory.create_db(suffix="revocation_page_plan")
    async with running_registry(database.config.get_dsn()) as registry:
        query = await _observed_page_sql(registry, monkeypatch)
        team_uuid = await registry.db.fetch_value(
            "SELECT team_uuid FROM {{tables.teams}} WHERE domain = $1 AND name = $2",
            DOMAIN,
            NAME,
        )
        async with registry.db.acquire() as conn:
            small = await _page_buffers(registry.db, conn, team_uuid, query, SMALL)
            large = await _page_buffers(registry.db, conn, team_uuid, query, LARGE)

    # One page of 201 rows: a handful of index and heap pages at either size,
    # and one lookup for each row, for its replaced_by.
    assert large <= small + 5, (small, large)
    assert large < 100 + 201, (small, large)
