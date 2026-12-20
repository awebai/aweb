"""Committed feed effects of signed AWID revocations on PostgreSQL."""

import asyncio
from uuid import uuid4

import asyncpg
import pytest
from pgdbm import QueryError

from conftest import controller_keypair, send_controller_request
from rotation_race_harness import _blocked_backend
from test_attestation_record_routes import (
    BASE,
    _team_key,
    _team_with_records,
    register_certificate,
)
from test_certificates import _signed_certificate_blob
from test_rotation_member_certificates import (
    _old_certificate,
    _replacement,
    _rotate_with,
)


_APPEND_ABORT = "standing feed test aborted the first append"
_APPEND_LOCK = 71938522
_CERTIFICATES = "awid.team_certificates"
_FEED_ENTRIES = "awid.standing_feed_entries"
_FEED_HEAD = "awid.standing_feed_head"
_CONTROL_ENTRIES = "awid.test_feed_entries"
_CONTROL_HEAD = "awid.test_feed_head"


async def _revoke(env, certificate_id, *, signer=None, team="base"):
    return await send_controller_request(
        env,
        "POST",
        f"/v1/namespaces/local/teams/{team}/certificates/revoke",
        {
            "domain": "local",
            "operation": "revoke_certificate",
            "team_name": team,
            "certificate_id": certificate_id,
        },
        {"certificate_id": certificate_id},
        signer=signer or env.team,
    )


async def _committed_feed_count(db):
    # Read the persisted append from a separate connection. Before the feed
    # migration there are no committed appends for a signed revocation.
    if await db.fetch_value("SELECT to_regclass('awid.standing_feed_entries')") is None:
        return 0
    return await db.fetch_value("SELECT count(*) FROM awid.standing_feed_entries")


@pytest.mark.asyncio
async def test_signed_revoke_appends_exactly_once_and_refusals_do_not_append(
    controller_app,
):
    env = controller_app
    certificate_id = (await register_certificate(env))["certificate_id"]
    before = await _committed_feed_count(env.db)

    missing = await _revoke(env, str(uuid4()))
    denied = await _revoke(env, certificate_id, signer=controller_keypair())
    assert missing.status_code == 404, missing.text
    assert denied.status_code == 403, denied.text
    assert await _committed_feed_count(env.db) == before

    revoked = await _revoke(env, certificate_id)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["revoked"] is True
    after = await _committed_feed_count(env.db)

    repeated = await _revoke(env, certificate_id)
    assert repeated.status_code == 409, repeated.text
    assert await _committed_feed_count(env.db) == after
    assert after == before + 1, "signed revocation committed without a feed append"
    assert await env.db.fetch_value(
        "SELECT handle FROM awid.standing_feed_entries ORDER BY position DESC LIMIT 1"
    ) == await _standing_handle(env.db, certificate_id)


async def _register_peer(env):
    signer = controller_keypair()
    member = controller_keypair()
    certificate_id = str(uuid4())
    root = BASE.removesuffix("/base")
    created = await send_controller_request(
        env,
        "POST",
        root,
        {
            "domain": "local",
            "operation": "create_team",
            "name": "peer",
            "team_did_key": signer[1],
        },
        {"name": "peer", "team_did_key": signer[1], "visibility": "public"},
    )
    assert created.status_code == 200, created.text
    registered = await send_controller_request(
        env,
        "POST",
        f"{root}/peer/certificates",
        {
            "domain": "local",
            "operation": "register_certificate",
            "team_name": "peer",
            "certificate_id": certificate_id,
        },
        {
            "certificate_id": certificate_id,
            "member_did_key": member[1],
            "alias": "member",
            "identity_scope": "local",
            "certificate": _signed_certificate_blob(
                signer[0],
                certificate_id=certificate_id,
                team_id="peer:local",
                team_did_key=signer[1],
                member_did_key=member[1],
                alias="member",
                lifetime="local",
            ),
        },
        signer=signer,
    )
    assert registered.status_code == 200, registered.text
    return certificate_id, signer


async def _install_append_pause(
    db, *, first_id, abort_first, entries=_FEED_ENTRIES, certificates=_CERTIFICATES
):
    assert await db.fetch_value("SELECT to_regclass($1)", entries), (
        "the durable standing feed append table is missing"
    )
    # Mark only the transaction that updated this exact certificate. SET
    # LOCAL is cleared on commit or rollback even with a pooled connection.
    await db.execute(
        """
        CREATE FUNCTION awid.test_mark_first_revoke() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.certificate_id = TG_ARGV[0] AND NEW.revoked_at IS NOT NULL THEN
                PERFORM set_config('awid.test_first_revoke', 'yes', true);
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    await db.execute(
        f"""
        CREATE TRIGGER test_mark_first_revoke
        AFTER UPDATE OF revoked_at ON {certificates}
        FOR EACH ROW EXECUTE FUNCTION awid.test_mark_first_revoke('{first_id}')
        """
    )
    # The trigger can hold or abort an actual insert. It takes no feed head
    # lock and cannot serialize two writers on behalf of the product.
    await db.execute(
        f"""
        CREATE FUNCTION awid.test_pause_standing_feed_append() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF current_setting('awid.test_first_revoke', true) = 'yes' THEN
                PERFORM pg_advisory_xact_lock({_APPEND_LOCK}::bigint);
                IF TG_ARGV[0] = 'abort' THEN
                    RAISE EXCEPTION '{_APPEND_ABORT}';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    action = "abort" if abort_first else "commit"
    await db.execute(
        f"""
        CREATE TRIGGER test_standing_feed_append_pause
        AFTER INSERT ON {entries}
        FOR EACH ROW EXECUTE FUNCTION
            awid.test_pause_standing_feed_append('{action}')
        """
    )


async def _await_feed_head_wait(db, *, first_pid, second, head=_FEED_HEAD):
    async with asyncio.timeout(10):
        while not second.done():
            row = await db.fetch_one(
                """
                SELECT query, wait_event
                FROM pg_stat_activity
                WHERE datname = current_database()
                  AND wait_event_type = 'Lock'
                  AND $1 = ANY(pg_blocking_pids(pid))
                """,
                first_pid,
            )
            if row is not None:
                query = row["query"].lower().replace('"', "")
                assert row["wait_event"] in {"transactionid", "tuple"}, row
                assert head in query and (
                    "for update" in query or query.lstrip().startswith("update ")
                ), row
                return
            await asyncio.sleep(0.01)
        await second
        raise AssertionError("second writer finished without waiting on the feed head")


async def _revoke_first(env, certificate_id):
    try:
        return await _revoke(env, certificate_id)
    except (asyncpg.RaiseError, QueryError) as exc:
        cause = exc.__cause__ if isinstance(exc, QueryError) else exc
        if not isinstance(cause, asyncpg.RaiseError) or cause.message != _APPEND_ABORT:
            raise
        return None


async def _standing_handle(db, certificate_id):
    handle = await db.fetch_value(
        """
        SELECT standing_handle FROM {{tables.team_certificates}}
        WHERE certificate_id = $1
        """,
        certificate_id,
    )
    assert isinstance(handle, bytes) and len(handle) == 16
    return handle


async def _entries(db):
    rows = await db.fetch_all(
        "SELECT position, handle FROM awid.standing_feed_entries ORDER BY position"
    )
    return [(row["position"], row["handle"]) for row in rows]


async def _is_revoked(db, certificate_id):
    result = await db.fetch_value(
        """
        SELECT revoked_at IS NOT NULL FROM {{tables.team_certificates}}
        WHERE certificate_id = $1
        """,
        certificate_id,
    )
    assert result is not None
    return result


@pytest.mark.asyncio
@pytest.mark.parametrize("abort", [False, True], ids=["commit", "append-abort"])
async def test_replacement_revokes_the_exact_handle_and_allocates_its_successor(
    controller_app, abort
):
    env = controller_app
    custodian, custody, person = await _team_with_records(env)
    old = await _old_certificate(env)
    old_id = old["certificate_id"]
    old_handle = await _standing_handle(env.db, old_id)
    new = controller_keypair()
    member = _replacement(old, new)
    successor = member["custody"]["record"]["certificate_id"]
    initial = await _entries(env.db)

    if abort:
        await _install_append_pause(env.db, first_id=old_id, abort_first=True)
        with pytest.raises(asyncpg.RaiseError, match=_APPEND_ABORT):
            await _rotate_with(env, new, custodian, custody, person, [member])
        assert await _entries(env.db) == initial
        assert await _is_revoked(env.db, old_id) is False
        assert await _team_key(env) == env.team[1]
        assert (
            await env.db.fetch_value(
                "SELECT certificate_id FROM {{tables.team_certificates}} WHERE certificate_id = $1",
                successor,
            )
            is None
        )
        return

    rotated = await _rotate_with(env, new, custodian, custody, person, [member])
    assert rotated.status_code == 200, rotated.text
    assert await _is_revoked(env.db, old_id) is True
    assert await _is_revoked(env.db, successor) is False
    recorded_at = await env.db.fetch_value(
        "SELECT revoked_at FROM {{tables.team_certificates}} WHERE certificate_id = $1",
        old_id,
    )
    status = await env.client.get(f"{BASE}/certificates/{old_id}/status")
    assert status.status_code == 200, status.text
    assert status.json()["status"] == "revoked"
    assert status.json()["revoked_at"] == recorded_at.isoformat()
    next_position = initial[-1][0] + 1 if initial else 1
    assert await _entries(env.db) == [*initial, (next_position, old_handle)]
    assert await _standing_handle(env.db, successor) != old_handle


@pytest.mark.asyncio
@pytest.mark.parametrize("abort_first", [False, True], ids=["two-commits", "rollback"])
async def test_signed_revokes_share_a_commit_safe_prefix(controller_app, abort_first):
    env = controller_app
    first_id = (await register_certificate(env))["certificate_id"]
    second_id, peer_signer = await _register_peer(env)
    await _install_append_pause(env.db, first_id=first_id, abort_first=abort_first)
    initial_entries = await _entries(env.db)
    next_position = initial_entries[-1][0] + 1 if initial_entries else 1
    first_handle = await _standing_handle(env.db, first_id)
    second_handle = await _standing_handle(env.db, second_id)
    assert first_handle != second_handle

    async with asyncio.TaskGroup() as tasks:
        async with env.db.transaction() as gate:
            await gate.fetch_value(
                "SELECT pg_advisory_xact_lock($1::bigint)", _APPEND_LOCK
            )
            gate_pid = await gate.fetch_value("SELECT pg_backend_pid()")
            first = tasks.create_task(_revoke_first(env, first_id))
            first_pid = await _blocked_backend(
                env.db, blocked_by=gate_pid, request=first
            )
            second = tasks.create_task(
                _revoke(env, second_id, signer=peer_signer, team="peer")
            )
            await _await_feed_head_wait(env.db, first_pid=first_pid, second=second)

            assert await _entries(env.db) == initial_entries
            assert await _is_revoked(env.db, first_id) is False
            assert await _is_revoked(env.db, second_id) is False

    second_response = second.result()
    assert second_response.status_code == 200, second_response.text
    assert await _is_revoked(env.db, second_id) is True
    first_response = first.result()
    if abort_first:
        assert first_response is None or first_response.status_code >= 500
        assert await _is_revoked(env.db, first_id) is False
        assert await _entries(env.db) == [
            *initial_entries,
            (next_position, second_handle),
        ]
    else:
        assert first_response is not None
        assert first_response.status_code == 200, first_response.text
        assert await _is_revoked(env.db, first_id) is True
        assert await _entries(env.db) == [
            *initial_entries,
            (next_position, first_handle),
            (next_position + 1, second_handle),
        ]


async def _control_append(db, *, certificate_id, position, lock_head):
    async with db.transaction() as tx:
        await tx.execute(
            """
            UPDATE awid.test_feed_certificates SET revoked_at = now()
            WHERE certificate_id = $1
            """,
            certificate_id,
        )
        if lock_head:
            await tx.fetch_value("SELECT id FROM awid.test_feed_head FOR UPDATE")
        await tx.execute("INSERT INTO awid.test_feed_entries VALUES ($1)", position)


@pytest.mark.asyncio
@pytest.mark.parametrize("lock_head", [True, False], ids=["head-lock", "head-bypassed"])
async def test_postgresql_wait_witness_discriminates_the_head_path(
    controller_app, lock_head
):
    """Check that the lock observer distinguishes the gate on isolated tables."""
    env = controller_app
    first_id, second_id = str(uuid4()), str(uuid4())
    await env.db.execute(
        """
        CREATE TABLE awid.test_feed_certificates (
            certificate_id text PRIMARY KEY, revoked_at timestamptz
        )
        """
    )
    await env.db.execute(
        "INSERT INTO awid.test_feed_certificates (certificate_id) VALUES ($1), ($2)",
        first_id,
        second_id,
    )
    await env.db.execute(
        "CREATE TABLE awid.test_feed_entries (position bigint PRIMARY KEY)"
    )
    await env.db.execute("CREATE TABLE awid.test_feed_head (id bigint PRIMARY KEY)")
    await env.db.execute("INSERT INTO awid.test_feed_head VALUES (1)")
    await _install_append_pause(
        env.db,
        first_id=first_id,
        abort_first=False,
        entries=_CONTROL_ENTRIES,
        certificates="awid.test_feed_certificates",
    )

    async with asyncio.TaskGroup() as tasks:
        async with env.db.transaction() as gate:
            await gate.fetch_value(
                "SELECT pg_advisory_xact_lock($1::bigint)", _APPEND_LOCK
            )
            gate_pid = await gate.fetch_value("SELECT pg_backend_pid()")
            first = tasks.create_task(
                _control_append(
                    env.db, certificate_id=first_id, position=1, lock_head=True
                )
            )
            first_pid = await _blocked_backend(
                env.db, blocked_by=gate_pid, request=first
            )
            second = tasks.create_task(
                _control_append(
                    env.db, certificate_id=second_id, position=2, lock_head=lock_head
                )
            )
            if lock_head:
                await _await_feed_head_wait(
                    env.db, first_pid=first_pid, second=second, head=_CONTROL_HEAD
                )
            else:
                with pytest.raises(AssertionError, match="finished without waiting"):
                    await _await_feed_head_wait(
                        env.db, first_pid=first_pid, second=second, head=_CONTROL_HEAD
                    )
                assert (
                    await env.db.fetch_value(
                        "SELECT position FROM awid.test_feed_entries"
                    )
                    == 2
                )
            assert not first.done()
