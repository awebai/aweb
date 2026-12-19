"""Signed certificate registration across namespace and key authority changes."""

import asyncio

import pytest

from conftest import controller_keypair, send_controller_request
from rotation_race_harness import _blocked_backend
from test_controller_request_v2_http import certificate_body
from test_team_routes import _register_member_address


_BASE = "/v1/namespaces/local/teams/base"
_RETIREMENT_LOCK = 71938523


async def _register(env, body):
    return await send_controller_request(
        env,
        "POST",
        f"{_BASE}/certificates",
        {
            "domain": "local",
            "operation": "register_certificate",
            "team_name": "base",
            "certificate_id": body["certificate_id"],
        },
        body,
        signer=env.team,
    )


async def _retire_namespace(env):
    return await send_controller_request(
        env,
        "DELETE",
        "/v1/namespaces/local",
        {"domain": "local", "operation": "delete_namespace"},
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("registration_first", "repeatable_read"),
    [
        pytest.param(True, False, id="register-first"),
        pytest.param(False, False, id="retire-first"),
        pytest.param(True, True, id="register-first-repeatable-read-default"),
        pytest.param(False, True, id="retire-first-repeatable-read-default"),
    ],
)
async def test_namespace_retirement_orders_certificate_registration(
    controller_app, shared_test_pool, registration_first, repeatable_read
):
    env = controller_app
    if repeatable_read:
        # Reconnect only this test's disposable pool so
        # both actual route transactions inherit the new default.
        shared_test_pool.set_connect_args(
            env.db.config.get_dsn(),
            server_settings={
                **env.db.config.get_server_settings(),
                "default_transaction_isolation": "repeatable read",
            },
        )
        await shared_test_pool.expire_connections()
        assert (
            await env.db.fetch_value("SHOW transaction_isolation") == "repeatable read"
        )

    body = certificate_body(env)
    certificate_id = body["certificate_id"]
    namespace = await env.db.fetch_value(
        "SELECT namespace_id FROM {{tables.dns_namespaces}} WHERE domain = 'local'"
    )

    # The first route alone enters the advisory pause. It cannot provide the
    # production namespace lock whose acquisition the competing query proves.
    await env.db.execute(
        """
        CREATE FUNCTION awid.test_pause_namespace_retirement() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM pg_advisory_xact_lock(TG_ARGV[0]::bigint);
            RETURN NEW;
        END;
        $$
        """
    )
    if registration_first:
        event = "AFTER INSERT ON awid.team_certificates"
        condition = f"NEW.certificate_id = '{certificate_id}'"
    else:
        event = "BEFORE UPDATE OF deleted_at ON awid.teams"
        condition = "OLD.domain = 'local' AND OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL"
    await env.db.execute(
        f"""
        CREATE TRIGGER test_pause_namespace_retirement {event}
        FOR EACH ROW WHEN ({condition})
        EXECUTE FUNCTION awid.test_pause_namespace_retirement('{_RETIREMENT_LOCK}')
        """
    )

    async with asyncio.TaskGroup() as tasks:
        async with env.db.transaction() as gate:
            await gate.fetch_value(
                "SELECT pg_advisory_xact_lock($1::bigint)", _RETIREMENT_LOCK
            )
            gate_pid = await gate.fetch_value("SELECT pg_backend_pid()")
            if registration_first:
                registration = tasks.create_task(_register(env, body))
                first = registration
            else:
                retirement = tasks.create_task(_retire_namespace(env))
                first = retirement
            first_pid = await _blocked_backend(
                env.db, blocked_by=gate_pid, request=first
            )
            if registration_first:
                retirement = tasks.create_task(_retire_namespace(env))
                second = retirement
            else:
                registration = tasks.create_task(_register(env, body))
                second = registration
            second_pid = await _blocked_backend(
                env.db, blocked_by=first_pid, request=second
            )
            waiter = await env.db.fetch_one(
                "SELECT query, wait_event FROM pg_stat_activity WHERE pid = $1",
                second_pid,
            )

    registered = registration.result()
    retired = retirement.result()
    persisted = await env.db.fetch_one(
        """
        SELECT t.deleted_at AS team_deleted_at, tc.certificate_id, tc.revoked_at
        FROM {{tables.teams}} t
        LEFT JOIN {{tables.team_certificates}} tc
            ON t.team_uuid = tc.team_uuid AND tc.certificate_id = $1
        WHERE t.domain = 'local' AND t.name = 'base'
        """,
        certificate_id,
    )
    namespace_deleted = await env.db.fetch_value(
        "SELECT deleted_at IS NOT NULL FROM {{tables.dns_namespaces}} WHERE namespace_id = $1",
        namespace,
    )
    outcome = (registered.status_code, retired.status_code, namespace_deleted)
    assert waiter["wait_event"] in {"transactionid", "tuple"}, waiter
    if registration_first:
        assert outcome == (200, 409, False), (outcome, waiter)
        assert retired.json()["detail"] == "Namespace has active certificates"
        assert persisted["team_deleted_at"] is None
        assert persisted["revoked_at"] is None
        assert persisted["certificate_id"] == certificate_id
    else:
        assert outcome == (404, 200, True), (outcome, waiter)
        assert persisted["team_deleted_at"] is not None
        assert persisted["certificate_id"] is None
        assert (
            await env.db.fetch_value(
                "SELECT count(*) FROM {{tables.team_certificates}} WHERE certificate_id = $1",
                certificate_id,
            )
            == 0
        )
    assert "awid.dns_namespaces" in waiter["query"].lower().replace('"', ""), waiter


async def _rotate(env, expected_key, new_key):
    response = await send_controller_request(
        env,
        "POST",
        f"{_BASE}/rotate",
        {
            "domain": "local",
            "operation": "rotate_team_key",
            "name": "base",
            "expected_team_did_key": expected_key,
            "new_team_did_key": new_key,
        },
        {"expected_team_did_key": expected_key, "new_team_did_key": new_key},
    )
    assert response.status_code == 200, response.text
    return response.json()["key_changed"]


@pytest.mark.asyncio
@pytest.mark.parametrize("key_return", [True, False], ids=["key-return", "same-key"])
async def test_registration_rechecks_the_observed_key_tenure(
    controller_app, key_return
):
    env = controller_app
    member = controller_keypair()
    stable_id = await _register_member_address(
        env.client, *env.controller, "local", "agent", *member
    )
    body = certificate_body(env, member=member, did_aw=stable_id, address="local/agent")

    async with asyncio.TaskGroup() as tasks:
        async with env.db.transaction() as gate:
            # Pause the actual address check after the controller observation
            # and before any authority locks in registration.
            await gate.execute(
                "LOCK TABLE {{tables.public_addresses}} IN ACCESS EXCLUSIVE MODE"
            )
            gate_pid = await gate.fetch_value("SELECT pg_backend_pid()")
            registration = tasks.create_task(_register(env, body))
            waiting_pid = await _blocked_backend(
                env.db, blocked_by=gate_pid, request=registration
            )
            waiter = await env.db.fetch_one(
                "SELECT query, wait_event FROM pg_stat_activity WHERE pid = $1",
                waiting_pid,
            )
            assert waiter["wait_event"] == "relation", waiter
            assert "public_addresses" in waiter["query"], waiter

            async with asyncio.timeout(10):
                current_key = env.team[1]
                if key_return:
                    intermediate_key = controller_keypair()[1]
                    assert await _rotate(env, current_key, intermediate_key) is True
                    current_key = intermediate_key
                assert await _rotate(env, current_key, env.team[1]) is key_return

    result = registration.result()
    stored = await env.db.fetch_value(
        "SELECT certificate_id FROM {{tables.team_certificates}} WHERE certificate_id = $1",
        body["certificate_id"],
    )
    if key_return:
        assert result.status_code == 409, result.text
        assert result.json()["detail"]["code"] == "team_key_not_current"
        assert stored is None
        fresh = await _register(
            env,
            certificate_body(
                env, member=member, did_aw=stable_id, address="local/agent"
            ),
        )
        assert fresh.status_code == 200, fresh.text
    else:
        assert result.status_code == 200, result.text
        assert stored == body["certificate_id"]
