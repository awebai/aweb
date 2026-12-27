# ruff: noqa: F811 -- pytest imports the real shared fixture by name.
"""Federation resolution against real registry HTTP and PostgreSQL budgets."""

import json
from contextlib import asynccontextmanager
from types import SimpleNamespace
from uuid import uuid4

from request_signing import team_auth
import pytest

from awid.federation_errors import FederationAuthorityError
from aweb.federation.activation import build_federation_authority_activation
from aweb.federation.authority import AuthorityClaim
from aweb.federation.lookup_policy import AuthorityResultState
from identity_binding_support import register_global_identity
from test_agents_suggest_alias_http import _global_actor
from test_cli_never_grants import registry_listener
from test_dashboard_privacy import TEAM, privacy_app as privacy_app
from test_messages_http import _make_keypair

__all__ = ["privacy_app"]


@asynccontextmanager
async def _authority(env, monkeypatch, *, routed=True):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("AWID_ALLOW_INSECURE_DELIVERY_ORIGIN", "1")
    await register_global_identity(env, env.actors["bob"], "foreign.test/bob")
    origin = str(env.client.base_url).rstrip("/")
    controller = await env.registry.ensure_namespace(domain="foreign.test")
    if routed:
        await env.app.state.awid_registry_client.update_namespace_delivery_origin(
            "foreign.test", controller, origin
        )
    async with registry_listener(env) as (_, registry_origin):
        monkeypatch.setenv("AWEB_FEDERATION_TEST", "1")
        monkeypatch.setenv("AWID_REGISTRY_URL", registry_origin)
        authority = build_federation_authority_activation(
            env.infra, public_origin=origin
        )
        env.app.state.federation_authority = authority
        try:
            yield authority
        finally:
            await authority.aclose()


@pytest.mark.asyncio
async def test_outbound_resolution_reuses_fresh_cohort_and_refreshes_expired(
    privacy_app, monkeypatch
):
    env = privacy_app
    monkeypatch.setenv("AWEB_FEDERATION_AUTHORITY_REUSE_SECONDS", "5")
    async with _authority(env, monkeypatch) as authority:
        first = await authority.resolve_contact(
            "foreign.test/bob", source_ip="203.0.113.1"
        )
        second = await authority.resolve_contact(
            "foreign.test/bob", source_ip="203.0.113.2"
        )
        assert second == first
        assert (
            await env.db.fetch_value(
                "SELECT count(*) FROM {{tables.federation_authority_leases}}"
            )
            == 0
        )
        sources = await env.db.fetch_all(
            "SELECT bucket_key FROM {{tables.federation_authority_token_buckets}} WHERE bucket_kind='source_ip'",
        )
        assert [row["bucket_key"] for row in sources] == ["203.0.113.1"]
        await env.db.fetch_value(
            "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM expires_at - clock_timestamp()))) "
            "FROM {{tables.federation_address_authority_cohorts}} WHERE canonical_address=$1",
            "foreign.test/bob",
        )
        refreshed = await authority.resolve_contact(
            "foreign.test/bob", source_ip="203.0.113.3"
        )
        assert (
            refreshed.did_aw == first.did_aw
            and refreshed.current_did_key == first.current_did_key
        )
        assert (
            await env.db.fetch_value(
                "SELECT count(*) FROM {{tables.federation_authority_token_buckets}} WHERE bucket_kind='source_ip' AND bucket_key='203.0.113.3'",
            )
            == 1
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("failed_cleanup", ["lease", "permit"])
async def test_published_resolution_survives_cleanup_database_failure(
    privacy_app, monkeypatch, caplog, failed_cleanup
):
    env = privacy_app
    table = (
        "federation_authority_leases"
        if failed_cleanup == "lease"
        else "federation_authority_permits"
    )
    await env.db.execute(
        """
        CREATE FUNCTION {{tables.refuse_authority_cleanup}}() RETURNS trigger
        LANGUAGE plpgsql AS $$ BEGIN
            RAISE EXCEPTION 'private cleanup dependency detail';
        END $$
        """
    )
    # Fail the evidence lease only: the following discovery release must still run.
    condition = (
        "WHEN (OLD.scope_key LIKE 'origin:%')" if failed_cleanup == "lease" else ""
    )
    await env.db.execute(
        f"CREATE TRIGGER refuse_authority_cleanup BEFORE DELETE ON {{{{tables.{table}}}}} "
        f"FOR EACH ROW {condition} EXECUTE FUNCTION {{{{tables.refuse_authority_cleanup}}}}()"
    )
    async with _authority(env, monkeypatch) as authority:
        with caplog.at_level("WARNING", logger="aweb.federation.activation"):
            first = await authority.resolve_contact(
                "foreign.test/bob", source_ip="203.0.113.4"
            )
        assert first.canonical_address == "foreign.test/bob"
        assert first.current_did_key == env.actors["bob"].did
        assert authority.resolver._clients == {}
        leases = await env.db.fetch_all(
            "SELECT scope_key, expires_at > clock_timestamp() AS live "
            "FROM {{tables.federation_authority_leases}}"
        )
        if failed_cleanup == "lease":
            assert len(leases) == 1 and leases[0]["scope_key"].startswith("origin:")
            assert leases[0]["live"] is True
            assert (
                await env.db.fetch_value(
                    "SELECT count(*) FROM {{tables.federation_authority_permits}}"
                )
                == 0
            )
        else:
            assert leases == []
            assert (
                await env.db.fetch_value(
                    "SELECT count(*) FROM {{tables.federation_authority_permits}} "
                    "WHERE expires_at > clock_timestamp()"
                )
                == 3
            )
        records = [r for r in caplog.records if r.name == "aweb.federation.activation"]
        assert len(records) == 1
        assert records[0].getMessage() == (
            "federation_authority_cleanup_failed stage="
            + failed_cleanup
            + " failure_type=FederationAuthorityError"
        )
        assert records[0].exc_info is None
        assert "private cleanup dependency detail" not in records[0].getMessage()
        await env.db.execute(
            f"DROP TRIGGER refuse_authority_cleanup ON {{{{tables.{table}}}}}"
        )
        second = await authority.resolve_contact(
            "foreign.test/bob", source_ip="203.0.113.5"
        )
        assert second == first


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", ["mail", "chat", "contact"])
@pytest.mark.parametrize("trusted", [True, False])
async def test_outbound_budget_uses_the_same_configured_client_address(
    privacy_app, monkeypatch, surface, trusted
):
    env = privacy_app
    monkeypatch.setenv("AWEB_CLIENT_ADDRESS_HEADER", "X-Client-IP" if trusted else "")
    paths = {
        "mail": "/v1/messages",
        "chat": "/v1/chat/sessions",
        "contact": "/v1/contacts",
    }
    actor = env.actors["alice"]
    async with _authority(env, monkeypatch):
        for index in (1, 2):
            address = f"foreign.test/missing-{index}"
            payload = {
                "mail": {"to_address": address, "body": "first contact"},
                "chat": {"to_addresses": [address], "message": "first contact"},
                "contact": {"contact_address": address},
            }[surface]
            body = json.dumps(payload).encode()
            response = await env.client.post(
                paths[surface],
                content=body,
                auth=team_auth(actor.sk, actor.did, TEAM, actor.certificate),
                headers={
                    "Content-Type": "application/json",
                    "X-Client-IP": f"untrusted, 203.0.113.{index}",
                },
            )
            assert response.status_code == 404, response.text
        rows = await env.db.fetch_all(
            "SELECT bucket_key FROM {{tables.federation_authority_token_buckets}} WHERE bucket_kind='source_ip' ORDER BY bucket_key",
        )
        expected = ["203.0.113.1", "203.0.113.2"] if trusted else ["127.0.0.1"]
        assert [row["bucket_key"] for row in rows] == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", ["mail", "chat", "contact"])
@pytest.mark.parametrize("trusted", [True, False])
async def test_mounted_mcp_budget_uses_authenticated_sender_regardless_of_proxy_header(
    privacy_app,
    monkeypatch,
    surface,
    trusted,
):
    from aweb.mcp.server import create_mcp_app

    env = privacy_app
    actor = env.actors["alice"]
    monkeypatch.setenv("AWEB_CLIENT_ADDRESS_HEADER", "X-Client-IP" if trusted else "")
    async with _authority(env, monkeypatch) as authority:
        mcp = create_mcp_app(
            db_infra=env.infra,
            redis=env.redis,
            registry_client=env.app.state.awid_registry_client,
            federation_authority=authority,
            public_origin=str(env.client.base_url).rstrip("/"),
        )
        env.app.mount("/budget-mcp", mcp)
        await mcp.startup()
        try:
            for index in (1, 2):
                address = f"foreign.test/missing-{index}"
                tool, arguments = {
                    "mail": ("send_mail", {"to": address, "body": "first contact"}),
                    "chat": ("send_chat", {"to": address, "message": "first contact"}),
                    "contact": ("add_contact", {"address": address}),
                }[surface]
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": index,
                        "method": "tools/call",
                        "params": {"name": tool, "arguments": arguments},
                    }
                ).encode()
                response = await env.client.post(
                    "/budget-mcp/",
                    content=body,
                    auth=team_auth(actor.sk, actor.did, TEAM, actor.certificate),
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "X-Client-IP": f"untrusted, 203.0.113.{index}",
                    },
                )
                assert response.status_code == 200, response.text
                result = json.loads(response.json()["result"]["content"][0]["text"])
                expected_error = (
                    "recipient_identity_not_found"
                    if surface == "contact"
                    else f"{address} is not a registered address. A local identity has no address and is reachable only from inside its own team, by alias; a global identity is reachable by address once one is assigned. Check the address or use a teammate alias and retry."
                )
                assert result["error"] == expected_error
                if surface in {"mail", "chat"}:
                    assert result["reason"] == "recipient_identity_not_found"
            sources = await env.db.fetch_all(
                "SELECT bucket_key FROM {{tables.federation_authority_token_buckets}} "
                "WHERE bucket_kind='source_ip' ORDER BY bucket_key",
            )
            assert [row["bucket_key"] for row in sources] == [f"mcp:{actor.did}"]
        finally:
            await mcp.shutdown()


# An address with no delivery origin is refused as the route of the party the
# lookup was for (docs/federation-error-reference.md): a sender's lookup as
# sender_route_missing, a recipient's (contact) lookup as
# recipient_route_missing. Both are 424 and not retryable.
ROUTE_MISSING = {
    "sender": "sender_route_missing",
    "recipient": "recipient_route_missing",
}


async def _look_up_unrouted_bob(env, authority, role, source_ip):
    if role == "recipient":
        return await authority.resolve_contact("foreign.test/bob", source_ip=source_ip)
    bob = env.actors["bob"]
    address = await env.app.state.awid_registry_client.resolve_address(
        "foreign.test", "bob"
    )
    return await authority.authorize(
        AuthorityClaim(
            canonical_address="foreign.test/bob",
            did_aw=address.did_aw,
            current_did_key=bob.did,
            delivery_origin=str(env.client.base_url).rstrip("/"),
        ),
        source_ip=source_ip,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["sender", "recipient"])
async def test_unrouted_address_is_refused_as_the_route_of_the_party_looked_up(
    privacy_app, monkeypatch, role
):
    env = privacy_app
    async with _authority(env, monkeypatch, routed=False) as authority:
        with pytest.raises(FederationAuthorityError) as refused:
            await _look_up_unrouted_bob(env, authority, role, "203.0.113.1")
        address = await env.app.state.awid_registry_client.resolve_address(
            "foreign.test", "bob"
        )
    error = refused.value
    assert (error.reason, error.http_status, error.retryable, error.did_aw) == (
        ROUTE_MISSING[role],
        424,
        False,
        address.did_aw,
    )


@pytest.mark.asyncio
async def test_a_refused_route_leaves_a_result_that_a_recipient_takes_at_once(
    privacy_app, monkeypatch
):
    """Lookups share one result, which says who is at the address. That one
    lookup needs a route and refuses is its own: the next finds the result,
    with no read of its own."""
    env = privacy_app
    async with _authority(env, monkeypatch, routed=False) as authority:
        for role in ("sender", "recipient"):
            with pytest.raises(FederationAuthorityError) as refused:
                await _look_up_unrouted_bob(env, authority, role, "203.0.113.4")
            assert refused.value.reason == ROUTE_MISSING[role]
        found = await authority.resolve_recipient(
            "foreign.test/bob", source_ip="203.0.113.5"
        )
        assert (found.current_did_key, found.delivery_origin) == (
            env.actors["bob"].did,
            "",
        )
        charged = await env.db.fetch_all(
            "SELECT bucket_key FROM {{tables.federation_authority_token_buckets}} "
            "WHERE bucket_kind='source_ip' AND bucket_key LIKE '203.0.113.%'"
        )
        assert [row["bucket_key"] for row in charged] == ["203.0.113.4"]


@pytest.mark.asyncio
async def test_a_sender_that_waited_for_the_evidence_publishes_no_refused_route(
    privacy_app, monkeypatch
):
    """A sender's lookup may hold the discovery of an address while another
    reader still holds its evidence. What it then refuses must not be published
    as that address's failure: a send to the resident waits for the same."""
    env = privacy_app
    async with _authority(env, monkeypatch, routed=False) as authority:
        await authority.resolve_recipient("foreign.test/bob", source_ip="203.0.113.6")
        discovery = "discovery:foreign.test/bob"
        known = await authority.work.get_result(discovery)
        # The discovery's result ends before the evidence's.
        lease = await authority.work.acquire_lease(
            discovery, owner_id=uuid4(), ttl_seconds=10
        )
        await authority.work.publish_result(
            lease,
            status=AuthorityResultState.VERIFIED,
            evidence=known.evidence,
            ttl_seconds=1,
        )
        await authority.work.release_lease(lease)
        await env.db.fetch_value(
            "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM expires_at - clock_timestamp()))) "
            "FROM {{tables.federation_authority_results}} WHERE scope_key=$1",
            discovery,
        )
        evidence = await env.db.fetch_value(
            "SELECT scope_key FROM {{tables.federation_authority_results}} "
            "WHERE scope_key LIKE 'origin:%'"
        )
        reader = await authority.work.acquire_lease(
            evidence, owner_id=uuid4(), ttl_seconds=10
        )
        assert reader.acquired
        await authority.work.publish_result(
            reader,
            status=AuthorityResultState.VERIFIED,
            evidence=known.evidence,
            ttl_seconds=60,
        )
        with pytest.raises(FederationAuthorityError) as refused:
            await _look_up_unrouted_bob(env, authority, "sender", "203.0.113.7")
        assert refused.value.reason == "sender_route_missing"
        # It leaves what it took: the next lookup neither waits nor reads.
        left = await authority.work.get_result(discovery)
        assert left is not None and left.status == AuthorityResultState.VERIFIED
        held = await env.db.fetch_all(
            "SELECT scope_key FROM {{tables.federation_authority_leases}}"
        )
        assert [row["scope_key"] for row in held] == [evidence]


async def _alice_writes_to(env, address, channel):
    body = {"message": "hello"} if channel == "chat" else {"body": "hello"}
    body |= (
        {"to_addresses": [address]}
        if channel == "chat"
        else {"to_address": address, "subject": "no route"}
    )
    raw = json.dumps(body).encode()
    alice = env.actors["alice"]
    return await env.client.post(
        "/v1/chat/sessions" if channel == "chat" else "/v1/messages",
        content=raw,
        auth=team_auth(alice.sk, alice.did, TEAM, alice.certificate),
        headers={"Content-Type": "application/json"},
    )


async def _stored_messages(env):
    return await env.db.fetch_value(
        "SELECT (SELECT count(*) FROM {{tables.messages}}) "
        "+ (SELECT count(*) FROM {{tables.chat_messages}})"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
async def test_a_resident_is_reached_at_an_address_with_no_delivery_origin(
    privacy_app, monkeypatch, channel
):
    """Locality is residence of the exact DID that the address resolves to
    (docs/identity-messaging-contract.md, "Continuations"), and needs no route:
    also where this service does not serve the address's namespace. A send that
    follows at once, from the shared authority result, is taken too."""
    env = privacy_app
    async with _authority(env, monkeypatch, routed=False) as authority:
        await _global_actor(env, "bob")  # bob's own connect makes him resident
        for sent in (1, 2):
            response = await _alice_writes_to(env, "foreign.test/bob", channel)
            assert response.status_code == 200, response.text
            assert await _stored_messages(env) == sent
        # A sender from that address, and a contact, still need its route.
        for role in ("sender", "recipient"):
            with pytest.raises(FederationAuthorityError) as refused:
                await _look_up_unrouted_bob(env, authority, role, "203.0.113.3")
            assert refused.value.reason == ROUTE_MISSING[role]


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
@pytest.mark.parametrize("domain", ["foreign.test", "example.test"])
async def test_a_nonresident_with_no_delivery_origin_is_refused_with_its_reason(
    privacy_app, monkeypatch, channel, domain
):
    """The refusal names its reason, whether or not this service serves the
    address's namespace, and nothing is stored, as a message or to be sent."""
    env = privacy_app
    signing_key, _, did_key = _make_keypair()
    away = SimpleNamespace(sk=signing_key, did=did_key)
    async with _authority(env, monkeypatch, routed=False):
        await register_global_identity(env, away, f"{domain}/away")
        response = await _alice_writes_to(env, f"{domain}/away", channel)
    assert response.status_code == 424, response.text
    refusal = response.json()
    assert (refusal["reason"], refusal["retryable"]) == (
        "recipient_route_missing",
        False,
    )
    assert await _stored_messages(env) == 0
    waiting = "SELECT count(*) FROM {{tables.federation_mutation_outbox}}"
    assert await env.db.fetch_value(waiting) == 0


async def _discovery_of_bob_is_kept(env):
    return float(
        await env.db.fetch_value(
            "SELECT EXTRACT(EPOCH FROM expires_at - clock_timestamp()) "
            "FROM {{tables.federation_authority_results}} "
            "WHERE scope_key='discovery:foreign.test/bob'"
        )
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
async def test_a_route_that_is_set_after_a_refused_send_is_soon_found(
    privacy_app, monkeypatch, channel
):
    """The refusal says to set the route. Who does so can soon be written to."""
    env = privacy_app
    async with _authority(env, monkeypatch, routed=False) as authority:
        response = await _alice_writes_to(env, "foreign.test/bob", channel)
        assert response.json()["reason"] == "recipient_route_missing"
        origin = str(env.client.base_url).rstrip("/")
        controller = await env.registry.ensure_namespace(domain="foreign.test")
        await env.app.state.awid_registry_client.update_namespace_delivery_origin(
            "foreign.test", controller, origin
        )
        kept = await _discovery_of_bob_is_kept(env)
        assert kept <= 5
        await env.db.fetch_value("SELECT pg_sleep($1)", max(0.0, kept))
        found = await authority.resolve_contact(
            "foreign.test/bob", source_ip="203.0.113.8"
        )
        assert found.delivery_origin == origin


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
async def test_a_send_to_a_resident_with_no_route_keeps_its_answer_whole(
    privacy_app, monkeypatch, channel
):
    """Every new read is charged to the domain and to its registry, which all its
    addresses share: a resident that is often written to must not spend it. Nor
    does a sender's refusal shorten the answer."""
    env = privacy_app
    async with _authority(env, monkeypatch, routed=False) as authority:
        await _global_actor(env, "bob")
        response = await _alice_writes_to(env, "foreign.test/bob", channel)
        assert response.status_code == 200, response.text
        with pytest.raises(FederationAuthorityError):
            await _look_up_unrouted_bob(env, authority, "sender", "203.0.113.9")
        assert await _discovery_of_bob_is_kept(env) > 30
