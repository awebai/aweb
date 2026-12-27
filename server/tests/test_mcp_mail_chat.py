from __future__ import annotations

import json
from collections import OrderedDict
from time import monotonic
from types import SimpleNamespace
from aweb.identity_binding import IdentityBinding
from awid.registry import IDTreeEnrollment
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from request_signing import signed_request_headers
import pytest
from test_mcp_mail_conversation_parity import mail_server as mail_server
import httpx
from fastapi import FastAPI, HTTPException
from starlette.requests import Request

from awid.did import did_from_public_key, generate_keypair
from awid.e2ee_keys import build_encryption_key_assertion
from awid.registry import Address, AddressDelivery, Namespace
from awid.signing import sign_message
from aweb.e2ee_messages import encrypt_e2ee_chat, generate_x25519_keypair
from aweb.internal_auth import (
    application_proxy_verification,
    build_internal_auth_header_value,
)
from aweb.identity_auth_deps import MessagingAuth
from aweb.mcp import auth as mcp_auth
from aweb.mcp.auth import AuthContext
from aweb.mcp.mutations import reset_mutation_callback, set_mutation_callback
from aweb.mcp.signing import (
    HostedMessageSigningResult,
    canonical_signed_payload,
)
from aweb.mcp.tools import contacts as contacts_tools
from aweb.mcp.tools import chat as chat_tools
from aweb.mcp.tools import mail as mail_tools
from aweb.messaging.verification import message_verification_status
from did_key_fixtures import named_did_key, named_signing_key
from test_messages_http import _encrypted_mail_envelope
from team_facts_fixtures import legacy_registry
from messaging_actor_support import admit_messaging_actor
from test_dashboard_privacy import TEAM as PRIVACY_TEAM
from test_dashboard_privacy import privacy_app as privacy_app
import test_mcp_mutation_hook_parity as proxy_fixtures
from test_mcp_mutation_hook_parity import TEAM as PROXY_TEAM
from member_rows import member_name_prefix


proxy_server = proxy_fixtures.server

__all__ = ["mail_server", "privacy_app"]


class DBInfra:
    def __init__(self, aweb_db):
        self._aweb_db = aweb_db

    def get_manager(self, name: str):
        if name != "aweb":
            raise KeyError(name)
        return self._aweb_db


def _custodial_identity(
    signing_key: bytes, did: str, stable_id: str, address: str
) -> dict:
    """An identity as hosted custody holds it: its signing key and an encryption key it asserts."""
    return {
        "signing_key": signing_key,
        "did": did,
        "stable_id": stable_id,
        "address": address,
        "encryption_key": build_encryption_key_assertion(
            signing_key=signing_key,
            identity_did=did,
            identity_stable_id=stable_id,
            encryption_public_key=generate_x25519_keypair()[1],
            custody="hosted_custodial",
        ),
    }


def _hosted_chat_envelope(
    payload: dict, *, sender: dict, recipients: list[dict]
) -> dict:
    """The encrypted envelope hosted custody returns for the fields the tool hands it."""
    return encrypt_e2ee_chat(
        sender=sender,
        recipients=recipients,
        body=payload["body"],
        message_id=payload["message_id"],
        conversation_id=payload["conversation_id"],
        created_at=datetime.fromisoformat(payload["timestamp"].replace("Z", "+00:00")),
    )


async def _insert_mcp_chat_agents(
    aweb_db, *, team_id: str, alice_agent_id, bob_agent_id, alice_did: str
) -> None:
    await aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES
            ($1, $3, $4, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $4 END, $5),
            ($2, $3, 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'did:aw:bob', 'acme.com/bob', 'bob', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:bob', '') IS NOT NULL THEN 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */ END, $6)
        """,
        alice_agent_id,
        bob_agent_id,
        team_id,
        alice_did,
        member_name_prefix("alice"),
        member_name_prefix("bob"),
    )


def _request_with_headers(
    headers: dict[str, str], *, verified_bindings=(), app: FastAPI | None = None
) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/mcp",
            "query_string": b"",
            "headers": [
                (key.lower().encode(), value.encode()) for key, value in headers.items()
            ],
            "scheme": "http",
            "server": ("testserver", 80),
            "client": ("127.0.0.1", 12345),
            "http_version": "1.1",
            "app": app
            if app is not None
            else SimpleNamespace(
                state=SimpleNamespace(
                    awid_registry_client=legacy_registry(),
                    identity_binding_cache=OrderedDict(
                        {
                            (did_aw, did_key, address): (
                                monotonic() + 60,
                                IdentityBinding(
                                    did_aw,
                                    address,
                                    did_key=did_key,
                                    id_tree=IDTreeEnrollment(False, None),
                                ),
                            )
                            for did_aw, did_key, address in verified_bindings
                        }
                    ),
                )
            ),
        }
    )


@pytest.mark.asyncio
async def test_mcp_send_mail_requires_nonempty_body(aweb_cloud_db, monkeypatch):
    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id="ops:acme.com",
            agent_id=str(uuid4()),
            alias="alice",
            did_key=named_did_key("z6MkAlice"),
        ),
    )

    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=None,
            to="bob",
            body="   ",
        )
    )

    assert result == {"error": "body is required"}


@pytest.mark.asyncio
async def test_mcp_auth_prefers_certificate_identity_fields(aweb_cloud_db, monkeypatch):
    team_id = "ops:acme.com"
    agent_id = uuid4()
    workspace_id = uuid4()
    did_key = named_did_key("z6MkAlice")

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, $2, $3, $4)
        """,
        team_id,
        "acme.com",
        "ops",
        named_did_key("z6MkTeam"),
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, alias, identity_scope, status, inbound_mode, name_prefix)
        VALUES ($1, $2, $3, $4, 'global', 'active', 'open', $5)
        """,
        agent_id,
        team_id,
        did_key,
        "alice",
        member_name_prefix("alice"),
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.workspaces}}
            (workspace_id, team_id, agent_id, alias, workspace_type, name_prefix)
        VALUES ($1, $2, $3, $4, 'manual', $5)
        """,
        workspace_id,
        team_id,
        agent_id,
        "alice",
        member_name_prefix("alice"),
    )

    async def _fake_get_messaging_auth(_request, _db_infra):
        return MessagingAuth(
            team_id=team_id,
            did_key=did_key,
            alias="alice",
            did_aw="did:aw:alice",
            address="acme.com/alice",
            agent_id=str(agent_id),
            identity_scope="global",
            certificate_id="cert-1",
        )

    monkeypatch.setattr(mcp_auth, "get_messaging_auth", _fake_get_messaging_auth)

    middleware = mcp_auth.MCPAuthMiddleware(
        app=lambda *_args, **_kwargs: None, db_infra=DBInfra(aweb_cloud_db.aweb_db)
    )
    ctx = await middleware._resolve_auth(
        _request_with_headers(
            {
                "Authorization": f"DIDKey {named_did_key('z6MkAlice')} signature",
                "X-AWID-Team-Certificate": "certificate",
            }
        )
    )

    assert ctx is not None
    assert ctx.did_aw == "did:aw:alice"
    assert ctx.address == "acme.com/alice"
    assert ctx.certificate_id == "cert-1"
    assert ctx.workspace_id == str(workspace_id)


@pytest.mark.asyncio
async def test_mcp_auth_accepts_raw_manager(aweb_cloud_db, monkeypatch):
    team_id = "ops:acme.com"
    agent_id = uuid4()
    did_key = named_did_key("z6MkAlice")

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, $2, $3, $4)
        """,
        team_id,
        "acme.com",
        "ops",
        named_did_key("z6MkTeam"),
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, alias, identity_scope, status, inbound_mode, name_prefix)
        VALUES ($1, $2, $3, $4, 'global', 'active', 'open', $5)
        """,
        agent_id,
        team_id,
        did_key,
        "alice",
        member_name_prefix("alice"),
    )

    async def _fake_get_messaging_auth(_request, _db_infra):
        return MessagingAuth(
            team_id=team_id,
            did_key=did_key,
            alias="alice",
            did_aw="did:aw:alice",
            address="acme.com/alice",
            agent_id=str(agent_id),
            identity_scope="global",
            certificate_id="cert-1",
        )

    monkeypatch.setattr(mcp_auth, "get_messaging_auth", _fake_get_messaging_auth)

    middleware = mcp_auth.MCPAuthMiddleware(
        app=lambda *_args, **_kwargs: None, db_infra=aweb_cloud_db.aweb_db
    )
    ctx = await middleware._resolve_auth(
        _request_with_headers(
            {
                "Authorization": f"DIDKey {named_did_key('z6MkAlice')} signature",
                "X-AWID-Team-Certificate": "certificate",
            }
        )
    )

    assert ctx is not None
    assert ctx.agent_id == str(agent_id)
    assert ctx.did_aw == "did:aw:alice"


@pytest.mark.asyncio
async def test_mcp_auth_retains_the_shared_identity_member_context(privacy_app):

    env = privacy_app
    actor = await admit_messaging_actor(
        env,
        alias="shared-context",
        team_id=PRIVACY_TEAM,
        local=True,
    )
    request = _request_with_headers(
        signed_request_headers(
            actor.signing_key,
            actor.did_key,
            audience=env.app.state.public_origin,
            path="/mcp",
        )
    )
    request.scope["app"] = env.app
    middleware = mcp_auth.MCPAuthMiddleware(app=env.app, db_infra=env.infra)
    ctx = await middleware._resolve_auth(request)

    assert ctx is not None
    assert (ctx.did_key, ctx.team_id, ctx.agent_id, ctx.alias, ctx.certificate_id) == (
        actor.did_key,
        PRIVACY_TEAM,
        actor.agent_id,
        "shared-context",
        None,
    )


@pytest.mark.asyncio
async def test_mcp_auth_accepts_trusted_proxy_headers(proxy_server):
    env = proxy_server
    config = application_proxy_verification(env.app.state)
    agent_id = env.agents["pilot"]
    user_id = str(uuid4())
    headers = {
        "X-Team-ID": PROXY_TEAM,
        "X-User-ID": user_id,
        "X-AWEB-Actor-ID": agent_id,
        "X-AWEB-Auth": build_internal_auth_header_value(
            secret=config.shared_secret,
            team_id=PROXY_TEAM,
            principal_type="u",
            principal_id=user_id,
            actor_id=agent_id,
        ),
    }
    middleware = mcp_auth.MCPAuthMiddleware(
        app=lambda *_args, **_kwargs: None,
        db_infra=env.app.state.db,
        proxy_verification=config,
    )
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/mcp/",
            "app": env.app,
            "headers": [
                (key.lower().encode(), value.encode()) for key, value in headers.items()
            ],
        }
    )
    ctx = await middleware._resolve_auth(request)
    assert ctx is not None
    assert ctx.team_id == PROXY_TEAM
    assert ctx.agent_id == agent_id
    assert ctx.workspace_id == str(env.workspaces["pilot"])
    assert ctx.alias == "pilot"
    assert ctx.did_key == env.keys["pilot"][1]
    assert ctx.did_aw == env.dids["pilot"]
    assert ctx.address == "local/pilot"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["retired", "archived", "deleted"])
async def test_mcp_auth_refuses_a_forwarded_actor_that_is_not_an_active_member(
    aweb_cloud_db, monkeypatch, status
):
    """A proxy forwards a request for an agent row that is still there (deleted_at is NULL) but is
    not an active member: the request is refused, with the proxy's signature valid."""
    team_id = "ops:acme.com"
    agent_id = uuid4()
    secret = "proxy-secret"

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, did_aw_verified_key, inbound_mode, name_prefix)
        VALUES ($1, $2, 'did:key:z6MkggGwZHMkBygNAy7tZGtCZxrkWBHQ5fpEm6fSAxfkuvqE' /* z6MkAlice */, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', $3, 'did:key:z6MkggGwZHMkBygNAy7tZGtCZxrkWBHQ5fpEm6fSAxfkuvqE' /* z6MkAlice */, 'open', $4)
        """,
        agent_id,
        team_id,
        status,
        member_name_prefix("alice"),
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.workspaces}}
            (workspace_id, team_id, agent_id, alias, workspace_type, name_prefix)
        VALUES ($1, $2, $3, 'alice', 'hosted_mcp', $4)
        """,
        uuid4(),
        team_id,
        agent_id,
        member_name_prefix("alice"),
    )
    row = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT status, deleted_at FROM {{tables.agents}} WHERE agent_id = $1", agent_id
    )
    assert (row["status"], row["deleted_at"]) == (status, None)

    monkeypatch.setenv("AWEB_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("AWEB_INTERNAL_AUTH_SECRET", secret)

    user_id = str(uuid4())
    middleware = mcp_auth.MCPAuthMiddleware(
        app=lambda *_args, **_kwargs: None, db_infra=DBInfra(aweb_cloud_db.aweb_db)
    )
    with pytest.raises(HTTPException) as refused:
        await middleware._resolve_auth(
            _request_with_headers(
                {
                    "X-Team-ID": team_id,
                    "X-User-ID": user_id,
                    "X-AWEB-Actor-ID": str(agent_id),
                    "X-AWEB-Auth": build_internal_auth_header_value(
                        secret=secret,
                        team_id=team_id,
                        principal_type="u",
                        principal_id=user_id,
                        actor_id=str(agent_id),
                    ),
                },
                verified_bindings=[
                    ("did:aw:alice", named_did_key("z6MkAlice"), "acme.com/alice")
                ],
            )
        )
    assert refused.value.status_code == 403


@pytest.mark.asyncio
async def test_mcp_auth_rejects_bad_trusted_proxy_signature(aweb_cloud_db, monkeypatch):
    secret = "proxy-secret"
    team_id = "ops:acme.com"
    user_id = str(uuid4())
    actor_id = str(uuid4())
    monkeypatch.setenv("AWEB_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("AWEB_INTERNAL_AUTH_SECRET", secret)

    middleware = mcp_auth.MCPAuthMiddleware(
        app=lambda *_args, **_kwargs: None, db_infra=DBInfra(aweb_cloud_db.aweb_db)
    )
    with pytest.raises(HTTPException) as exc_info:
        await middleware._resolve_auth(
            _request_with_headers(
                {
                    "X-Team-ID": team_id,
                    "X-User-ID": user_id,
                    "X-AWEB-Actor-ID": actor_id,
                    "X-AWEB-Auth": build_internal_auth_header_value(
                        secret="wrong-secret",
                        team_id=team_id,
                        principal_type="u",
                        principal_id=user_id,
                        actor_id=actor_id,
                    ),
                }
            )
        )

    assert exc_info.value.status_code == 401


def test_mcp_auth_refuses_construction_when_proxy_enabled_without_secret(monkeypatch):
    from aweb.internal_auth import ProxyVerificationConfigurationError

    monkeypatch.setenv("AWEB_TRUST_PROXY_HEADERS", "1")
    monkeypatch.delenv("AWEB_INTERNAL_AUTH_SECRET", raising=False)
    with pytest.raises(ProxyVerificationConfigurationError) as refused:
        mcp_auth.MCPAuthMiddleware(app=lambda *_args, **_kwargs: None, db_infra=None)
    assert str(refused.value) == (
        "Configure a nonempty shared secret or disable proxy header trust before constructing the application."
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_team_id",
    [
        "ops:acme.com:evil",
        "bad team:acme.com",
        "ops:http://evil",
        "OPS:ACME.COM",
        "ops:acme..com",
        "ops:acme.com.",
        str(uuid4()),
        "",
        "nocolon",
    ],
    ids=[
        "extra-part",
        "space",
        "scheme",
        "uppercase",
        "empty-label",
        "trailing-dot",
        "uuid",
        "empty",
        "no-colon",
    ],
)
async def test_mcp_auth_rejects_invalid_proxy_team_id(
    aweb_cloud_db, monkeypatch, bad_team_id
):
    secret = "proxy-secret"
    actor_id = str(uuid4())
    user_id = str(uuid4())
    monkeypatch.setenv("AWEB_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("AWEB_INTERNAL_AUTH_SECRET", secret)

    middleware = mcp_auth.MCPAuthMiddleware(
        app=lambda *_args, **_kwargs: None, db_infra=DBInfra(aweb_cloud_db.aweb_db)
    )
    with pytest.raises(HTTPException) as exc_info:
        await middleware._resolve_auth(
            _request_with_headers(
                {
                    "X-Team-ID": bad_team_id,
                    "X-User-ID": user_id,
                    "X-AWEB-Actor-ID": actor_id,
                    "X-AWEB-Auth": build_internal_auth_header_value(
                        secret=secret,
                        team_id=bad_team_id,
                        principal_type="u",
                        principal_id=user_id,
                        actor_id=actor_id,
                    ),
                }
            )
        )

    assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_mcp_auth_ignores_trusted_proxy_headers_when_not_enabled(
    aweb_cloud_db, monkeypatch
):
    secret = "proxy-secret"
    monkeypatch.delenv("AWEB_TRUST_PROXY_HEADERS", raising=False)
    monkeypatch.setenv("AWEB_INTERNAL_AUTH_SECRET", secret)

    middleware = mcp_auth.MCPAuthMiddleware(
        app=lambda *_args, **_kwargs: None, db_infra=DBInfra(aweb_cloud_db.aweb_db)
    )
    ctx = await middleware._resolve_auth(
        _request_with_headers(
            {
                "X-Team-ID": str(uuid4()),
                "X-AWEB-Actor-ID": str(uuid4()),
                "X-AWEB-Auth": build_internal_auth_header_value(
                    secret=secret,
                    team_id=str(uuid4()),
                    principal_type="m",
                    principal_id=str(uuid4()),
                    actor_id=str(uuid4()),
                ),
            }
        )
    )

    assert ctx is None


def test_canonical_signed_payload_filters_unsigned_fields():
    payload = {
        "body": "hello",
        "from": "acme.com/alice",
        "from_did": named_did_key("z6MkAlice"),
        "message_id": "message-1",
        "subject": "launch",
        "timestamp": "2026-04-25T00:00:00Z",
        "to": "acme.com/bob",
        "to_did": named_did_key("z6MkBob"),
        "type": "mail",
        "transport_only": "must not be signed",
    }

    signed_payload = canonical_signed_payload(payload)

    assert "transport_only" not in signed_payload
    assert signed_payload == canonical_signed_payload(
        {k: v for k, v in payload.items() if k != "transport_only"}
    )


@pytest.mark.asyncio
async def test_mcp_send_mail_uses_hosted_signer_for_trusted_proxy(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    bob_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES
            ($1, $3, $4, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $4 END, $5),
            ($2, $3, 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'did:aw:bob', 'acme.com/bob', 'bob', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:bob', '') IS NOT NULL THEN 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */ END, $6)
        """,
        alice_agent_id,
        bob_agent_id,
        team_id,
        alice_did,
        member_name_prefix("alice"),
        member_name_prefix("bob"),
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    seen: list[dict] = []

    async def _signer(**kwargs) -> HostedMessageSigningResult:
        seen.append(kwargs)
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=alice_did,
            signature=sign_message(alice_sk, signed_payload.encode("utf-8")),
            signed_payload=signed_payload,
            signing_key_id=alice_did,
        )

    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=None,
            hosted_signer=_signer,
            plaintext=True,
            to="bob",
            subject="hello",
            body="from mcp",
            priority="urgent",
        )
    )

    assert "error" not in result, result
    assert result["status"] == "delivered"
    assert result["conversation_id"]
    assert len(seen) == 1
    assert seen[0]["message_type"] == "mail"
    assert seen[0]["agent_id"] == str(alice_agent_id)
    assert seen[0]["workspace_id"] == str(workspace_id)
    assert seen[0]["payload"]["type"] == "mail"
    assert seen[0]["payload"]["from"] == "alice"
    assert seen[0]["payload"]["from_did"] == alice_did
    assert seen[0]["payload"]["from_stable_id"] == "did:aw:alice"
    assert seen[0]["payload"]["conversation_id"] == result["conversation_id"]
    assert seen[0]["payload"]["to"] == "bob"
    assert seen[0]["payload"]["to_did"] == named_did_key("z6MkBob")
    assert seen[0]["payload"]["to_stable_id"] == "did:aw:bob"
    assert seen[0]["payload"]["priority"] == "urgent"

    row = await aweb_cloud_db.aweb_db.fetch_one("SELECT * FROM {{tables.messages}}")
    assert row["from_did"] == "did:aw:alice"
    assert str(row["conversation_id"]) == result["conversation_id"]
    assert row["signature"]
    assert row["signed_payload"] == canonical_signed_payload(seen[0]["payload"])


@pytest.mark.asyncio
async def test_mcp_send_mail_uses_hosted_encryptor_by_default_for_trusted_proxy(
    aweb_cloud_db,
    monkeypatch,
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    bob_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES
            ($1, $3, $4, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $4 END, $5),
            ($2, $3, 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'did:aw:bob', 'acme.com/bob', 'bob', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:bob', '') IS NOT NULL THEN 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */ END, $6)
        """,
        alice_agent_id,
        bob_agent_id,
        team_id,
        alice_did,
        member_name_prefix("alice"),
        member_name_prefix("bob"),
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    seen: list[dict] = []

    async def _encryptor(**kwargs):
        seen.append(kwargs)
        payload = kwargs["payload"]
        return {
            "content_mode": "encrypted_v2",
            "message_version": 2,
            # The send validates the envelope as it does one a client supplies.
            "encrypted_envelope": _encrypted_mail_envelope(
                sender_sk=alice_sk,
                sender_did=alice_did,
                sender_stable_id="did:aw:alice",
                recipient_did=named_did_key("z6MkBob"),
                recipient_stable_id="did:aw:bob",
                message_id=payload["message_id"],
                conversation_id=payload["conversation_id"],
            ),
        }

    async def _signer(**_kwargs):
        raise AssertionError("plaintext signer must not run for encrypted hosted mail")

    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=None,
            hosted_signer=_signer,
            hosted_encryptor=_encryptor,
            to="bob",
            subject="secret subject",
            body="secret body",
            priority="urgent",
        )
    )

    assert "error" not in result, result
    assert result["status"] == "delivered"
    assert len(seen) == 1
    assert seen[0]["message_type"] == "mail"
    assert seen[0]["agent_id"] == str(alice_agent_id)
    assert seen[0]["workspace_id"] == str(workspace_id)
    assert seen[0]["payload"]["subject"] == "secret subject"
    assert seen[0]["payload"]["body"] == "secret body"
    assert seen[0]["recipient"]["alias"] == "bob"

    row = await aweb_cloud_db.aweb_db.fetch_one("SELECT * FROM {{tables.messages}}")
    assert row["subject"] == ""
    assert row["body"] == ""
    assert row["signature"] is None
    assert row["signed_payload"] is None
    assert row["content_mode"] == "encrypted_v2"
    assert row["message_version"] == 2
    encrypted_envelope = row["encrypted_envelope"]
    if isinstance(encrypted_envelope, str):
        encrypted_envelope = json.loads(encrypted_envelope)
    assert encrypted_envelope["kind"] == "mail"
    assert encrypted_envelope["message_id"] == str(row["message_id"])
    assert "secret body" not in json.dumps(encrypted_envelope, sort_keys=True)


@pytest.mark.asyncio
async def test_mcp_send_mail_continues_conversation_without_recipient_rediscovery(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    bob_agent_id = uuid4()
    conversation_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did_key = did_from_public_key(alice_pub)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES
            ($1, $3, $4, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $4 END, $5),
            ($2, $3, 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'did:aw:bob', 'acme.com/bob', 'bob', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:bob', '') IS NOT NULL THEN 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */ END, $6)
        """,
        alice_agent_id,
        bob_agent_id,
        team_id,
        alice_did_key,
        member_name_prefix("alice"),
        member_name_prefix("bob"),
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.conversations}} (
            conversation_id, conversation_type, team_id, created_by_did, created_at, updated_at
        )
        VALUES ($1, 'mail', $2, 'did:aw:alice', NOW() - INTERVAL '1 minute', NOW() - INTERVAL '1 minute')
        """,
        conversation_id,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.conversation_participants}} (
            conversation_id, did, agent_id, alias, address, transport_hint, role
        )
        VALUES
            ($1, 'did:aw:alice', $2, 'alice', 'acme.com/alice', 'sender', 'initiator'),
            ($1, 'did:aw:bob', $3, 'bob', 'acme.com/bob', 'to_alias', 'participant')
        """,
        conversation_id,
        alice_agent_id,
        bob_agent_id,
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did_key,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    seen: list[dict] = []

    async def _signer(**kwargs) -> HostedMessageSigningResult:
        seen.append(kwargs)
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=alice_did_key,
            signature=sign_message(alice_sk, signed_payload.encode("utf-8")),
            signed_payload=signed_payload,
            signing_key_id=alice_did_key,
        )

    class _NoRediscoveryRegistry:
        async def resolve_address(self, *_args, **_kwargs):
            raise AssertionError(
                "continuation must not rediscover the recipient address"
            )

    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=_NoRediscoveryRegistry(),
            hosted_signer=_signer,
            plaintext=True,
            conversation_id=str(conversation_id),
            subject="Re",
            body="conversation reply",
        )
    )

    assert result["status"] == "delivered"
    assert result["conversation_id"] == str(conversation_id)
    assert result["to"] == "bob"
    assert len(seen) == 1
    assert seen[0]["payload"]["conversation_id"] == str(conversation_id)
    assert seen[0]["payload"]["to"] == ""
    assert seen[0]["payload"]["to_did"] == ""
    row = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT conversation_id, from_did, to_did, signed_payload FROM {{tables.messages}}"
    )
    assert str(row["conversation_id"]) == str(conversation_id)
    assert row["from_did"] == "did:aw:alice"
    assert row["to_did"] == "did:aw:bob"
    assert row["signed_payload"] == canonical_signed_payload(seen[0]["payload"])


@pytest.mark.asyncio
async def test_mcp_send_mail_continues_federated_conversation(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    conversation_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did_key = did_from_public_key(alice_pub)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES ($1, $2, $3, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $3 END, $4)
        """,
        alice_agent_id,
        team_id,
        alice_did_key,
        member_name_prefix("alice"),
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.conversations}} (
            conversation_id, conversation_type, team_id, created_by_did, created_at, updated_at
        )
        VALUES ($1, 'mail', $2, 'did:aw:alice', NOW() - INTERVAL '1 minute', NOW() - INTERVAL '1 minute')
        """,
        conversation_id,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.conversation_participants}} (
            conversation_id, did, agent_id, alias, address, delivery_origin, current_did_key, transport_hint, role
        )
        VALUES
            ($1, 'did:aw:alice', $2, 'alice', 'acme.com/alice', NULL, $3, 'sender', 'initiator'),
            ($1, 'did:aw:bob', NULL, 'bob', 'otherco.com/bob', 'https://remote.example', 'did:key:z6MkhjGZJUfS3HvzqmbwWDoehpXsNtnrcskFTpUYN727wRRH' /* bob */, 'federation:https://remote.example', 'participant')
        """,
        conversation_id,
        alice_agent_id,
        alice_did_key,
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did_key,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    class _Registry:
        async def resolve_key(self, did_aw: str):
            raise AssertionError(
                "mail continuation must use stored participant current did:key"
            )

    remote_calls: list[dict] = []

    async def _remote_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/federation/messages"
        body = json.loads(request.content.decode("utf-8"))
        remote_calls.append(body)
        envelope = body["envelope"]
        assert envelope["type"] == "mail"
        assert envelope["conversation_id"] == str(conversation_id)
        assert envelope["target_address"] == "otherco.com/bob"
        assert envelope["target_did_aw"] == "did:aw:bob"
        assert envelope["target_current_did_key"] == named_did_key("bob")
        assert envelope["target_delivery_origin"] == "https://remote.example"
        return httpx.Response(
            200,
            json={
                "message_id": envelope["message_id"],
                "conversation_id": envelope["conversation_id"],
                "status": "delivered",
                "delivered_at": envelope["timestamp"],
            },
        )

    seen: list[dict] = []

    async def _signer(**kwargs) -> HostedMessageSigningResult:
        seen.append(kwargs)
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=alice_did_key,
            signature=sign_message(alice_sk, signed_payload.encode("utf-8")),
            signed_payload=signed_payload,
            signing_key_id=alice_did_key,
        )

    mutations: list[tuple[str, dict]] = []

    async def _record_mutation(event_type: str, context: dict) -> None:
        mutations.append((event_type, context))

    mutation_token = set_mutation_callback(_record_mutation)
    try:
        result = json.loads(
            await mail_tools.send_mail(
                DBInfra(aweb_cloud_db.aweb_db),
                registry_client=_Registry(),
                hosted_signer=_signer,
                plaintext=True,
                conversation_id=str(conversation_id),
                subject="Re",
                body="federated reply",
                federation_transport=httpx.MockTransport(_remote_handler),
                public_origin="https://local.example",
            )
        )
    finally:
        reset_mutation_callback(mutation_token)

    assert "error" not in result, result
    assert result["status"] == "delivered"
    assert result["conversation_id"] == str(conversation_id)
    assert len(remote_calls) == 1
    assert [
        (event_type, context["message_id"], context["federated"])
        for event_type, context in mutations
    ] == [("message.sent", result["message_id"], True)]
    assert seen[0]["payload"]["from"] == "acme.com/alice"
    assert seen[0]["payload"]["to"] == "otherco.com/bob"
    assert seen[0]["payload"]["to_did"] == named_did_key("bob")
    assert seen[0]["payload"]["to_stable_id"] == "did:aw:bob"
    row = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT conversation_id, from_did, to_did, to_agent_id, to_alias, signed_payload FROM {{tables.messages}}"
    )
    assert str(row["conversation_id"]) == str(conversation_id)
    assert row["from_did"] == "did:aw:alice"
    assert row["to_did"] == "did:aw:bob"
    assert row["to_agent_id"] is None
    assert row["to_alias"] == "bob"
    assert row["signed_payload"] == canonical_signed_payload(seen[0]["payload"])


@pytest.mark.asyncio
async def test_mcp_send_mail_continues_first_legacy_bound_conversation(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    bob_agent_id = uuid4()
    bob_workspace_id = uuid4()
    conversation_id = uuid4()
    message_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did_key = did_from_public_key(alice_pub)
    bob_sk, bob_pub = generate_keypair()
    bob_did_key = did_from_public_key(bob_pub)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES
            ($1, $3, $4, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $4 END, $6),
            ($2, $3, $5, 'did:aw:bob', 'acme.com/bob', 'bob', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:bob', '') IS NOT NULL THEN $5 END, $7)
        """,
        alice_agent_id,
        bob_agent_id,
        team_id,
        alice_did_key,
        bob_did_key,
        member_name_prefix("alice"),
        member_name_prefix("bob"),
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.conversations}} (
            conversation_id, conversation_type, team_id, created_by_did, created_at, updated_at
        )
        VALUES ($1, 'mail', $2, 'did:aw:alice', NOW() - INTERVAL '1 minute', NOW() - INTERVAL '1 minute')
        """,
        conversation_id,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.conversation_participants}} (
            conversation_id, did, agent_id, alias, address, transport_hint, role
        )
        VALUES
            ($1, 'did:aw:alice', $2, 'alice', 'acme.com/alice', 'sender', 'initiator'),
            ($1, 'did:aw:bob', $3, 'bob', 'acme.com/bob', 'to_alias', 'participant')
        """,
        conversation_id,
        alice_agent_id,
        bob_agent_id,
    )
    signed_payload = canonical_signed_payload(
        {
            "body": "legacy hello",
            "from": "alice",
            "from_did": alice_did_key,
            "message_id": str(message_id),
            "subject": "Legacy",
            "timestamp": "2026-05-03T00:00:00Z",
            "to": "bob",
            "to_did": "did:aw:bob",
            "type": "mail",
        }
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.messages}} (
            message_id, conversation_id, from_agent_id, to_agent_id,
            from_alias, from_address, to_alias, from_did, to_did,
            subject, body, priority, signature, signed_payload, created_at
        )
        VALUES (
            $1, $2, $3, $4,
            'alice', 'acme.com/alice', 'bob', 'did:aw:alice', 'did:aw:bob',
            'Legacy', 'legacy hello', 'normal', $5, $6, NOW()
        )
        """,
        message_id,
        conversation_id,
        alice_agent_id,
        bob_agent_id,
        sign_message(alice_sk, signed_payload.encode("utf-8")),
        signed_payload,
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(bob_agent_id),
            workspace_id=str(bob_workspace_id),
            alias="bob",
            did_key=bob_did_key,
            did_aw="did:aw:bob",
            address="acme.com/bob",
            trusted_proxy=True,
        ),
    )

    seen: list[dict] = []

    async def _signer(**kwargs) -> HostedMessageSigningResult:
        seen.append(kwargs)
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=bob_did_key,
            signature=sign_message(bob_sk, signed_payload.encode("utf-8")),
            signed_payload=signed_payload,
            signing_key_id=bob_did_key,
        )

    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=None,
            hosted_signer=_signer,
            plaintext=True,
            conversation_id=str(conversation_id),
            subject="Re",
            body="continuing legacy first contact",
        )
    )
    inbox = json.loads(
        await mail_tools.check_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            unread_only=False,
        )
    )

    assert result["status"] == "delivered"
    assert result["conversation_id"] == str(conversation_id)
    assert len(seen) == 1
    assert seen[0]["payload"]["conversation_id"] == str(conversation_id)
    # The signed form is the legacy one, and no registry here says whose key it is.
    stored = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT * FROM {{tables.messages}} WHERE message_id = $1", message_id
    )
    assert message_verification_status(dict(stored)) == "verified_legacy"
    [legacy] = [m for m in inbox["messages"] if m["message_id"] == str(message_id)]
    assert legacy["verification_status"] == "verification_stale"


@pytest.mark.asyncio
async def test_mcp_send_mail_accepts_external_to_address_without_local_agent(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES ($1, $2, $3, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $3 END, $4)
        """,
        alice_agent_id,
        team_id,
        alice_did,
        member_name_prefix("alice"),
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id="workspace-alice",
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    class _Registry:
        async def resolve_address(
            self, domain: str, name: str, *, did_key: str | None = None
        ):
            assert (domain, name, did_key) == ("otherco.com", "bob", alice_did)
            return Address(
                address_id="addr-2",
                domain="otherco.com",
                name="bob",
                did_aw="did:aw:bob",
                current_did_key=named_did_key("bob"),
                reachability="public",
                delivery=AddressDelivery(origin="https://remote.example"),
                created_at=datetime.now(timezone.utc).isoformat(),
            )

    remote_calls: list[dict] = []

    async def _remote_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/federation/messages"
        body = json.loads(request.content.decode("utf-8"))
        remote_calls.append(body)
        envelope = body["envelope"]
        assert envelope["type"] == "mail"
        assert envelope["sender_delivery_origin"] == "https://local.example"
        assert envelope["target_delivery_origin"] == "https://remote.example"
        assert envelope["target_address"] == "otherco.com/bob"
        return httpx.Response(
            200,
            json={
                "message_id": envelope["message_id"],
                "conversation_id": envelope["conversation_id"],
                "status": "delivered",
                "delivered_at": envelope["timestamp"],
            },
        )

    seen: list[dict] = []

    async def _signer(**kwargs) -> HostedMessageSigningResult:
        seen.append(kwargs)
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=alice_did,
            signature=sign_message(alice_sk, signed_payload.encode("utf-8")),
            signed_payload=signed_payload,
            signing_key_id=alice_did,
        )

    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=_Registry(),
            hosted_signer=_signer,
            plaintext=True,
            to="otherco.com/bob",
            subject="external",
            body="hello external bob",
            federation_transport=httpx.MockTransport(_remote_handler),
            public_origin="https://local.example",
        )
    )

    assert "error" not in result, result
    assert result["status"] == "delivered"
    assert result["to"] == "bob"
    assert len(remote_calls) == 1
    assert len(seen) == 1
    message = await aweb_cloud_db.aweb_db.fetch_one(
        """
        SELECT from_did, to_did, to_agent_id, to_alias, from_address
        FROM {{tables.messages}}
        WHERE subject = 'external'
        """
    )
    assert message["from_did"] == "did:aw:alice"
    assert message["to_did"] == "did:aw:bob"
    assert message["to_agent_id"] is None
    assert message["to_alias"] == "bob"
    assert message["from_address"] == "acme.com/alice"


@pytest.mark.asyncio
async def test_mcp_send_mail_uses_same_team_local_persistent_when_awid_misses(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    bob_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    del alice_sk
    alice_did = did_from_public_key(alice_pub)

    await _insert_mcp_chat_agents(
        aweb_cloud_db.aweb_db,
        team_id=team_id,
        alice_agent_id=alice_agent_id,
        bob_agent_id=bob_agent_id,
        alice_did=alice_did,
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id="",
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=False,
        ),
    )

    class _Registry:
        async def resolve_address(
            self, domain: str, name: str, *, did_key: str | None = None
        ):
            assert (domain, name, did_key) == ("acme.com", "bob", alice_did)
            return None

    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=_Registry(),
            hosted_signer=None,
            to="acme.com/bob",
            subject="same team local",
            body="hello bob",
        )
    )

    assert result["status"] == "delivered"
    assert result["to"] == "bob"


@pytest.mark.asyncio
@pytest.mark.parametrize("address_registered", [False, True])
async def test_mcp_send_mail_requires_current_local_address_authority(
    aweb_cloud_db, monkeypatch, address_registered
):
    alice_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    del alice_sk
    alice_did = did_from_public_key(alice_pub)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES
            ('ops:acme.com', 'acme.com', 'ops', 'did:key:z6MkiCjepNBfAFPiASoBnxAFuZcERqR5z1yW8Jfob8YMYmhJ' /* z6MkTeam1 */),
            ('ops:otherco.com', 'otherco.com', 'ops', 'did:key:z6MkjDjkDkLwiaCvhbzB37J8Z9FB31zvSDYHb5aEddNr47XB' /* z6MkTeam2 */)
        """
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES
            ($1, 'ops:acme.com', $2, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $2 END, $4),
            ($3, 'ops:otherco.com', 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'did:aw:bob', 'otherco.com/bob', 'bob', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:bob', '') IS NOT NULL THEN 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */ END, $5)
        """,
        alice_agent_id,
        alice_did,
        uuid4(),
        member_name_prefix("alice"),
        member_name_prefix("bob"),
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id="ops:acme.com",
            agent_id=str(alice_agent_id),
            workspace_id="",
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=False,
        ),
    )

    class _Registry:
        registry_url = "https://registry.test"

        async def registry_audience(self, domain: str):
            return "https://registry.test"

        async def resolve_address(
            self, domain: str, name: str, *, did_key: str | None = None
        ):
            return await self.resolve_address_fresh(domain, name)

        async def resolve_address_fresh(
            self, domain: str, name: str, *, did_key: str | None = None
        ):
            assert (domain, name) == ("otherco.com", "bob")
            if not address_registered:
                return None
            return Address(
                address_id="local-bob",
                domain=domain,
                name=name,
                did_aw="did:aw:bob",
                current_did_key=named_did_key("z6MkBob"),
                created_at=datetime.now(timezone.utc).isoformat(),
            )

        async def get_namespace_fresh(self, domain: str):
            assert domain == "otherco.com"
            return Namespace(
                namespace_id="namespace-otherco",
                domain=domain,
                controller_did=named_did_key("z6MkNamespaceController"),
                verification_status="verified",
                last_verified_at=None,
                created_at=datetime.now(timezone.utc).isoformat(),
            )

    registry = _Registry()
    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=registry,
            hosted_signer=None,
            to="otherco.com/bob",
            subject="cross team local",
            body="hello bob",
        )
    )

    if address_registered:
        assert result["status"] == "delivered"
    else:
        assert result["error"] == (
            "otherco.com/bob is not a registered address. A local identity has no address and is reachable only from inside its own team, by alias; a global identity is reachable by address once one is assigned. Check the address or use a teammate alias and retry."
        )


@pytest.mark.asyncio
async def test_mcp_send_mail_fails_closed_for_trusted_proxy_without_encryptor(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    bob_agent_id = uuid4()

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, alias, identity_scope, status, inbound_mode, name_prefix)
        VALUES
            ($1, $3, 'did:key:z6MkggGwZHMkBygNAy7tZGtCZxrkWBHQ5fpEm6fSAxfkuvqE' /* z6MkAlice */, 'alice', 'global', 'active', 'open', $4),
            ($2, $3, 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'bob', 'global', 'active', 'open', $5)
        """,
        alice_agent_id,
        bob_agent_id,
        team_id,
        member_name_prefix("alice"),
        member_name_prefix("bob"),
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            alias="alice",
            did_key=named_did_key("z6MkAlice"),
            trusted_proxy=True,
        ),
    )

    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=None,
            to="bob",
            body="unencrypted should not send",
        )
    )

    assert result["error"] == "hosted custodial encryptor is not configured"
    count = await aweb_cloud_db.aweb_db.fetch_val(
        "SELECT COUNT(*) FROM {{tables.messages}}"
    )
    assert count == 0


@pytest.mark.asyncio
async def test_mcp_send_mail_fails_closed_for_trusted_proxy_without_workspace_id(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    bob_agent_id = uuid4()

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, alias, identity_scope, status, inbound_mode, name_prefix)
        VALUES
            ($1, $3, 'did:key:z6MkggGwZHMkBygNAy7tZGtCZxrkWBHQ5fpEm6fSAxfkuvqE' /* z6MkAlice */, 'alice', 'global', 'active', 'open', $4),
            ($2, $3, 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'bob', 'global', 'active', 'open', $5)
        """,
        alice_agent_id,
        bob_agent_id,
        team_id,
        member_name_prefix("alice"),
        member_name_prefix("bob"),
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            alias="alice",
            did_key=named_did_key("z6MkAlice"),
            trusted_proxy=True,
        ),
    )

    async def _signer(**_kwargs):
        raise AssertionError("signer should not be called without workspace_id")

    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=None,
            hosted_signer=_signer,
            plaintext=True,
            to="bob",
            body="unsigned should not send",
        )
    )

    assert result["error"] == "hosted custodial signer requires workspace_id"
    count = await aweb_cloud_db.aweb_db.fetch_val(
        "SELECT COUNT(*) FROM {{tables.messages}}"
    )
    assert count == 0


@pytest.mark.asyncio
async def test_mcp_send_chat_rejects_legacy_bound_session_continuation(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    bob_agent_id = uuid4()
    session_id = uuid4()
    message_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)

    await _insert_mcp_chat_agents(
        aweb_cloud_db.aweb_db,
        team_id=team_id,
        alice_agent_id=alice_agent_id,
        bob_agent_id=bob_agent_id,
        alice_did=alice_did,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_sessions}} (session_id, team_id, created_by)
        VALUES ($1, $2, 'alice')
        """,
        session_id,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_participants}} (session_id, did, agent_id, alias, address)
        VALUES
            ($1, 'did:aw:alice', $2, 'alice', 'acme.com/alice'),
            ($1, 'did:aw:bob', $3, 'bob', 'acme.com/bob')
        """,
        session_id,
        alice_agent_id,
        bob_agent_id,
    )
    signed_payload = canonical_signed_payload(
        {
            "body": "legacy chat",
            "from": "alice",
            "from_did": alice_did,
            "message_id": str(message_id),
            "subject": "",
            "timestamp": "2026-05-03T00:00:00Z",
            "to": "bob",
            "to_did": "did:aw:bob",
            "type": "chat",
        }
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_messages}}
            (message_id, session_id, from_agent_id, from_did, from_alias, body,
             signature, signed_payload, created_at)
        VALUES ($1, $2, $3, 'did:aw:alice', 'alice', 'legacy chat', $4, $5, NOW())
        """,
        message_id,
        session_id,
        alice_agent_id,
        sign_message(alice_sk, signed_payload.encode("utf-8")),
        signed_payload,
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(bob_agent_id),
            alias="bob",
            did_key=named_did_key("z6MkBob"),
            did_aw="did:aw:bob",
            address="acme.com/bob",
        ),
    )

    result = json.loads(
        await chat_tools.send_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            registry_client=None,
            session_id=str(session_id),
            message="should not send",
        )
    )

    assert "conversation_id" in result["error"]
    count = await aweb_cloud_db.aweb_db.fetch_val(
        "SELECT COUNT(*) FROM {{tables.chat_messages}}"
    )
    assert count == 1


@pytest.mark.asyncio
async def test_mcp_send_chat_uses_hosted_signer_for_trusted_proxy(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    bob_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)

    await _insert_mcp_chat_agents(
        aweb_cloud_db.aweb_db,
        team_id=team_id,
        alice_agent_id=alice_agent_id,
        bob_agent_id=bob_agent_id,
        alice_did=alice_did,
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    seen: list[dict] = []

    async def _signer(**kwargs) -> HostedMessageSigningResult:
        seen.append(kwargs)
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=alice_did,
            signature=sign_message(alice_sk, signed_payload.encode("utf-8")),
            signed_payload=signed_payload,
        )

    result = json.loads(
        await chat_tools.send_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            registry_client=None,
            hosted_signer=_signer,
            to_alias="bob",
            message="hello chat",
            leaving=True,
            hang_on=True,
            plaintext=True,
        )
    )

    assert "error" not in result, result
    assert result["delivered"] is True
    assert result["conversation_id"] == result["session_id"]
    assert len(seen) == 1
    assert seen[0]["message_type"] == "chat"
    assert seen[0]["workspace_id"] == str(workspace_id)
    assert seen[0]["payload"]["type"] == "chat"
    assert seen[0]["payload"]["from"] == "alice"
    assert seen[0]["payload"]["from_did"] == alice_did
    assert seen[0]["payload"]["to"] == "bob"
    assert seen[0]["payload"]["to_did"] == named_did_key("z6MkBob")
    assert seen[0]["payload"]["to_stable_id"] == "did:aw:bob"
    assert seen[0]["payload"]["sender_leaving"] is True
    assert seen[0]["payload"]["hang_on"] is True

    row = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT * FROM {{tables.chat_messages}}"
    )
    assert row["from_did"] == "did:aw:alice"
    assert row["hang_on"] is True
    assert row["signature"]
    assert row["signed_payload"] == canonical_signed_payload(seen[0]["payload"])


@pytest.mark.asyncio
async def test_mcp_send_chat_uses_hosted_encryptor_by_default_for_trusted_proxy(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    bob_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)

    await _insert_mcp_chat_agents(
        aweb_cloud_db.aweb_db,
        team_id=team_id,
        alice_agent_id=alice_agent_id,
        bob_agent_id=bob_agent_id,
        alice_did=alice_did,
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    seen: list[dict] = []
    # Custody holds both identities' encryption keys before the message is
    # written: an assertion must never be newer than the message it seals.
    alice = _custodial_identity(alice_sk, alice_did, "did:aw:alice", "acme.com/alice")
    bob = _custodial_identity(
        named_signing_key("z6MkBob"),
        named_did_key("z6MkBob"),
        "did:aw:bob",
        "acme.com/bob",
    )

    async def _encryptor(**kwargs) -> dict:
        seen.append(kwargs)
        return {
            "content_mode": "encrypted_v2",
            "message_version": 2,
            "encrypted_envelope": _hosted_chat_envelope(
                kwargs["payload"], sender=alice, recipients=[bob]
            ),
        }

    result = json.loads(
        await chat_tools.send_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            registry_client=None,
            hosted_encryptor=_encryptor,
            to_alias="bob",
            message="secret chat",
        )
    )

    assert "error" not in result, result
    assert len(seen) == 1
    assert seen[0]["message_type"] == "chat"
    assert seen[0]["workspace_id"] == str(workspace_id)
    assert seen[0]["payload"]["body"] == "secret chat"
    assert seen[0]["recipients"][0]["agent_id"] == str(bob_agent_id)

    row = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT * FROM {{tables.chat_messages}}"
    )
    assert row["body"] == ""
    assert row["content_mode"] == "encrypted_v2"
    assert row["message_version"] == 2
    assert row["signature"] is None
    assert row["signed_payload"] is None
    assert "secret chat" not in json.dumps(row["encrypted_envelope"], sort_keys=True)


@pytest.mark.asyncio
async def test_mcp_chat_continuation_encryptor_gets_active_recipient_identities(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    bob_agent_id = uuid4()
    carol_agent_id = uuid4()
    session_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)

    await _insert_mcp_chat_agents(
        aweb_cloud_db.aweb_db,
        team_id=team_id,
        alice_agent_id=alice_agent_id,
        bob_agent_id=bob_agent_id,
        alice_did=alice_did,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES ($1, $2, 'did:key:z6MkgLqQF3gzVJENJ8JkP4xdGWodfKkBbjofB7CZ2ArS5dsj' /* z6MkCarol */, 'did:aw:carol', 'acme.com/carol', 'carol', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:carol', '') IS NOT NULL THEN 'did:key:z6MkgLqQF3gzVJENJ8JkP4xdGWodfKkBbjofB7CZ2ArS5dsj' /* z6MkCarol */ END, $3)
        """,
        carol_agent_id,
        team_id,
        member_name_prefix("carol"),
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_sessions}} (session_id, team_id, created_by)
        VALUES ($1, $2, 'alice')
        """,
        session_id,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_participants}} (session_id, did, agent_id, alias, address)
        VALUES
            ($1, 'did:aw:alice', $2, 'alice', 'acme.com/alice'),
            ($1, 'did:aw:bob', $3, 'bob', 'acme.com/bob'),
            ($1, 'did:aw:carol', $4, 'carol', 'acme.com/carol')
        """,
        session_id,
        alice_agent_id,
        bob_agent_id,
        carol_agent_id,
    )

    from messaging_actor_support import archive_messaging_actor

    await archive_messaging_actor(
        aweb_cloud_db.aweb_db,
        None,
        team_id=team_id,
        agent_id=carol_agent_id,
        registry_client=None,
    )
    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    seen: list[dict] = []
    # Custody holds both identities' encryption keys before the message is
    # written: an assertion must never be newer than the message it seals.
    alice = _custodial_identity(alice_sk, alice_did, "did:aw:alice", "acme.com/alice")
    bob = _custodial_identity(
        named_signing_key("z6MkBob"),
        named_did_key("z6MkBob"),
        "did:aw:bob",
        "acme.com/bob",
    )

    async def _encryptor(**kwargs) -> dict:
        seen.append(kwargs)
        return {
            "content_mode": "encrypted_v2",
            "message_version": 2,
            "encrypted_envelope": _hosted_chat_envelope(
                kwargs["payload"], sender=alice, recipients=[bob]
            ),
        }

    result = json.loads(
        await chat_tools.send_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            registry_client=None,
            hosted_encryptor=_encryptor,
            session_id=str(session_id),
            message="continuation secret",
        )
    )

    assert "error" not in result, result
    assert len(seen) == 1
    assert [recipient.get("did_aw") for recipient in seen[0]["recipients"]] == [
        "did:aw:bob"
    ]
    assert [recipient.get("did_key") for recipient in seen[0]["recipients"]] == [
        named_did_key("z6MkBob")
    ]
    assert [recipient.get("agent_id") for recipient in seen[0]["recipients"]] == [None]
    assert all(
        recipient.get("agent_id") != str(carol_agent_id)
        for recipient in seen[0]["recipients"]
    )


@pytest.mark.asyncio
async def test_mcp_send_chat_accepts_external_to_address_without_local_agent(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES ($1, $2, $3, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $3 END, $4)
        """,
        alice_agent_id,
        team_id,
        alice_did,
        member_name_prefix("alice"),
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id="workspace-alice",
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    class _Registry:
        async def resolve_address(
            self, domain: str, name: str, *, did_key: str | None = None
        ):
            assert (domain, name, did_key) == ("otherco.com", "bob", alice_did)
            return Address(
                address_id="addr-2",
                domain="otherco.com",
                name="bob",
                did_aw="did:aw:bob",
                current_did_key=named_did_key("bob"),
                reachability="public",
                delivery=AddressDelivery(origin="https://remote.example"),
                created_at=datetime.now(timezone.utc).isoformat(),
            )

    remote_calls: list[dict] = []

    async def _remote_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/federation/messages"
        body = json.loads(request.content.decode("utf-8"))
        remote_calls.append(body)
        envelope = body["envelope"]
        assert envelope["type"] == "chat"
        assert envelope["sender_delivery_origin"] == "https://local.example"
        assert envelope["target_delivery_origin"] == "https://remote.example"
        assert envelope["target_address"] == "otherco.com/bob"
        return httpx.Response(
            200,
            json={
                "message_id": envelope["message_id"],
                "session_id": envelope["conversation_id"],
                "status": "delivered",
            },
        )

    seen: list[dict] = []

    async def _signer(**kwargs) -> HostedMessageSigningResult:
        seen.append(kwargs)
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=alice_did,
            signature=sign_message(alice_sk, signed_payload.encode("utf-8")),
            signed_payload=signed_payload,
            signing_key_id=alice_did,
        )

    result = json.loads(
        await chat_tools.send_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            registry_client=_Registry(),
            hosted_signer=_signer,
            to_address="otherco.com/bob",
            message="hello external bob",
            plaintext=True,
            federation_transport=httpx.MockTransport(_remote_handler),
            public_origin="https://local.example",
        )
    )

    assert "error" not in result, result
    assert result["delivered"] is True
    assert len(remote_calls) == 1
    assert len(seen) == 1
    participant = await aweb_cloud_db.aweb_db.fetch_one(
        """
        SELECT did, agent_id, alias, address
        FROM {{tables.chat_participants}}
        WHERE did = 'did:aw:bob'
        """
    )
    assert participant["agent_id"] is None
    assert participant["alias"] == "bob"
    assert participant["address"] == "otherco.com/bob"
    message = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT from_did, from_address FROM {{tables.chat_messages}}"
    )
    assert message["from_did"] == "did:aw:alice"
    assert message["from_address"] == "acme.com/alice"


@pytest.mark.asyncio
async def test_mcp_send_chat_uses_same_team_local_persistent_when_awid_misses(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    bob_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    del alice_sk
    alice_did = did_from_public_key(alice_pub)

    await _insert_mcp_chat_agents(
        aweb_cloud_db.aweb_db,
        team_id=team_id,
        alice_agent_id=alice_agent_id,
        bob_agent_id=bob_agent_id,
        alice_did=alice_did,
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id="",
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=False,
        ),
    )

    class _Registry:
        async def resolve_address(
            self, domain: str, name: str, *, did_key: str | None = None
        ):
            assert (domain, name, did_key) == ("acme.com", "bob", alice_did)
            return None

    result = json.loads(
        await chat_tools.send_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            registry_client=_Registry(),
            hosted_signer=None,
            to_address="acme.com/bob",
            message="hello bob",
        )
    )

    assert result["delivered"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("address_registered", [False, True])
async def test_mcp_send_chat_requires_current_local_address_authority(
    aweb_cloud_db, monkeypatch, address_registered
):
    alice_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    del alice_sk
    alice_did = did_from_public_key(alice_pub)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES
            ('ops:acme.com', 'acme.com', 'ops', 'did:key:z6MkiCjepNBfAFPiASoBnxAFuZcERqR5z1yW8Jfob8YMYmhJ' /* z6MkTeam1 */),
            ('ops:otherco.com', 'otherco.com', 'ops', 'did:key:z6MkjDjkDkLwiaCvhbzB37J8Z9FB31zvSDYHb5aEddNr47XB' /* z6MkTeam2 */)
        """
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES
            ($1, 'ops:acme.com', $2, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $2 END, $4),
            ($3, 'ops:otherco.com', 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'did:aw:bob', 'otherco.com/bob', 'bob', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:bob', '') IS NOT NULL THEN 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */ END, $5)
        """,
        alice_agent_id,
        alice_did,
        uuid4(),
        member_name_prefix("alice"),
        member_name_prefix("bob"),
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id="ops:acme.com",
            agent_id=str(alice_agent_id),
            workspace_id="",
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=False,
        ),
    )

    class _Registry:
        registry_url = "https://registry.test"

        async def registry_audience(self, domain: str):
            return "https://registry.test"

        async def resolve_address(
            self, domain: str, name: str, *, did_key: str | None = None
        ):
            return await self.resolve_address_fresh(domain, name)

        async def resolve_address_fresh(
            self, domain: str, name: str, *, did_key: str | None = None
        ):
            assert (domain, name) == ("otherco.com", "bob")
            if not address_registered:
                return None
            return Address(
                address_id="local-bob",
                domain=domain,
                name=name,
                did_aw="did:aw:bob",
                current_did_key=named_did_key("z6MkBob"),
                created_at=datetime.now(timezone.utc).isoformat(),
            )

        async def get_namespace_fresh(self, domain: str):
            assert domain == "otherco.com"
            return Namespace(
                namespace_id="namespace-otherco",
                domain=domain,
                controller_did=named_did_key("z6MkNamespaceController"),
                verification_status="verified",
                last_verified_at=None,
                created_at=datetime.now(timezone.utc).isoformat(),
            )

    registry = _Registry()
    result = json.loads(
        await chat_tools.send_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            registry_client=registry,
            hosted_signer=None,
            to_address="otherco.com/bob",
            message="hello bob",
        )
    )

    if address_registered:
        assert result["session_id"]
    else:
        assert result["error"] == (
            "otherco.com/bob is not a registered address. A local identity has no address and is reachable only from inside its own team, by alias; a global identity is reachable by address once one is assigned. Check the address or use a teammate alias and retry."
        )


@pytest.mark.asyncio
async def test_mcp_send_chat_existing_session_uses_hosted_signer(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    bob_agent_id = uuid4()
    session_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)
    await _insert_mcp_chat_agents(
        aweb_cloud_db.aweb_db,
        team_id=team_id,
        alice_agent_id=alice_agent_id,
        bob_agent_id=bob_agent_id,
        alice_did=alice_did,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_sessions}} (session_id, team_id, created_by)
        VALUES ($1, $2, 'alice')
        """,
        session_id,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_participants}} (session_id, did, agent_id, alias)
        VALUES
            ($1, 'did:aw:alice', $2, 'alice'),
            ($1, 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, $3, 'bob')
        """,
        session_id,
        alice_agent_id,
        bob_agent_id,
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )
    seen: list[dict] = []

    async def _signer(**kwargs) -> dict:
        seen.append(kwargs)
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return {
            "from_did": alice_did,
            "signature": sign_message(alice_sk, signed_payload.encode("utf-8")),
            "signed_payload": signed_payload,
        }

    result = json.loads(
        await chat_tools.send_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            registry_client=None,
            hosted_signer=_signer,
            session_id=str(session_id),
            message="existing session",
            wait=True,
            wait_seconds=7,
            hang_on=True,
            plaintext=True,
        )
    )

    assert result["delivered"] is True
    assert len(seen) == 1
    assert seen[0]["message_type"] == "chat"
    assert seen[0]["payload"]["from_did"] == alice_did
    assert seen[0]["payload"]["wait_seconds"] == 7
    assert seen[0]["payload"]["hang_on"] is True
    assert seen[0]["payload"]["to"] == "bob"
    assert seen[0]["payload"]["to_did"] == named_did_key("z6MkBob")
    row = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT * FROM {{tables.chat_messages}}"
    )
    assert row["from_did"] == "did:aw:alice"
    assert row["signature"]
    assert row["signed_payload"] == canonical_signed_payload(seen[0]["payload"])


@pytest.mark.asyncio
async def test_mcp_send_chat_continues_federated_session(aweb_cloud_db, monkeypatch):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    session_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */)
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
            (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES ($1, $2, $3, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $3 END, $4)
        """,
        alice_agent_id,
        team_id,
        alice_did,
        member_name_prefix("alice"),
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_sessions}} (session_id, team_id, created_by)
        VALUES ($1, $2, 'alice')
        """,
        session_id,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_participants}} (
            session_id, did, agent_id, alias, address, delivery_origin, current_did_key
        )
        VALUES
            ($1, 'did:aw:alice', $2, 'alice', 'acme.com/alice', NULL, $3),
            ($1, 'did:aw:bob', NULL, 'bob', 'otherco.com/bob', 'https://remote.example', 'did:key:z6MkhjGZJUfS3HvzqmbwWDoehpXsNtnrcskFTpUYN727wRRH' /* bob */)
        """,
        session_id,
        alice_agent_id,
        alice_did,
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    class _Registry:
        async def resolve_key(self, did_aw: str):
            raise AssertionError(
                "chat continuation must use stored participant current did:key"
            )

    remote_calls: list[dict] = []

    async def _remote_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/federation/messages"
        body = json.loads(request.content.decode("utf-8"))
        remote_calls.append(body)
        envelope = body["envelope"]
        assert envelope["type"] == "chat"
        assert envelope["conversation_id"] == str(session_id)
        assert envelope["target_address"] == "otherco.com/bob"
        assert envelope["target_did_aw"] == "did:aw:bob"
        assert envelope["target_current_did_key"] == named_did_key("bob")
        assert envelope["target_delivery_origin"] == "https://remote.example"
        return httpx.Response(
            200,
            json={
                "message_id": envelope["message_id"],
                "session_id": envelope["conversation_id"],
                "status": "delivered",
            },
        )

    seen: list[dict] = []

    async def _signer(**kwargs) -> HostedMessageSigningResult:
        seen.append(kwargs)
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=alice_did,
            signature=sign_message(alice_sk, signed_payload.encode("utf-8")),
            signed_payload=signed_payload,
            signing_key_id=alice_did,
        )

    mutations: list[tuple[str, dict]] = []

    async def _record_mutation(event_type: str, context: dict) -> None:
        mutations.append((event_type, context))

    mutation_token = set_mutation_callback(_record_mutation)
    try:
        result = json.loads(
            await chat_tools.send_chat(
                DBInfra(aweb_cloud_db.aweb_db),
                None,
                registry_client=_Registry(),
                hosted_signer=_signer,
                session_id=str(session_id),
                message="federated continuation",
                plaintext=True,
                federation_transport=httpx.MockTransport(_remote_handler),
                public_origin="https://local.example",
            )
        )
    finally:
        reset_mutation_callback(mutation_token)

    assert "error" not in result, result
    assert result["delivered"] is True
    assert result["session_id"] == str(session_id)
    assert len(remote_calls) == 1
    assert [
        (event_type, context["message_id"], context["federated"])
        for event_type, context in mutations
    ] == [("chat.message_sent", result["message_id"], True)]
    assert seen[0]["payload"]["from"] == "acme.com/alice"
    assert seen[0]["payload"]["to"] == "otherco.com/bob"
    assert seen[0]["payload"]["to_did"] == named_did_key("bob")
    assert seen[0]["payload"]["to_stable_id"] == "did:aw:bob"
    row = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT session_id, from_did, from_address, signed_payload FROM {{tables.chat_messages}}"
    )
    assert str(row["session_id"]) == str(session_id)
    assert row["from_did"] == "did:aw:alice"
    assert row["from_address"] == "acme.com/alice"
    assert row["signed_payload"] == canonical_signed_payload(seen[0]["payload"])


@pytest.mark.asyncio
async def test_mcp_send_chat_rejects_forged_hosted_signature(
    aweb_cloud_db, monkeypatch
):
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    bob_agent_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)
    other_sk, _ = generate_keypair()
    await _insert_mcp_chat_agents(
        aweb_cloud_db.aweb_db,
        team_id=team_id,
        alice_agent_id=alice_agent_id,
        bob_agent_id=bob_agent_id,
        alice_did=alice_did,
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did,
            trusted_proxy=True,
        ),
    )

    async def _signer(**kwargs) -> dict:
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return {
            "from_did": alice_did,
            "signature": sign_message(other_sk, signed_payload.encode("utf-8")),
            "signed_payload": signed_payload,
        }

    result = json.loads(
        await chat_tools.send_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            registry_client=None,
            hosted_signer=_signer,
            to_alias="bob",
            message="forged",
            plaintext=True,
        )
    )

    assert result["error"] == "hosted custodial signer returned invalid signature"
    count = await aweb_cloud_db.aweb_db.fetch_val(
        "SELECT COUNT(*) FROM {{tables.chat_messages}}"
    )
    assert count == 0


@pytest.mark.asyncio
async def test_mcp_global_inbox_does_not_read_or_ack_a_key_only_identity(
    aweb_cloud_db, monkeypatch
):
    now = datetime.now(timezone.utc)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.messages}}
            (message_id, from_did, to_did, from_alias, to_alias, subject, body, priority, created_at)
        VALUES
            ($1, 'did:aw:bob', 'did:aw:alice', 'bob', 'alice', 'stable', 'hello stable', 'normal', $3),
            ($2, 'did:aw:bob', 'did:key:z6MkqWCS8v3rqKdSp7eVMLDwCZp4wt43T18F7oe7z5QbnLZ4' /* z6MkAliceCurrent */, 'bob', 'alice', 'current', 'hello current', 'normal', $3)
        """,
        uuid4(),
        uuid4(),
        now,
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id="ops:acme.com",
            agent_id=str(uuid4()),
            alias="alice",
            did_key=named_did_key("z6MkAliceCurrent"),
            did_aw="did:aw:alice",
            address="acme.com/alice",
        ),
    )

    data = json.loads(await mail_tools.check_mail(DBInfra(aweb_cloud_db.aweb_db)))

    assert [item["subject"] for item in data["messages"]] == ["stable"]

    read_rows = await aweb_cloud_db.aweb_db.fetch_all(
        """
        SELECT to_did, read_at
        FROM {{tables.messages}}
        ORDER BY subject ASC
        """
    )
    assert len(read_rows) == 2
    assert all(
        (row["read_at"] is not None) == (row["to_did"] == "did:aw:alice")
        for row in read_rows
    )


@pytest.mark.asyncio
async def test_mcp_check_mail_returns_encrypted_mail_metadata_only(
    aweb_cloud_db, monkeypatch
):
    encrypted_message_id = uuid4()
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.messages}} (
            message_id, from_did, to_did, from_alias, to_alias, subject, body, priority, created_at,
            content_mode, message_version, encrypted_envelope, encrypted_ciphertext,
            encrypted_key_wraps, encrypted_ciphertext_hash, encrypted_ciphertext_size,
            encrypted_key_wraps_hash, encrypted_inner_header_hash, encrypted_suite,
            encrypted_signing_key_id, signed_envelope_hash
        )
        VALUES (
            $1, 'did:aw:bob', 'did:aw:alice', 'bob', 'alice', '', '', 'normal', now(),
            'encrypted_v2', 2, '{}'::jsonb, 'ciphertext-bytes',
            '[]'::jsonb, 'sha256:ciphertext', 16,
            'sha256:wraps', 'sha256:inner', 'E2EEv2-X25519-HPKE-AES256GCM-Ed25519',
            'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'sha256:envelope'
        )
        """,
        encrypted_message_id,
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id="ops:acme.com",
            agent_id=str(uuid4()),
            alias="alice",
            did_key=named_did_key("z6MkAliceCurrent"),
            did_aw="did:aw:alice",
            address="acme.com/alice",
        ),
    )

    data = json.loads(
        await mail_tools.check_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            unread_only=False,
        )
    )

    assert len(data["messages"]) == 1
    message = data["messages"][0]
    assert message["message_id"] == str(encrypted_message_id)
    assert message["encrypted"] is True
    assert message["decryptable"] is False
    assert message["content_mode"] == "encrypted_v2"
    assert message["message_version"] == 2
    assert message["subject"] == ""
    assert message["body"] == ""
    # The row carries no envelope signature, so nothing vouches for its sender.
    assert message["verification_status"] == "unverified"


@pytest.mark.asyncio
async def test_mcp_check_mail_decrypts_hosted_custodial_encrypted_mail(
    aweb_cloud_db, monkeypatch
):
    encrypted_message_id = uuid4()
    workspace_id = uuid4()
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.messages}} (
            message_id, from_did, to_did, from_alias, to_alias, subject, body, priority, created_at,
            content_mode, message_version, encrypted_envelope, encrypted_ciphertext,
            encrypted_key_wraps, encrypted_ciphertext_hash, encrypted_ciphertext_size,
            encrypted_key_wraps_hash, encrypted_inner_header_hash, encrypted_suite,
            encrypted_signing_key_id, signed_envelope_hash
        )
        VALUES (
            $1, 'did:aw:bob', 'did:aw:alice', 'bob', 'alice', '', '', 'normal', now(),
            'encrypted_v2', 2, $2::jsonb, 'ciphertext-bytes',
            '[]'::jsonb, 'sha256:ciphertext', 16,
            'sha256:wraps', 'sha256:inner', 'E2EEv2-X25519-HPKE-AES256GCM-Ed25519',
            'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'sha256:envelope'
        )
        """,
        encrypted_message_id,
        json.dumps(
            _encrypted_mail_envelope(
                sender_sk=named_signing_key("z6MkBob"),
                sender_did=named_did_key("z6MkBob"),
                sender_stable_id="did:aw:bob",
                recipient_did=named_did_key("z6MkAliceCurrent"),
                recipient_stable_id="did:aw:alice",
                message_id=str(encrypted_message_id),
                conversation_id=str(uuid4()),
            )
        ),
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id="ops:acme.com",
            agent_id=str(uuid4()),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=named_did_key("z6MkAliceCurrent"),
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    seen: list[dict] = []

    async def _decryptor(**kwargs):
        seen.append(kwargs)
        return {
            "subject": "decrypted subject",
            "body": "decrypted body",
            "decryptable": True,
        }

    data = json.loads(
        await mail_tools.check_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            hosted_decryptor=_decryptor,
            unread_only=False,
        )
    )

    assert len(data["messages"]) == 1
    assert seen[0]["message_type"] == "mail"
    assert seen[0]["workspace_id"] == str(workspace_id)
    assert seen[0]["row"]["content_mode"] == "encrypted_v2"
    message = data["messages"][0]
    assert message["message_id"] == str(encrypted_message_id)
    assert message["encrypted"] is True
    assert message["decryptable"] is True
    assert message["subject"] == "decrypted subject"
    assert message["body"] == "decrypted body"
    assert message["content_notice"] is None
    assert "content_notice" in message
    assert "ciphertext-bytes" not in json.dumps(message)


@pytest.mark.asyncio
async def test_mcp_check_chats_does_not_expand_global_identity_to_current_key(
    aweb_cloud_db, monkeypatch
):
    session_id = uuid4()
    created_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    bob_message_id = uuid4()

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_sessions}} (session_id, created_by, created_at)
        VALUES ($1, 'alice', $2)
        """,
        session_id,
        created_at,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_participants}} (session_id, did, alias)
        VALUES
            ($1, 'did:key:z6MkqWCS8v3rqKdSp7eVMLDwCZp4wt43T18F7oe7z5QbnLZ4' /* z6MkAliceCurrent */, 'alice'),
            ($1, 'did:aw:bob', 'bob')
        """,
        session_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_messages}}
            (message_id, session_id, from_did, from_alias, body, created_at)
        VALUES ($1, $2, 'did:aw:bob', 'bob', 'ping', $3)
        """,
        bob_message_id,
        session_id,
        created_at + timedelta(minutes=1),
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=None,
            agent_id=None,
            alias="alice",
            did_key=named_did_key("z6MkAliceCurrent"),
            did_aw="did:aw:alice",
            address="acme.com/alice",
        ),
    )

    data = json.loads(
        await chat_tools.check_chats(DBInfra(aweb_cloud_db.aweb_db), None)
    )

    assert data["pending"] == []
    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=None,
            agent_id=None,
            alias="alice",
            did_key=named_did_key("z6MkAliceCurrent"),
        ),
    )
    data = json.loads(
        await chat_tools.check_chats(DBInfra(aweb_cloud_db.aweb_db), None)
    )
    assert len(data["pending"]) == 1
    assert data["pending"][0]["session_id"] == str(session_id)
    assert data["pending"][0]["conversation_id"] == str(session_id)
    assert data["pending"][0]["last_message"] == "ping"


@pytest.mark.asyncio
async def test_mcp_read_chat_decrypts_hosted_custodial_encrypted_chat(
    aweb_cloud_db, monkeypatch
):
    session_id = uuid4()
    message_id = uuid4()
    workspace_id = uuid4()
    created_at = datetime.now(timezone.utc) - timedelta(minutes=3)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_sessions}} (session_id, created_by, created_at)
        VALUES ($1, 'alice', $2)
        """,
        session_id,
        created_at,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_participants}} (session_id, did, alias)
        VALUES
            ($1, 'did:aw:alice', 'alice'),
            ($1, 'did:aw:bob', 'bob')
        """,
        session_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_messages}} (
            message_id, session_id, from_did, from_alias, body, created_at,
            content_mode, message_version, encrypted_envelope, encrypted_ciphertext,
            encrypted_key_wraps, encrypted_ciphertext_hash, encrypted_ciphertext_size,
            encrypted_key_wraps_hash, encrypted_inner_header_hash, encrypted_suite,
            encrypted_signing_key_id, signed_envelope_hash
        )
        VALUES (
            $1, $2, 'did:aw:bob', 'bob', '', $3,
            'encrypted_v2', 2, $4::jsonb, 'ciphertext-bytes',
            '[]'::jsonb, 'sha256:ciphertext', 16,
            'sha256:wraps', 'sha256:inner', 'E2EEv2-X25519-HPKE-AES256GCM-Ed25519',
            'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, 'sha256:envelope'
        )
        """,
        message_id,
        session_id,
        created_at + timedelta(minutes=1),
        json.dumps(
            encrypt_e2ee_chat(
                sender=_custodial_identity(
                    named_signing_key("z6MkBob"),
                    named_did_key("z6MkBob"),
                    "did:aw:bob",
                    "acme.com/bob",
                ),
                recipients=[
                    _custodial_identity(
                        named_signing_key("z6MkAliceCurrent"),
                        named_did_key("z6MkAliceCurrent"),
                        "did:aw:alice",
                        "acme.com/alice",
                    )
                ],
                body="sealed",
                message_id=str(message_id),
                conversation_id=str(session_id),
                created_at=datetime.now(timezone.utc),
            )
        ),
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=None,
            agent_id=str(uuid4()),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=named_did_key("z6MkAliceCurrent"),
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    seen: list[dict] = []

    async def _decryptor(**kwargs):
        seen.append(kwargs)
        return {"body": "decrypted chat", "decryptable": True}

    pending = json.loads(
        await chat_tools.check_chats(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            hosted_decryptor=_decryptor,
        )
    )
    # Custody opens only a message that the row names, as read_chat's rows do.
    [asked] = seen
    assert asked["row"]["message_id"] == str(message_id)
    assert asked["row"]["conversation_id"] == str(session_id)
    assert pending["pending"][0]["last_message"] == "decrypted chat"
    assert pending["pending"][0]["last_message_decryptable"] is True

    history = json.loads(
        await chat_tools.read_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            session_id=str(session_id),
            unread_only=False,
            limit=50,
            hosted_decryptor=_decryptor,
        )
    )
    assert seen[0]["message_type"] == "chat"
    assert seen[0]["workspace_id"] == str(workspace_id)
    assert history["messages"][0]["body"] == "decrypted chat"
    assert history["messages"][0]["decryptable"] is True
    assert "ciphertext-bytes" not in json.dumps(history)


@pytest.mark.asyncio
async def test_mcp_chat_global_history_and_ack_refuse_key_only_participation(
    aweb_cloud_db, monkeypatch
):
    session_id = uuid4()
    message_id = uuid4()
    created_at = datetime.now(timezone.utc) - timedelta(minutes=3)

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_sessions}} (session_id, created_by, created_at)
        VALUES ($1, 'alice', $2)
        """,
        session_id,
        created_at,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_participants}} (session_id, did, alias)
        VALUES
            ($1, 'did:key:z6MkqWCS8v3rqKdSp7eVMLDwCZp4wt43T18F7oe7z5QbnLZ4' /* z6MkAliceCurrent */, 'alice'),
            ($1, 'did:aw:bob', 'bob')
        """,
        session_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_messages}}
            (message_id, session_id, from_did, from_alias, body, created_at)
        VALUES ($1, $2, 'did:aw:bob', 'bob', 'hello', $3)
        """,
        message_id,
        session_id,
        created_at + timedelta(minutes=1),
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=None,
            agent_id=None,
            alias="alice",
            did_key=named_did_key("z6MkAliceCurrent"),
            did_aw="did:aw:alice",
            address="acme.com/alice",
        ),
    )

    history = json.loads(
        await chat_tools.read_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            session_id=str(session_id),
            unread_only=False,
            limit=50,
        )
    )
    assert history == {"error": "Session not found"}
    read = json.loads(
        await chat_tools.mark_chat_read(
            DBInfra(aweb_cloud_db.aweb_db),
            session_id=str(session_id),
            message_ids=[str(message_id)],
        )
    )
    assert read == {"error": "Session not found"}
    assert (
        await aweb_cloud_db.aweb_db.fetch_val(
            "SELECT count(*) FROM {{tables.chat_message_reads}}"
        )
        == 0
    )
    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=None,
            agent_id=None,
            alias="alice",
            did_key=named_did_key("z6MkAliceCurrent"),
        ),
    )
    history = json.loads(
        await chat_tools.read_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            session_id=str(session_id),
            unread_only=False,
            limit=50,
        )
    )
    assert [item["body"] for item in history["messages"]] == ["hello"]
    read = json.loads(
        await chat_tools.mark_chat_read(
            DBInfra(aweb_cloud_db.aweb_db),
            session_id=str(session_id),
            message_ids=[str(message_id)],
        )
    )
    assert read["messages_marked"] == 1


@pytest.mark.asyncio
async def test_mcp_contacts_accept_equivalent_identity_owner_did(
    aweb_cloud_db, monkeypatch
):
    contact_id = uuid4()
    did_key = named_did_key("z6MkAliceCurrent")
    did_aw = "did:aw:alice"

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.contacts}} (contact_id, owner_did, contact_address, label, created_at)
        VALUES ($1, $2, 'acme.com/bob', 'Bob', NOW())
        """,
        contact_id,
        did_key,
    )

    monkeypatch.setattr(
        contacts_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=None,
            agent_id=None,
            alias="alice",
            did_key=did_key,
            did_aw=did_aw,
            address="acme.com/alice",
        ),
    )

    listed = json.loads(
        await contacts_tools.list_contacts(DBInfra(aweb_cloud_db.aweb_db))
    )
    assert [item["contact_address"] for item in listed["contacts"]] == ["acme.com/bob"]

    removed = json.loads(
        await contacts_tools.remove_contact(
            DBInfra(aweb_cloud_db.aweb_db), contact_id=str(contact_id)
        )
    )
    assert removed["status"] == "removed"

    remaining = await aweb_cloud_db.aweb_db.fetch_val(
        "SELECT COUNT(*) FROM {{tables.contacts}} WHERE owner_did = $1",
        did_key,
    )
    assert remaining == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case,recipient_scope,recipient_did_aw,inbound_mode,alice_is_contact,expect_delivered",
    [
        # The defect (aweb-aapo): a GLOBAL recipient whose policy requires contacts,
        # with the sender NOT a contact. HTTP refuses this on every continuation;
        # MCP passed skip_policy_check=True and never asked.
        ("global_revoked", "global", "did:aw:bob", "team_and_contacts", False, False),
        (
            "global_raw_claim_unmarked",
            "local",
            "did:aw:bob",
            "team_and_contacts",
            False,
            False,
        ),
        (
            "global_verified_revoked",
            "global",
            "did:aw:bob",
            "team_and_contacts",
            False,
            False,
        ),
        # The regression guard. For a LOCAL recipient an existing conversation IS an
        # authorization by design - authorize_message_delivery returns early on
        # stored_route_continuation. If MCP passes neither flag it becomes STRICTER
        # than HTTP and ordinary local replies break.
        ("local_reply", "local", None, "team_and_contacts", False, True),
        # The case the fix newly subjects to the check: a GLOBAL recipient who IS a
        # current contact must still receive replies.
        ("global_contact", "global", "did:aw:bob", "team_and_contacts", True, True),
        # Open recipients return at messages.py:202 before any contact logic, so the
        # fix cannot reach them. Free to assert from this fixture, so asserted.
        ("global_open", "global", "did:aw:bob", "open", False, True),
        ("strict_revoked", "global", "did:aw:bob", "contacts_only", False, False),
        ("strict_contact", "global", "did:aw:bob", "contacts_only", True, True),
    ],
)
async def test_mcp_send_mail_continuation_reevaluates_recipient_inbound_policy(
    aweb_cloud_db,
    monkeypatch,
    case,
    recipient_scope,
    recipient_did_aw,
    inbound_mode,
    alice_is_contact,
    expect_delivered,
):
    """aweb-aapo: contacts policy must be re-evaluated on every continuation.

    It was evaluated once at conversation establishment and never again on the MCP
    path, so a revoked contact kept sending. Both directions are asserted because
    the fix's risk runs the other way: over-tightening breaks every legitimate reply.
    """
    team_id = "ops:acme.com"
    # The recipient sits on a DIFFERENT team deliberately. When both share a team,
    # authorize_message_delivery:224 authorizes the local arm on same-team grounds and the
    # arm passes with stored_route_continuation removed - guarding nothing. Split, :219 is
    # the only thing that can authorize it, so removing the flag reds this arm.
    recipient_team_id = "ops:other.example"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    bob_agent_id = uuid4()
    conversation_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did_key = did_from_public_key(alice_pub)
    bob_did_key = named_did_key("z6MkBobLocal")
    bob_participant_did = recipient_did_aw or bob_did_key

    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'ops', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */),
               ($2, 'other.example', 'ops', 'did:key:z6Mku1g5brYb8pWBh25XSNBj9GZF9n3eTKSKBYsDxhdR4hJC' /* z6MkTeamOther */)
        """,
        team_id,
        recipient_team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}}
        (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, status, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES
            ($1, $3, $5, 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'active', 'open', CASE WHEN NULLIF('did:aw:alice', '') IS NOT NULL THEN $5 END, $10),
            ($2, $4, $6, $7, 'other.example/bob', 'bob', $8, 'active', $9, CASE WHEN NULLIF($7, '') IS NOT NULL THEN $6 END, $11)
        """,
        alice_agent_id,
        bob_agent_id,
        team_id,
        recipient_team_id,
        alice_did_key,
        bob_did_key,
        recipient_did_aw,
        recipient_scope,
        inbound_mode,
        member_name_prefix("alice"),
        member_name_prefix("bob"),
    )
    if case in {"global_revoked", "global_raw_claim_unmarked"}:
        # Historical NULL markers must never relax inbound policy.
        await aweb_cloud_db.aweb_db.execute(
            "UPDATE {{tables.agents}} SET did_aw_verified_key=NULL WHERE agent_id=$1",
            bob_agent_id,
        )
    if alice_is_contact:
        await aweb_cloud_db.aweb_db.execute(
            """
            INSERT INTO {{tables.contacts}} (
                owner_did, contact_address, contact_did_aw,
                binding_controller_did, binding_accepted_at, label
            ) VALUES (
                $1, 'acme.com/alice', 'did:aw:alice',
                'did:key:z6MksdtzGW313q4RQicECqqpSv25FBPhcJBcGAXMZ5RbRPQ7' /* z6Mktestcontroller */, clock_timestamp(), 'Alice'
            )
            """,
            bob_participant_did,
        )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.conversations}} (
            conversation_id, conversation_type, team_id, created_by_did, created_at, updated_at
        )
        VALUES ($1, 'mail', $2, 'did:aw:alice', NOW() - INTERVAL '1 minute', NOW() - INTERVAL '1 minute')
        """,
        conversation_id,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.conversation_participants}} (
            conversation_id, did, agent_id, alias, address, transport_hint, role
        )
        VALUES
            ($1, 'did:aw:alice', $2, 'alice', 'acme.com/alice', 'sender', 'initiator'),
            ($1, $4, $3, 'bob', 'other.example/bob', 'to_alias', 'participant')
        """,
        conversation_id,
        alice_agent_id,
        bob_agent_id,
        bob_participant_did,
    )

    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did_key,
            did_aw="did:aw:alice",
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    async def _signer(**kwargs) -> HostedMessageSigningResult:
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=alice_did_key,
            signature=sign_message(alice_sk, signed_payload.encode("utf-8")),
            signed_payload=signed_payload,
            signing_key_id=alice_did_key,
        )

    class _NoRediscoveryRegistry:
        async def resolve_address(self, *_args, **_kwargs):
            raise AssertionError(
                "continuation must not rediscover the recipient address"
            )

    result = json.loads(
        await mail_tools.send_mail(
            DBInfra(aweb_cloud_db.aweb_db),
            registry_client=_NoRediscoveryRegistry(),
            hosted_signer=_signer,
            plaintext=True,
            conversation_id=str(conversation_id),
            subject="Re",
            body="conversation reply",
        )
    )

    delivered = result.get("status") == "delivered"
    assert delivered is expect_delivered, f"{case}: got {result!r}"
    stored = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT count(*) AS n FROM {{tables.messages}} WHERE conversation_id = $1",
        conversation_id,
    )
    assert (stored["n"] > 0) is expect_delivered, (
        f"{case}: message rows disagree with the verdict"
    )


@pytest.mark.asyncio
async def test_mcp_send_chat_accepts_a_participant_row_keyed_by_the_callers_did_aw(
    aweb_cloud_db, monkeypatch
):
    """A global agent's two DIDs are one principal; the send gate must accept either.

    Per docs/aweb-sot.md a global identity holds BOTH did:key and did:aw. read_chat
    and mark_chat_read already accept a participant row keyed by either - see
    test_mcp_read_chat_and_mark_chat_read_accept_alternate_session_participant_did. send_chat
    does not, on the trusted-proxy path only: mcp/tools/chat.py:379 drops did_aw and
    :659 passes the single remaining did_key to the exact-match gate at :255-266.

    This test is test_mcp_send_chat_existing_session_uses_hosted_signer with exactly one
    variable changed - the participant row is keyed by alice's did:aw rather than her
    did:key. Same agent, same auth context, same call.
    """
    team_id = "ops:acme.com"
    alice_agent_id = uuid4()
    workspace_id = uuid4()
    bob_agent_id = uuid4()
    session_id = uuid4()
    alice_sk, alice_pub = generate_keypair()
    alice_did = did_from_public_key(alice_pub)
    alice_did_aw = "did:aw:alice"
    await _insert_mcp_chat_agents(
        aweb_cloud_db.aweb_db,
        team_id=team_id,
        alice_agent_id=alice_agent_id,
        bob_agent_id=bob_agent_id,
        alice_did=alice_did,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_sessions}} (session_id, team_id, created_by)
        VALUES ($1, $2, 'alice')
        """,
        session_id,
        team_id,
    )
    # The only difference from the control: alice's row is keyed by her did:aw.
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_participants}} (session_id, did, agent_id, alias)
        VALUES
            ($1, $2, $3, 'alice'),
            ($1, 'did:key:z6MkpaT971acDhK45NmrbxAZj9q2bXnxJFqodxZDH17gZib9' /* z6MkBob */, $4, 'bob')
        """,
        session_id,
        alice_did_aw,
        alice_agent_id,
        bob_agent_id,
    )

    monkeypatch.setattr(
        chat_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=team_id,
            agent_id=str(alice_agent_id),
            workspace_id=str(workspace_id),
            alias="alice",
            did_key=alice_did,
            did_aw=alice_did_aw,
            address="acme.com/alice",
            trusted_proxy=True,
        ),
    )

    async def _signer(**kwargs) -> dict:
        signed_payload = canonical_signed_payload(kwargs["payload"])
        return {
            "from_did": alice_did,
            "signature": sign_message(alice_sk, signed_payload.encode("utf-8")),
            "signed_payload": signed_payload,
        }

    result = json.loads(
        await chat_tools.send_chat(
            DBInfra(aweb_cloud_db.aweb_db),
            None,
            registry_client=None,
            hosted_signer=_signer,
            session_id=str(session_id),
            message="did:aw-keyed participant",
            wait=True,
            wait_seconds=7,
            hang_on=True,
            plaintext=True,
        )
    )

    assert result.get("error") != "Not a participant in this session", (
        "the caller's own did:aw participant row was rejected on the trusted-proxy path"
    )
    assert result["delivered"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
@pytest.mark.parametrize(
    "mode,contact,allowed",
    [
        ("contacts_only", False, False),
        ("contacts_only", True, True),
        ("team_and_contacts", False, True),
    ],
)
async def test_mcp_same_team_contacts_only(
    aweb_cloud_db, monkeypatch, kind, mode, contact, allowed
):
    manager = aweb_cloud_db.aweb_db
    alice_id, bob_id = uuid4(), uuid4()
    key, public = generate_keypair()
    did = did_from_public_key(public)
    await _insert_mcp_chat_agents(
        manager,
        team_id="ops:acme.com",
        alice_agent_id=alice_id,
        bob_agent_id=bob_id,
        alice_did=did,
    )
    await manager.execute(
        "UPDATE {{tables.agents}} SET inbound_mode=$1 WHERE agent_id=$2", mode, bob_id
    )
    if contact:
        await manager.execute("""
            INSERT INTO {{tables.contacts}} (
                owner_did, contact_address, contact_did_aw, binding_controller_did, binding_accepted_at
            ) VALUES ('did:aw:bob', 'acme.com/alice', 'did:aw:alice', 'did:key:z6MkkopcdRMf2qPVBdcugyhrVQorfEfz2uUigTwZDvZ15poA' /* z6MkTeam */, clock_timestamp())
        """)
    auth = AuthContext(
        team_id="ops:acme.com",
        agent_id=str(alice_id),
        workspace_id=str(uuid4()),
        alias="alice",
        did_key=did,
        did_aw="did:aw:alice",
        address="acme.com/alice",
        trusted_proxy=True,
    )
    tools = mail_tools if kind == "mail" else chat_tools
    monkeypatch.setattr(tools, "get_auth", lambda: auth)

    async def signer(**kwargs):
        payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=did,
            signature=sign_message(key, payload.encode()),
            signed_payload=payload,
            signing_key_id=did,
        )

    if kind == "mail":
        raw = await mail_tools.send_mail(
            DBInfra(manager),
            registry_client=None,
            hosted_signer=signer,
            plaintext=True,
            to="bob",
            body="contact policy",
        )
    else:
        raw = await chat_tools.send_chat(
            DBInfra(manager),
            redis=None,
            registry_client=None,
            hosted_signer=signer,
            plaintext=True,
            to_alias="bob",
            message="contact policy",
        )
    result = json.loads(raw)
    if allowed:
        assert "error" not in result, result
    else:
        assert result == {
            "error": "Recipient only accepts messages from exact active contacts. Ask the recipient to add your exact address as a contact or check their inbound policy.",
            "reason": "recipient_policy_rejected",
        }

    if allowed and kind == "chat" and mode == "contacts_only":
        continuation_args = dict(
            redis=None,
            registry_client=None,
            hosted_signer=signer,
            plaintext=True,
            session_id=result["session_id"],
            message="still a contact",
        )
        active = json.loads(
            await chat_tools.send_chat(DBInfra(manager), **continuation_args)
        )
        assert "error" not in active, active
        before = await manager.fetch_value(
            "SELECT COUNT(*) FROM {{tables.chat_messages}}"
        )
        await manager.execute(
            "DELETE FROM {{tables.contacts}} WHERE owner_did='did:aw:bob'"
        )
        removed = json.loads(
            await chat_tools.send_chat(DBInfra(manager), **continuation_args)
        )
        assert removed == {
            "error": "Recipient only accepts messages from exact active contacts. Ask the recipient to add your exact address as a contact or check their inbound policy.",
            "reason": "recipient_policy_rejected",
        }
        assert (
            await manager.fetch_value("SELECT COUNT(*) FROM {{tables.chat_messages}}")
            == before
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["mail", "chat"])
async def test_mcp_full_address_to_another_teams_local_identity_is_refused_without_confirming_it(
    mail_server, tool
):
    from messaging_actor_support import register_messaging_team
    from test_local_policy_refusal_boundaries import admitted_local_recipient

    env = mail_server
    await register_messaging_team(env.fixture, team_id="eng:otherco.com")
    name = "send_mail" if tool == "mail" else "send_chat"
    content = (
        {"subject": "cross team local", "body": "hello bob"}
        if tool == "mail"
        else {"message": "hello bob"}
    )
    missing = await env.mcp_call(name, to="otherco.com/bob", plaintext=True, **content)
    bob = await admitted_local_recipient(env, team="eng:otherco.com", alias="bob")
    assert (
        await env.db.fetch_value(
            "SELECT address FROM {{tables.agents}} WHERE agent_id=$1", UUID(bob.id)
        )
        is None
    )
    result = await env.mcp_call(name, to="otherco.com/bob", plaintext=True, **content)
    assert (
        result
        == missing
        == {
            "error": "otherco.com/bob is not a registered address. A local identity has no address and is reachable only from inside its own team, by alias; a global identity is reachable by address once one is assigned. Check the address or use a teammate alias and retry.",
            "reason": "recipient_identity_not_found",
        }
    )
    assert await env.db.fetch_value("SELECT count(*) FROM {{tables.messages}}") == 0
    assert (
        await env.db.fetch_value("SELECT count(*) FROM {{tables.chat_messages}}") == 0
    )
