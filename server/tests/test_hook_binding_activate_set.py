"""One owner act activates a set of hook bindings (docs/owner-act.md,
``hook-binding.activate-set``).

Real PostgreSQL, a real in-process AWID registry holding the team's controller
key, and real ``aweb.owner-act/1`` acts signed with that key and verified by the
hooks kit's verifier. Nothing in between is mocked.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from aweb_naapp.hooks.owner_act import PREFIX, hook_binding_set_subject
from aweb_naapp.hooks.strictjson import canonical

from aweb.embedding import activate_hook_binding_set
from aweb.hook_bindings import (
    PRODUCTION,
    REGISTRATION,
    HookBinding,
    activate_binding,
    activate_binding_set,
    binding_subject,
    list_app_bindings,
)
from aweb.service_errors import ConflictError, ForbiddenError, NotFoundError
from tests import test_hook_binding_activation as binding_fixtures
from tests.installation_fixtures import install_fixture_app
from tests.test_hook_binding_activation import (
    AUDIENCE,
    OTHER_TEAM,
    TEAM,
    _did,
)
from tests.test_hook_binding_embedding import _handles
from tests.test_hook_bindings_http import _body, _client

__all__ = ["env"]

env = binding_fixtures.env

SET = "hook-binding.activate-set"
BOTH = (REGISTRATION, PRODUCTION)
_ROOT = Path(__file__).resolve().parents[2]


def _subject(binding) -> dict:
    """The binding as a hook-binding.activate names it, built here from the row."""
    subject = {
        "binding_id": str(binding.binding_id),
        "installation_id": binding.installation_id,
        "generation": binding.generation,
        "app_id": binding.app_id,
        "origin": binding.origin,
        "digest": binding.digest,
        "kind": binding.kind,
        "catalog_id": binding.catalog_id,
        "catalog_version": binding.catalog_version,
        "hook": binding.hook,
    }
    if binding.kind == REGISTRATION:
        subject.update(
            tool=binding.tool,
            method=binding.method,
            path=binding.path,
            scopes=list(binding.scopes),
        )
    else:
        subject["reads"] = list(binding.reads)
    return subject


def _sign(env, bindings, *, act=SET, team_id=TEAM, subject=None) -> tuple[bytes, str]:
    """The owner's act for the set of ``bindings``, as the owner's client signs it."""
    if subject is None:
        ordered = sorted(bindings, key=lambda b: str(b.binding_id))
        subject = hook_binding_set_subject([_subject(b) for b in ordered])
    issued = datetime.now(UTC).replace(microsecond=0)
    fields = {
        "v": 1,
        "type": "aweb.owner-act",
        "act": act,
        "team_id": team_id,
        "aud": AUDIENCE,
        "team_key_did": _did(env.owner.key),
        "subject": subject,
        "issued_at": issued.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (issued + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "nonce": secrets.token_hex(16),
    }
    signing = PREFIX + canonical(fields)
    signature = base64.b64encode(env.owner.key.sign(signing).signature).decode()
    return signing, signature.rstrip("=")


_BASE = (_ROOT / "test-vectors/app-manifests/app-manifest-v2-v1.json").read_text()


async def _installed(
    env, app_id, hooks, *, team_id=TEAM, version="1.0.0", hook_keys=True
):
    """The app installed in the team from its manifest, as the product installs
    it, or updated to it: its bindings, pending. The app receives a hook, or
    produces one, or both."""
    base = json.loads(_BASE)["base_manifests"]["v2"]
    manifest = json.loads(json.dumps(base).replace("fixture", app_id))
    origin = f"https://{app_id}.example"
    manifest["app"] |= {"origin": origin, "version": version}
    if hook_keys:
        manifest["app_keys"][0]["purposes"].append("hook-event")
    catalog = {"id": "aweb.hooks", "version": 1}
    manifest["hooks"] = {
        "registration_version": 1,
        "registrations": [
            {
                "catalog": catalog,
                "hook": "post-command-hook",
                "tool": "audit-ingest",
                "scopes": [f"{app_id}:write"],
            }
        ]
        if REGISTRATION in hooks
        else [],
        "productions": [
            {
                "catalog": catalog,
                "hook": "post-manifest-command-hook",
                "reads": ["workspace-read"],
            }
        ]
        if PRODUCTION in hooks
        else [],
    }
    await install_fixture_app(
        env.db,
        team_id=team_id,
        app_id=app_id,
        origin=origin,
        app_version=version,
        manifest_version=2,
        manifest=json.dumps(manifest).encode(),
    )
    bindings = await list_app_bindings(env.db, team_id=team_id, app_id=app_id)
    return [b for b in bindings if b.state == "pending"]


async def _states(env, app_id, *, team_id=TEAM) -> dict[str, str]:
    bindings = await list_app_bindings(env.db, team_id=team_id, app_id=app_id)
    return {str(b.binding_id): b.state for b in bindings if b.state != "superseded"}


async def _activate_set(env, signing, signature, *, team_id=TEAM):
    return await activate_binding_set(
        env.db,
        env.verifier,
        team_id=team_id,
        signing=signing,
        signature=signature,
    )


@pytest.mark.asyncio
async def test_one_act_activates_every_pending_binding_of_its_installations(env):
    logs = await _installed(env, "logs", BOTH)
    vault = await _installed(env, "vault", [REGISTRATION])
    registration, production = logs
    signing, signature = _sign(env, [*logs, *vault])

    active = await _activate_set(env, signing, signature)

    assert [str(b.binding_id) for b in active] == sorted(
        str(b.binding_id) for b in [*logs, *vault]
    )
    assert {b.state for b in active} == {"active"}
    assert all(b.active_from - b.activated_at == timedelta(seconds=60) for b in active)
    stored = await env.db.fetch_all(
        "SELECT activation_act_sha256 FROM {{tables.app_hook_bindings}}"
        " WHERE binding_id = ANY($1::UUID[])",
        [b.binding_id for b in active],
    )
    assert len(stored) == 3
    assert {row["activation_act_sha256"] for row in stored} == {
        hashlib.sha256(signing).hexdigest()
    }
    assert registration.installation_id != vault[0].installation_id


@pytest.mark.asyncio
async def test_a_set_that_leaves_a_pending_binding_out_is_refused(env):
    registration, production = await _installed(env, "logs", BOTH)
    signing, signature = _sign(env, [registration])

    with pytest.raises(ConflictError, match="subject_mismatch"):
        await _activate_set(env, signing, signature)

    assert set((await _states(env, "logs")).values()) == {"pending"}


@pytest.mark.asyncio
@pytest.mark.parametrize("hooks", [(REGISTRATION,), BOTH], ids=["changed", "one-more"])
async def test_a_set_whose_app_was_updated_after_the_owner_saw_it_is_refused(
    env, hooks
):
    first = await _installed(env, "logs", [REGISTRATION])
    signing, signature = _sign(env, first)
    second = await _installed(env, "logs", hooks, version="2.0.0")
    assert second[0].installation_id == first[0].installation_id

    with pytest.raises(ConflictError, match="subject_mismatch"):
        await _activate_set(env, signing, signature)

    assert await _states(env, "logs") == {str(b.binding_id): "pending" for b in second}


@pytest.mark.asyncio
async def test_an_installation_of_another_team_is_refused(env):
    ours = await _installed(env, "logs", [REGISTRATION])
    theirs = await _installed(env, "logs", [REGISTRATION], team_id=OTHER_TEAM)
    # Both teams have the registry's key in this fixture, so the act verifies
    # for our team: only the installation's team refuses it.
    signing, signature = _sign(env, [*ours, *theirs])

    with pytest.raises(NotFoundError):
        await _activate_set(env, signing, signature)

    assert set((await _states(env, "logs")).values()) == {"pending"}
    assert set((await _states(env, "logs", team_id=OTHER_TEAM)).values()) == {"pending"}


@pytest.mark.asyncio
async def test_an_installation_the_server_does_not_hold_is_refused(env):
    (registration,) = await _installed(env, "logs", [REGISTRATION])
    elsewhere = _subject(registration) | {
        "binding_id": str(uuid4()),
        "installation_id": str(uuid4()),
    }
    both = sorted([_subject(registration), elsewhere], key=lambda s: s["binding_id"])
    signing, signature = _sign(env, [], subject=hook_binding_set_subject(both))

    with pytest.raises(NotFoundError):
        await _activate_set(env, signing, signature)

    assert set((await _states(env, "logs")).values()) == {"pending"}


@pytest.mark.asyncio
async def test_one_binding_that_cannot_activate_keeps_the_whole_set_pending(env):
    logs = await _installed(env, "logs", BOTH)
    vault = await _installed(env, "vault", [PRODUCTION], hook_keys=False)
    signing, signature = _sign(env, [*logs, *vault])

    with pytest.raises(ConflictError, match="^hook_keys_required: "):
        await _activate_set(env, signing, signature)

    assert set((await _states(env, "logs")).values()) == {"pending"}
    assert set((await _states(env, "vault")).values()) == {"pending"}
    # The act is unused too: the owner may send it again.
    assert not await env.db.fetch_value(
        "SELECT COUNT(*) FROM {{tables.owner_act_nonces}}"
    )


@pytest.mark.asyncio
async def test_a_set_act_is_used_once(env):
    first = await _installed(env, "logs", [REGISTRATION])
    signing, signature = _sign(env, first)
    await _activate_set(env, signing, signature)
    with pytest.raises(ConflictError, match="nonce_reused"):
        await _activate_set(env, signing, signature)
    assert set((await _states(env, "logs")).values()) == {"active"}

    await _installed(env, "logs", [REGISTRATION], version="2.0.0")

    with pytest.raises(ConflictError, match="nonce_reused"):
        await _activate_set(env, signing, signature)

    assert set((await _states(env, "logs")).values()) == {"pending"}


@pytest.mark.asyncio
async def test_each_route_takes_only_its_own_act(env):
    (registration,) = await _installed(env, "logs", [REGISTRATION])

    # A set act does not activate one binding.
    signing, signature = _sign(env, [registration])
    with pytest.raises(ForbiddenError, match="act_not_allowed"):
        await activate_binding(
            env.db,
            env.verifier,
            team_id=TEAM,
            binding_id=registration.binding_id,
            signing=signing,
            signature=signature,
        )
    # A single activation, or a set subject under the single act's name, does
    # not activate a set.
    signing, signature = env.owner.sign("hook-binding.activate", registration)
    with pytest.raises(ForbiddenError, match="act_not_allowed"):
        await _activate_set(env, signing, signature)

    assert set((await _states(env, "logs")).values()) == {"pending"}


@pytest.mark.asyncio
async def test_the_route_activates_the_set_and_answers_its_bindings(env, monkeypatch):
    registration, production = await _installed(env, "logs", BOTH)
    signing, signature = _sign(env, [registration, production])

    async with await _client(env, monkeypatch, team_id=OTHER_TEAM) as other:
        refused = await other.post(
            "/v1/apps/hook-bindings/activate-set", json=_body(signing, signature)
        )
    assert refused.status_code == 403, refused.text
    assert "team_mismatch" in refused.text

    async with await _client(env, monkeypatch) as client:
        answer = await client.post(
            "/v1/apps/hook-bindings/activate-set", json=_body(signing, signature)
        )
        again = await client.post(
            "/v1/apps/hook-bindings/activate-set", json=_body(signing, signature)
        )

    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["team_id"] == TEAM
    assert [row["binding_id"] for row in body["bindings"]] == sorted(
        [str(registration.binding_id), str(production.binding_id)]
    )
    assert {row["state"] for row in body["bindings"]} == {"active"}
    assert {row["kind"] for row in body["bindings"]} == {REGISTRATION, PRODUCTION}
    assert again.status_code == 409, again.text
    assert "nonce_reused" in again.text


@pytest.mark.asyncio
async def test_an_embedding_host_delivers_the_set_for_its_own_team_only(env):
    registration, production = await _installed(env, "logs", BOTH)
    signing, signature = _sign(env, [registration, production])

    with pytest.raises(ForbiddenError, match="team_mismatch"):
        await activate_hook_binding_set(
            **_handles(env), team_id=OTHER_TEAM, act=signing, signature=signature
        )
    assert set((await _states(env, "logs")).values()) == {"pending"}

    active = await activate_hook_binding_set(
        **_handles(env), team_id=TEAM, act=signing, signature=signature
    )
    assert len(active) == 2
    assert {b.state for b in active} == {"active"}


_VECTOR = json.loads((_ROOT / "docs/vectors/owner-act-set-v1.json").read_text())


@pytest.mark.parametrize("case", _VECTOR["positive_cases"], ids=lambda c: c["name"])
def test_the_stored_rows_give_the_vectors_subject(case):
    """The rows this server stores give the subject the owner's client signs."""
    unset = dict.fromkeys(
        (
            "tool",
            "method",
            "path",
            "ended_by",
            "activated_at",
            "active_from",
            "revoked_at",
        )
    )
    rows = [
        HookBinding(
            **{**unset, "scopes": (), "reads": (), **named},
            team_id=case["act"]["team_id"],
            state="pending",
        )
        for named in case["bindings"]
    ]
    assert (
        hook_binding_set_subject([binding_subject(row) for row in rows])
        == case["act"]["subject"]
    )
