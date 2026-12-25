"""The subject an owner signs for a hook binding, derived in process.

The app origin is a real TLS server, fetched through the real egress guard;
the bindings are written from the fetched manifest as an install writes them,
in PostgreSQL. Activation's subject is given only while the origin serves the
pinned bytes and they declare the stored binding; revocation's needs no origin.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4

import pytest

import test_app_manifest_fetch as manifest_fixture
from aweb.app_manifests import ManifestFetchError
from aweb.embedding import (
    BindingSubjectRefused,
    activate_hook_binding,
    hook_binding_owner_act_subject,
    list_hook_bindings,
    revoke_hook_binding,
)
from aweb.hook_binding_subject import _require_declared
from aweb.hook_bindings import binding_subject
from aweb.installation_hooks import write_manifest_bindings_on
from aweb.service_errors import NotFoundError
from aweb.team_key_pins import txt_resolver_for
from tests import test_hook_binding_activation as binding_fixtures
from tests.installation_fixtures import seed_pending_installation
from tests.test_hook_binding_activation import AUDIENCE, OTHER_TEAM, TEAM

env = binding_fixtures.env
origin = manifest_fixture.origin
pytestmark = pytest.mark.asyncio

CATALOG = {"id": "aweb.hooks", "version": 1}
ACTIVATE, REVOKE = "hook-binding.activate", "hook-binding.revoke"


def hooked_manifest(origin, **app_changes) -> bytes:
    """The fixture manifest with one registration and one production, their
    scopes and reads listed out of code-point order."""
    doc = json.loads(origin.manifest(**app_changes))
    doc["app_keys"][0]["purposes"].append("hook-event")
    doc["hooks"] = {
        "registration_version": 1,
        "registrations": [
            {
                "catalog": CATALOG,
                "hook": "post-command-hook",
                "tool": "audit-ingest",
                "scopes": ["fixture:write", "fixture:append"],
            }
        ],
        "productions": [
            {
                "catalog": CATALOG,
                "hook": "post-manifest-command-hook",
                "reads": ["workspace-read", "workspace-list"],
            }
        ],
    }
    return (json.dumps(doc, indent=2) + "\n").encode()


async def _installed(env, origin, *, identity=True):
    """The app installed from the origin's manifest: its two pending bindings."""
    origin.publish(hooked_manifest(origin))
    fetched = await origin.fetcher.fetch(origin.url)  # nonliteral-call: HTTP, not SQL
    await seed_pending_installation(
        env.db,
        team_id=TEAM,
        app_id=fetched.manifest.app_id,
        origin=fetched.origin,
        app_version="1.0.0",
        manifest_version=2,
        digest=fetched.digest,
        granted_scopes=[],
    )
    async with env.db.transaction() as tx:
        bindings = await write_manifest_bindings_on(
            tx,
            team_id=TEAM,
            fetched=fetched,
            installation_id=str(uuid4()) if identity else None,
            generation=1 if identity else None,
        )
    by_kind = {binding.kind: binding for binding in bindings}
    return by_kind["registration"], by_kind["production"]


async def _subject_of(env, origin, binding, act, *, team_id=TEAM):
    return await hook_binding_owner_act_subject(
        db=env.db,
        team_id=team_id,
        binding_id=str(binding.binding_id),
        act=act,
        fetcher=origin.fetcher,
    )


async def test_the_subject_is_the_stored_binding_the_manifest_declares(env, origin):
    registration, production = await _installed(env, origin)

    listed = await list_hook_bindings(db=env.db, team_id=TEAM, app_id="fixture")
    activates = await _subject_of(env, origin, registration, ACTIVATE)
    produces = await _subject_of(env, origin, production, ACTIVATE)

    assert {b.binding_id for b in listed} == {
        registration.binding_id,
        production.binding_id,
    }
    # What the server compares a delivered act's subject with.
    assert activates == binding_subject(registration)
    assert produces == binding_subject(production)
    assert activates["scopes"] == ["fixture:append", "fixture:write"]
    assert (activates["tool"], activates["method"]) == ("audit-ingest", "POST")
    assert produces["reads"] == ["workspace-list", "workspace-read"]


async def test_activation_is_refused_once_the_origin_serves_other_bytes(env, origin):
    registration, _ = await _installed(env, origin)
    origin.publish(hooked_manifest(origin, version="9.9.9"))

    with pytest.raises(BindingSubjectRefused) as refused:
        await _subject_of(env, origin, registration, ACTIVATE)

    assert refused.value.code == "binding_manifest_mismatch"
    assert refused.value.status_code == 409


async def test_a_newer_manifest_version_beside_the_installed_one_changes_nothing(
    env, origin
):
    registration, _ = await _installed(env, origin)
    status, catalog, headers = origin.routes[manifest_fixture.CATALOG]
    catalog = json.loads(catalog)
    newer = json.dumps({"manifest_version": 3, "app": {"id": "fixture"}}).encode()
    catalog["variants"].append(
        {
            "manifest_version": 3,
            "url": "/newer.json",
            "digest": manifest_fixture.digest(newer),
        }
    )
    origin.routes[manifest_fixture.CATALOG] = (
        status,
        json.dumps(catalog).encode(),
        headers,
    )
    origin.routes["/newer.json"] = (200, newer, [])

    subject = await _subject_of(env, origin, registration, ACTIVATE)

    assert subject == binding_subject(registration)


async def test_activation_is_refused_when_the_binding_differs_from_the_manifest(
    env, origin
):
    """The comparison itself, on a binding that is not what the manifest declares.

    A stored row is written from its manifest, so the differing binding is made
    in memory and no row is changed.
    """
    registration, production = await _installed(env, origin)
    differing = (
        replace(registration, path="/v1/other"),
        replace(registration, scopes=("fixture:write",)),
        replace(production, reads=("workspace-list",)),
        replace(production, hook="another-hook"),
    )

    for binding in differing:
        with pytest.raises(BindingSubjectRefused) as refused:
            await _require_declared(binding, origin.fetcher, manifest_version=2)
        assert refused.value.code == "binding_manifest_mismatch"
    for binding in (registration, production):
        await _require_declared(binding, origin.fetcher, manifest_version=2)


async def test_revocation_names_the_stored_binding_without_the_origin(env, origin):
    registration, _ = await _installed(env, origin)
    origin.publish(hooked_manifest(origin, version="9.9.9"))
    seen = len(origin.tls.seen)

    subject = await _subject_of(env, origin, registration, REVOKE)

    assert subject == binding_subject(registration)
    assert len(origin.tls.seen) == seen


async def test_an_unreachable_origin_refuses_activation_with_the_manifests_code(
    env, origin
):
    registration, _ = await _installed(env, origin)
    origin.routes.clear()

    with pytest.raises(ManifestFetchError) as refused:
        await _subject_of(env, origin, registration, ACTIVATE)

    # An origin that was reached and did not answer with a manifest is the
    # retryable case: 502, where every other manifest refusal is 422.
    assert refused.value.code.endswith("_unavailable")
    assert refused.value.status_code == 502


async def test_the_subject_given_is_the_one_the_server_accepts_until_the_binding_ends(
    env, origin
):
    registration, _ = await _installed(env, origin)
    handles = {
        "db": env.db,
        "registry_client": env.registry,
        "txt_resolver": txt_resolver_for(SimpleNamespace()),
        "public_origin": AUDIENCE,
    }

    # The owner signs exactly the subject the call gave; the server takes it.
    subject = await _subject_of(env, origin, registration, ACTIVATE)
    signing, signature = env.owner.sign(ACTIVATE, registration, **subject)
    active = await activate_hook_binding(
        **handles,
        binding_id=str(registration.binding_id),
        act=signing,
        signature=signature,
    )
    assert active.state == "active"
    assert active.activation_act_sha256 == hashlib.sha256(signing).hexdigest()

    # An active binding is not activated again, and is revocable.
    with pytest.raises(BindingSubjectRefused) as refused:
        await _subject_of(env, origin, registration, ACTIVATE)
    assert refused.value.code == "binding_not_live"
    subject = await _subject_of(env, origin, registration, REVOKE)
    signing, signature = env.owner.sign(REVOKE, registration, **subject)
    await revoke_hook_binding(
        **handles,
        binding_id=str(registration.binding_id),
        act=signing,
        signature=signature,
    )

    # The list carries the acts' hashes, so a host can tell its own act made
    # the change.
    listed = {
        b.binding_id: b
        for b in await list_hook_bindings(db=env.db, team_id=TEAM, app_id="fixture")
    }[registration.binding_id]
    assert listed.state == "revoked"
    assert listed.activation_act_sha256 == active.activation_act_sha256
    assert listed.revocation_act_sha256 == hashlib.sha256(signing).hexdigest()
    for act in (ACTIVATE, REVOKE):
        with pytest.raises(BindingSubjectRefused) as refused:
            await _subject_of(env, origin, registration, act)
        assert refused.value.code == "binding_not_live"


async def test_another_teams_binding_is_not_found(env, origin):
    registration, _ = await _installed(env, origin)

    for act in (ACTIVATE, REVOKE):
        with pytest.raises(NotFoundError):
            await _subject_of(env, origin, registration, act, team_id=OTHER_TEAM)


async def test_a_binding_without_an_installation_identity_gives_no_subject(env, origin):
    registration, _ = await _installed(env, origin, identity=False)

    for act in (ACTIVATE, REVOKE):
        with pytest.raises(BindingSubjectRefused) as refused:
            await _subject_of(env, origin, registration, act)
        assert refused.value.code == "installation_identity_required"
