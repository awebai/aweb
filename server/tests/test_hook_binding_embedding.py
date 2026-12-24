"""An embedding host delivers a hook-binding owner act in process.

The call verifies the act as the HTTP route does, against the same real AWID
registry and PostgreSQL bindings. The act is the authority, and the team is the
binding's own: an act naming another team, a stranger's key and an unknown
binding are refused, and nothing changes.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from nacl.signing import SigningKey

from aweb.embedding import activate_hook_binding, revoke_hook_binding
from aweb.hook_bindings import list_app_bindings
from aweb.service_errors import ServiceError
from tests import test_hook_binding_activation as binding_fixtures
from aweb.team_key_pins import txt_resolver_for
from tests.test_hook_binding_activation import (
    AUDIENCE,
    OTHER_TEAM,
    TEAM,
    Owner,
    _bindings,
    _hook_keys,
    _install,
)

env = binding_fixtures.env


def _handles(env, *, public_origin=AUDIENCE):
    # What a host's own process holds: the aweb database, the registry client,
    # the resolver the server uses with no override, and the public origin.
    return {
        "db": env.db,
        "registry_client": env.registry,
        "txt_resolver": txt_resolver_for(SimpleNamespace()),
        "public_origin": public_origin,
    }


async def _states(env) -> list[str]:
    return [
        b.state for b in await list_app_bindings(env.db, team_id=TEAM, app_id="logs")
    ]


@pytest.mark.asyncio
async def test_the_owner_activates_and_revokes_in_process(env):
    await _install(env.db)
    await _hook_keys(env.db)
    _, production = await _bindings(env)
    handles = _handles(env)

    activated = await activate_hook_binding(
        **handles,
        binding_id=str(production.binding_id),
        act=(signed := env.owner.sign("hook-binding.activate", production))[0],
        signature=signed[1],
    )
    signing, signature = env.owner.sign("hook-binding.revoke", production)
    revoked = await revoke_hook_binding(
        **handles,
        binding_id=str(production.binding_id),
        act=signing,
        signature=signature,
    )

    assert activated.state == "active"
    assert (revoked.state, revoked.ended_by) == ("revoked", "owner_act")


@pytest.mark.asyncio
async def test_an_act_naming_another_team_is_refused_the_team_is_the_bindings(env):
    await _install(env.db)
    registration, _ = await _bindings(env)
    # Signed by a key that is that team's controller too: the scope still holds.
    signing, signature = Owner(env.owner.key, team_id=OTHER_TEAM).sign(
        "hook-binding.activate", registration
    )

    with pytest.raises(ServiceError) as refused:
        await activate_hook_binding(
            **_handles(env),
            binding_id=str(registration.binding_id),
            act=signing,
            signature=signature,
        )

    assert (refused.value.status_code, refused.value.detail.split(":")[0]) == (
        403,
        "team_mismatch",
    )
    assert await _states(env) == ["pending", "pending"]


@pytest.mark.asyncio
async def test_a_strangers_act_and_an_unknown_binding_are_refused(env):
    await _install(env.db)
    registration, _ = await _bindings(env)
    stranger = Owner(SigningKey.generate()).sign("hook-binding.activate", registration)

    with pytest.raises(ServiceError) as forbidden:
        await activate_hook_binding(
            **_handles(env),
            binding_id=str(registration.binding_id),
            act=stranger[0],
            signature=stranger[1],
        )
    with pytest.raises(ServiceError) as unknown:
        await activate_hook_binding(
            **_handles(env),
            binding_id="00000000-0000-0000-0000-000000000000",
            act=stranger[0],
            signature=stranger[1],
        )

    assert (forbidden.value.status_code, forbidden.value.detail.split(":")[0]) == (
        403,
        "owner_required",
    )
    assert unknown.value.status_code == 404
    assert await _states(env) == ["pending", "pending"]


@pytest.mark.asyncio
async def test_a_revoke_act_does_not_activate(env):
    await _install(env.db)
    registration, _ = await _bindings(env)
    signing, signature = env.owner.sign("hook-binding.revoke", registration)

    with pytest.raises(ServiceError) as refused:
        await activate_hook_binding(
            **_handles(env),
            binding_id=str(registration.binding_id),
            act=signing,
            signature=signature,
        )

    assert refused.value.detail.split(":")[0] == "act_not_allowed"
    assert await _states(env) == ["pending", "pending"]


@pytest.mark.asyncio
async def test_an_act_for_another_origin_is_refused(env):
    await _install(env.db)
    registration, _ = await _bindings(env)
    signing, signature = env.owner.sign("hook-binding.activate", registration)

    with pytest.raises(ServiceError) as refused:
        await activate_hook_binding(
            **_handles(env, public_origin="https://other.example"),
            binding_id=str(registration.binding_id),
            act=signing,
            signature=signature,
        )

    assert refused.value.detail.split(":")[0] == "audience_mismatch"
    assert await _states(env) == ["pending", "pending"]
