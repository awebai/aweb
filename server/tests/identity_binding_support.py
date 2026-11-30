"""Identity preconditions for tests whose subject is routing or presentation."""

from collections import OrderedDict
from time import monotonic

from aweb.identity_binding import IdentityBinding
from awid.registry import IDTreeEnrollment


def seed_verified_bindings(app, *bindings):
    """Supply positive binding and unenrolled evidence for legacy routing fixtures."""
    cache = getattr(app.state, "identity_binding_cache", None)
    if cache is None:
        cache = app.state.identity_binding_cache = OrderedDict()
    for did_aw, did_key, address in bindings:
        for claim_address in {"", address or ""}:
            cache[(did_aw, did_key, claim_address)] = (
                monotonic() + 60,
                IdentityBinding(
                    did_aw=did_aw,
                    address=claim_address,
                    did_key=did_key,
                    id_tree=IDTreeEnrollment(False, None),
                ),
            )


async def register_global_identity(env, actor, address="", *, kind, namespace=None):
    """Write DID/address evidence using the shared namespace owner's custody.

    Registry.ensure_namespace owns the independent controller and external DNS
    answer. A team key never supplies namespace authority by implication.
    kind is the caller's explicit creator chain, as in admit_messaging_actor:
    AGENT or HUMAN registers the root-issued chain, UNKNOWN none; namespace
    names an existing root-controlled namespace to issue it in.
    """
    from awid.identity_observation import IdentityKind
    from messaging_actor_support import register_creator_chain
    from nacl.signing import SigningKey

    if not isinstance(kind, IdentityKind):
        raise TypeError("Pass a named IdentityKind before registering an identity.")
    registry = env.app.state.awid_registry_client
    identity = await registry.register_did(actor.did, actor.sk)
    if kind is not IdentityKind.UNKNOWN:
        await register_creator_chain(
            env,
            kind=kind,
            stable_id=identity.did_aw,
            key=SigningKey(actor.sk),
            namespace=namespace,
        )
    if not address:
        return identity.did_aw
    domain, name = address.split("/", 1)
    controller = await env.registry.ensure_namespace(domain=domain)
    registered = await registry.register_address(
        domain, name, identity.did_aw, controller, current_did_key=actor.did
    )
    assert registered.did_aw == identity.did_aw
    assert f"{registered.domain}/{registered.name}" == address
    return identity.did_aw
