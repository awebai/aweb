"""The subject an owner signs to activate or revoke a hook binding, derived as
the client derives it before it shows the owner anything (docs/owner-act.md,
"`hook-binding.activate` and `hook-binding.revoke`").

Activation grants only what the app declares now: the manifest version the
team installed, fetched at the binding's origin, must have the binding's
pinned digest and declare exactly that binding. A newer version the app also
offers is not asked for. Revocation only takes authority away, so it names the stored
binding and never contacts the origin.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from aweb.app_manifests import ManifestFetcher
from aweb.app_registry import get_installation_on, validate_team_id
from aweb.hook_bindings import (
    ACTIVATE,
    PRODUCTION,
    REGISTRATION,
    REVOKE,
    HookBinding,
    binding_subject,
    liveness_refusal,
    team_binding,
    validated_declaration,
)
from aweb.installation_hooks import manifest_declarations
from aweb.service_errors import ConflictError, ValidationError


class BindingSubjectRefused(ConflictError):
    """Why no subject is given: ``code`` is the client's code for the same
    refusal, and the detail is ``code: message``."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


async def owner_act_subject(
    db,
    *,
    team_id: str,
    binding_id: UUID | str,
    act: str,
    fetcher: ManifestFetcher | None = None,
) -> dict[str, Any]:
    """The subject of ``act`` for one of the team's bindings.

    A binding that is not the team's is not found. Refusals carry the
    client's codes: ``binding_not_live``, ``installation_identity_required``
    and, for activation, ``binding_manifest_mismatch``; a manifest that cannot
    be fetched or read raises ``ManifestFetchError`` with its own code.
    """
    if act not in (ACTIVATE, REVOKE):
        raise ValidationError(f"act must be {ACTIVATE} or {REVOKE}")
    binding = await team_binding(
        db, team_id=validate_team_id(team_id), binding_id=binding_id, lock=False
    )
    refusal = liveness_refusal(binding, act=act)
    if refusal is not None:
        raise BindingSubjectRefused(*refusal)
    if act == ACTIVATE:
        installed = await get_installation_on(
            db, team_id=binding.team_id, app_id=binding.app_id
        )
        await _require_declared(
            binding,
            fetcher or ManifestFetcher(),
            manifest_version=installed["manifest_version"] if installed else None,
        )
    return binding_subject(binding)


async def _require_declared(
    binding: HookBinding, fetcher: ManifestFetcher, *, manifest_version: int | None
) -> None:
    def mismatch(message: str) -> BindingSubjectRefused:
        return BindingSubjectRefused(
            "binding_manifest_mismatch", f"binding {binding.binding_id}: {message}"
        )

    fetched = await fetcher.fetch(binding.origin, manifest_version=manifest_version)
    if fetched.digest != binding.digest:
        raise mismatch(
            f"{binding.origin} serves manifest {fetched.digest}, not the "
            f"{binding.digest} this binding pins; update the app installation"
        )
    if fetched.manifest.app_id != binding.app_id or fetched.origin != binding.origin:
        raise mismatch(
            f"the manifest is for {fetched.manifest.app_id} at {fetched.origin}"
        )
    named = (binding.catalog_id, binding.catalog_version, binding.hook)
    for declared in map(validated_declaration, manifest_declarations(fetched.manifest)):
        if (
            declared.kind != binding.kind
            or (declared.catalog_id, declared.catalog_version, declared.hook) != named
        ):
            continue
        if binding.kind == REGISTRATION:
            if declared.tool != binding.tool:
                continue
            if (declared.method, declared.path) != (binding.method, binding.path) or (
                declared.scopes != tuple(sorted(binding.scopes))
            ):
                raise mismatch("the server's target or scopes differ from the manifest")
            return
        if binding.kind == PRODUCTION:
            if declared.reads != tuple(sorted(binding.reads)):
                raise mismatch("the server's reads differ from the manifest")
            return
    raise mismatch(
        f"the manifest declares no {binding.kind} for "
        f"{binding.catalog_id}/{binding.catalog_version} {binding.hook}"
    )
