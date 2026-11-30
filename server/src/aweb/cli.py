import asyncio
import json

import typer
import uvicorn

from .app_manifests import ManifestFetcher, fetch_app_manifest
from .app_registry import reseed_app_registrations
from .config import get_settings
from .db import DatabaseInfra
from .install_admins import (
    grant_install_admin_on,
    list_install_admins_on,
    revoke_install_admin_on,
)
from .installation_requests import run_installation_verifications
from .installations import verify_pending_installations
from .service_errors import ServiceError

app = typer.Typer(help="aweb coordination core CLI")
install_admin_cli = typer.Typer(
    help="Manage standalone installation authority locally as the server operator"
)
app.add_typer(install_admin_cli, name="install-admin")


def _install_admin_operation(
    action, *, team_id, principal_did=None, role="admin", force=False
):
    async def run():
        infra = DatabaseInfra()
        await infra.initialize(run_migrations=False)
        try:
            async with infra.get_manager().transaction() as tx:
                if action == "grant":
                    return await grant_install_admin_on(
                        tx,
                        team_id=team_id,
                        principal_did=principal_did,
                        role=role,
                        force=force,
                    )
                if action == "revoke":
                    return {
                        "revoked": await revoke_install_admin_on(
                            tx,
                            team_id=team_id,
                            principal_did=principal_did,
                            force=force,
                        )
                    }
                return await list_install_admins_on(tx, team_id=team_id)
        finally:
            await infra.close()

    try:
        result = asyncio.run(run())
    except ServiceError as exc:
        typer.echo(
            f"Error: {getattr(exc, 'code', 'admin_grant_failed')}: {exc}", err=True
        )
        raise typer.Exit(1)
    typer.echo(json.dumps(result, default=str, indent=2))


@install_admin_cli.command("grant")
def grant_install_admin_command(
    team_id: str = typer.Option(..., "--team-id"),
    principal_did: str = typer.Option(
        ..., "--principal-did", help="Member's verified Ed25519 did:key"
    ),
    role: str = typer.Option("admin", "--role", help="owner or admin"),
    force: bool = typer.Option(False, "--force", help="Allow demoting the last owner"),
):
    _install_admin_operation(
        "grant", team_id=team_id, principal_did=principal_did, role=role, force=force
    )


@install_admin_cli.command("revoke")
def revoke_install_admin_command(
    team_id: str = typer.Option(..., "--team-id"),
    principal_did: str = typer.Option(..., "--principal-did"),
    force: bool = typer.Option(False, "--force", help="Allow revoking the last owner"),
):
    _install_admin_operation(
        "revoke", team_id=team_id, principal_did=principal_did, force=force
    )


@install_admin_cli.command("list")
def list_install_admin_command(team_id: str = typer.Option(..., "--team-id")):
    _install_admin_operation("list", team_id=team_id)


@app.command()
def serve(
    host: str | None = typer.Option(None, help="Host interface to bind"),
    port: int | None = typer.Option(None, help="Port to bind"),
    reload: bool | None = typer.Option(
        None, help="Enable auto-reload (development only)"
    ),
    log_level: str | None = typer.Option(None, help="Log level for the server"),
) -> None:
    """
    Start the aweb coordination API server.
    """
    settings = get_settings()

    uvicorn.run(
        "aweb.api:create_app",
        host=host or settings.host,
        port=port or settings.port,
        reload=reload if reload is not None else settings.reload,
        log_level=log_level or settings.log_level,
        factory=True,
    )


@app.command("reseed-app-registrations")
def reseed_app_registrations_command(
    origin: str = typer.Option(
        ..., "--origin", help="App origin whose installs are reseeded"
    ),
    manifest_file: str | None = typer.Option(
        None,
        "--manifest-file",
        help="Exact manifest bytes to use instead of fetching them from the origin",
    ),
) -> None:
    """
    Recreate every team's app event declarations and emit keys from manifest bytes.

    Applies to each team whose install pins the digest of those bytes. Never
    changes subscriptions. Exits 1 when any team was left unchanged.
    """

    async def _reseed(manifest: bytes):
        infra = DatabaseInfra()
        await infra.initialize(run_migrations=False)
        try:
            return await reseed_app_registrations(
                infra.get_manager(), origin=origin, manifest=manifest
            )
        finally:
            await infra.close()

    try:
        if manifest_file:
            with open(manifest_file, "rb") as handle:
                manifest = handle.read()
        else:
            manifest = fetch_app_manifest(origin)
        report = asyncio.run(_reseed(manifest))
    except (OSError, ServiceError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1)

    typer.echo(json.dumps(report.__dict__, indent=2))
    if report.digest_mismatch or report.key_conflict:
        raise typer.Exit(1)


@app.command("verify-identity-bindings")
def verify_identity_bindings_command(
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Verify without writing markers"
    ),
) -> None:
    """Verify pending identity projections after migration; report counts only."""
    from awid.registry import RegistryClient
    from .identity_binding import verify_pending_identity_bindings

    async def _verify():
        settings = get_settings()
        infra = DatabaseInfra()
        await infra.initialize(run_migrations=False)
        try:
            registry = RegistryClient(
                registry_url=settings.awid_registry_url,
                service_token=settings.awid_service_token,
                member_signing_keys=settings.awid_member_signing_keys,
            )
            try:
                return await verify_pending_identity_bindings(
                    infra.get_manager(),
                    registry,
                    dry_run=dry_run,
                )
            finally:
                await registry.aclose()
        finally:
            await infra.close()

    report = asyncio.run(_verify())
    typer.echo(json.dumps(report, sort_keys=True))
    if report["unbound"] or report["awid_error"]:
        raise typer.Exit(1)


@app.command("revalidate-human-kind")
def revalidate_human_kind_command(
    apply: bool = typer.Option(
        False,
        "--apply",
        help="Stamp live verified humans; default reports without database writes",
    ),
    schema: str = typer.Option(
        "aweb",
        "--schema",
        help="Existing canonical agents schema; migration 047 must be applied",
    ),
) -> None:
    """Report historical human kinds. Exit 1 if active rows remain unresolved."""
    from awid.db_config import build_database_config
    from awid.registry import CachedRegistryClient
    from pgdbm import AsyncDatabaseManager
    from redis.asyncio import Redis
    from .connection_scope import DatabaseManager
    from .human_kind_revalidation import revalidate_human_kind

    if not schema.isascii() or not schema.isidentifier():
        raise typer.BadParameter(
            "Schema must be an SQL identifier", param_hint="--schema"
        )

    async def run():
        settings = get_settings()
        # Do not initialize DatabaseInfra: that path creates schema/extensions.
        # This command never migrates, including in its read-only default mode.
        pool = await AsyncDatabaseManager.create_shared_pool(
            build_database_config(
                connection_string=settings.database_url,
                uses_transaction_pooler=settings.database_uses_transaction_pooler,
                statement_cache_size=settings.database_statement_cache_size,
            )
        )
        redis = Redis.from_url(settings.redis_url)
        registry = CachedRegistryClient(
            registry_url=settings.awid_registry_url,
            redis_client=redis,
            service_token=settings.awid_service_token,
            member_signing_keys=settings.awid_member_signing_keys,
        )
        try:
            return await revalidate_human_kind(
                DatabaseManager(pool=pool, schema=schema), registry, apply=apply
            )
        finally:
            await registry.aclose()
            await redis.aclose()
            await pool.close()

    report = asyncio.run(run())
    typer.echo(json.dumps(report, sort_keys=True))
    if report["unresolved_active"]:
        raise typer.Exit(1)


@app.command("verify-pending-app-installations")
def verify_pending_app_installations_command(
    team_id: str | None = typer.Option(
        None, "--team-id", help="Verify only this team's pending installations"
    ),
) -> None:
    """Verify all pending origin pins after the installation migration.

    Deploy operators run this immediately after migration. Failures remain
    pending, keep their scopes and pins, and carry a reason for admin retry.
    """

    async def run():
        infra = DatabaseInfra()
        await infra.initialize(run_migrations=False)
        try:
            return await verify_pending_installations(
                infra.get_manager(),
                fetcher=ManifestFetcher(),
                team_id=team_id,
            )
        finally:
            await infra.close()

    try:
        reports = asyncio.run(run())
    except ServiceError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1)
    typer.echo(json.dumps({"installations": reports}, indent=2))
    if any(report["outcome"] == "pending" for report in reports):
        raise typer.Exit(1)


@app.command("run-installation-verifications")
def run_installation_verifications_command(
    limit: int = typer.Option(
        25, min=1, max=1000, help="Maximum queued jobs to process"
    ),
) -> None:
    """Process queued admin re-verifications; run periodically on a worker."""

    async def run():
        infra = DatabaseInfra()
        await infra.initialize(run_migrations=False)
        try:
            return await run_installation_verifications(
                infra.get_manager(), limit=limit
            )
        finally:
            await infra.close()

    reports = asyncio.run(run())
    typer.echo(json.dumps({"jobs": reports}, indent=2))
    if any(report["outcome"] == "pending" for report in reports):
        raise typer.Exit(1)


@app.command("delete-dead-rows")
def delete_dead_rows_command(
    apply: bool = typer.Option(
        False,
        "--apply",
        help="Delete the rows; default reports counts without database writes",
    ),
) -> None:
    """Report rows no reader needs again, per table; delete them with --apply."""
    from .gc import delete_dead_rows

    async def run():
        infra = DatabaseInfra()
        await infra.initialize(run_migrations=False)
        try:
            return await delete_dead_rows(infra.get_manager(), apply=apply)
        finally:
            await infra.close()

    typer.echo(json.dumps(asyncio.run(run()), sort_keys=True))


@app.command("backfill-alias-prefixes")
def backfill_alias_prefixes_command(
    apply: bool = typer.Option(
        False,
        "--apply",
        help="Key unkeyed aliases; default reports counts without database writes",
    ),
    batch_size: int = typer.Option(500, "--batch-size", min=1),
    max_batches: int | None = typer.Option(
        None, "--max-batches", min=1, help="Stop after this many batches"
    ),
) -> None:
    """Store each existing alias's name prefix. Exit 1 while any row is unkeyed."""
    from .alias_prefix_backfill import backfill_alias_prefixes

    async def run():
        infra = DatabaseInfra()
        await infra.initialize(run_migrations=False)
        try:
            return await backfill_alias_prefixes(
                infra.get_manager(),
                apply=apply,
                batch_size=batch_size,
                max_batches=max_batches,
            )
        finally:
            await infra.close()

    report = asyncio.run(run())
    typer.echo(json.dumps(report, sort_keys=True))
    if not report["complete"]:
        raise typer.Exit(1)
