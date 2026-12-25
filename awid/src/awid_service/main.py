from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from importlib.metadata import version as pkg_version
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from redis.asyncio import Redis
from redis.asyncio import from_url as async_redis_from_url

from awid.log import canonical_server_origin
from awid.log_config import configure_logging
from awid.ratelimit import build_rate_limiter as _shared_build_rate_limiter
from awid.request_body_limit import RequestBodyLimitMiddleware
from .resigned_records import (
    DEFAULT_ROTATE_MAX_BODY_BYTES,
    rotate_max_body_bytes_from_env,
)
from .config import get_settings, served_namespaces_from_env
from .routes.a2a_publications import router as a2a_publications_router
from .routes.did import router as did_router
from .routes.dns_addresses import router as dns_addresses_router
from .routes.dns_namespaces import router as dns_namespaces_router
from .routes.id_certificates import router as id_certificates_router
from .routes.revocation_feed import router as revocation_feed_router
from .routes.teams import router as teams_router
from .db import AwidDatabaseInfra
from .standing_feed import load_standing_signer

logger = logging.getLogger(__name__)

# The largest body any route accepts is the rotate route's, which has its own
# limit. Every other route's tighter bound still applies under this one.
DEFAULT_MAX_REQUEST_BODY_BYTES = DEFAULT_ROTATE_MAX_BODY_BYTES


def _max_request_body_bytes(rotate_max_body_bytes: int) -> int:
    """The service's request body limit, from AWID_MAX_REQUEST_BODY_BYTES.

    Unset, it is the default or the rotate limit, whichever is larger, so a
    raised rotate limit keeps working. Set, it must admit the rotate route.
    """
    raw = os.getenv("AWID_MAX_REQUEST_BODY_BYTES")
    if raw is None:
        return max(DEFAULT_MAX_REQUEST_BODY_BYTES, rotate_max_body_bytes)
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        raise ValueError(
            "AWID_MAX_REQUEST_BODY_BYTES must be a positive whole number of bytes"
        )
    if value < rotate_max_body_bytes:
        raise ValueError(
            f"AWID_MAX_REQUEST_BODY_BYTES ({value}) must be at least the rotate body limit ({rotate_max_body_bytes})"
        )
    return value


def _public_health_error(
    *, component: str, exc: Exception, checks: dict[str, str]
) -> None:
    logger.warning("awid health check failed for %s", component, exc_info=exc)
    checks[component] = "error"


def _require_origins(public_origins: tuple[str, ...]) -> None:
    """Refuse an entry of AWID_PUBLIC_ORIGINS that is not an origin."""
    for position, origin in enumerate(public_origins, start=1):
        try:
            canonical_server_origin(origin)
        except ValueError:
            # Neither the value nor the parser's words, which can quote it: this
            # is logged, and whoever mistakes a URL for an origin may have a
            # password in it.
            raise RuntimeError(
                f"Entry {position} of AWID_PUBLIC_ORIGINS is not an origin: write "
                "each as https://registry.example.com, a scheme and a host with at "
                "most a port, and no user name, password, path or query."
            ) from None


def _require_public_origins(app: FastAPI) -> None:
    """Refuse to start a registry that could take no controller request.

    Every controller request names the registry it is for, so one that knows no
    origin of its own would refuse them all.
    """
    if not app.state.awid_public_origins:
        raise RuntimeError(
            "AWID_PUBLIC_ORIGINS is not set: set it to the public origin clients "
            "write to, for example https://registry.example.com. A registry with no "
            "signing key may list several, separated by commas. Without it this "
            "registry can take no controller request."
        )
    _require_origins(app.state.awid_public_origins)


def _make_standalone_lifespan():
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        json_format = os.getenv("AWID_LOG_JSON", "true").lower() == "true"
        settings = get_settings()
        configure_logging(log_level=settings.log_level, json_format=json_format)
        logger.info("Starting awid registry service (standalone mode)")
        _require_public_origins(app)

        redis: Redis | None = None
        db_infra = AwidDatabaseInfra(schema=settings.db_schema)

        try:
            redis = await async_redis_from_url(
                settings.redis_url, decode_responses=True
            )
            await redis.ping()
            await db_infra.initialize()

            app.state.redis = redis
            app.state.db = db_infra
            app.state.rate_limiter = _build_rate_limiter(
                redis=redis,
                backend=settings.rate_limit_backend,
            )
            app.state.rate_limits = settings.rate_limits
            app.state.awid_service_token = settings.service_token
            app.state.db_schema = settings.db_schema
            yield
        finally:
            try:
                if redis is not None:
                    await redis.aclose()
            finally:
                await db_infra.close()
                logger.info("Awid registry service stopped")

    return lifespan


def _make_library_lifespan(
    db_infra: AwidDatabaseInfra,
    redis: Redis,
    rate_limiter=None,
):
    """Use the embedding host's connections and logging configuration."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        settings = get_settings()
        # Only standalone startup owns process-wide logging configuration.
        logger.info("Starting awid registry service (library mode)")
        _require_public_origins(app)

        app.state.redis = redis
        app.state.db = db_infra
        app.state.rate_limiter = rate_limiter or _build_rate_limiter(
            redis=redis,
            backend=settings.rate_limit_backend,
        )
        app.state.rate_limits = settings.rate_limits
        app.state.awid_service_token = settings.service_token
        app.state.db_schema = db_infra.schema
        try:
            yield
        finally:
            logger.info("Awid registry service stopping (library mode)")

    return lifespan


def _build_rate_limiter(*, redis, backend: str):
    return _shared_build_rate_limiter(redis=redis, backend=backend)


def create_app(
    *,
    db_infra: Optional[AwidDatabaseInfra] = None,
    redis: Optional[Redis] = None,
    rate_limiter=None,
) -> FastAPI:
    if (db_infra is None) != (redis is None):
        raise ValueError(
            "Library mode requires both db_infra and redis, or neither for standalone mode"
        )
    if db_infra is not None and not db_infra.is_initialized:
        raise ValueError("db_infra must be initialized before passing to create_app()")

    if db_infra is None:
        lifespan = _make_standalone_lifespan()
    else:
        assert redis is not None
        lifespan = _make_library_lifespan(db_infra, redis, rate_limiter)

    app = FastAPI(
        title="awid.ai registry", version=_service_version(), lifespan=lifespan
    )
    mount_registry(app)
    return app


def _service_version() -> str:
    try:
        return pkg_version("awid-service")
    except Exception:
        return "dev"


def mount_registry(app: FastAPI) -> None:
    """AWID's routes on ``app``, its ops routes and its registry, with the
    configuration they read and the request body limit. The ops routes include
    ``/`` and ``/health``, and the limit covers every request to ``app``, so a
    host that embeds AWID in its own app mounts it under a prefix."""
    service_version = _service_version()
    served_namespaces = served_namespaces_from_env()
    app.state.awid_served_namespaces = served_namespaces

    @app.get("/", tags=["ops"])
    async def root() -> dict:
        return {"service": "awid", "version": service_version, "status": "ok"}

    async def _health_payload(request: Request) -> dict:
        checks: dict[str, str] = {}
        healthy = True

        try:
            redis_client: Redis = request.app.state.redis
            await redis_client.ping()
            checks["redis"] = "ok"
        except Exception as exc:
            _public_health_error(component="redis", exc=exc, checks=checks)
            healthy = False

        try:
            db = request.app.state.db.get_manager("aweb")
            if served_namespaces is None:
                await db.fetch_value("SELECT 1")
            else:
                out_of_scope = await db.fetch_value(
                    """
                    SELECT EXISTS (
                        SELECT 1 FROM {{tables.dns_namespaces}}
                        WHERE deleted_at IS NULL AND NOT (domain = ANY($1::text[]))
                    )
                    """,
                    list(served_namespaces),
                )
                checks["namespace_scope"] = "error" if out_of_scope else "ok"
                if out_of_scope:
                    logger.warning(
                        "awid readiness refused: live namespace outside registry scope"
                    )
                    healthy = False
            checks["database"] = "ok"
        except Exception as exc:
            _public_health_error(component="database", exc=exc, checks=checks)
            healthy = False

        checks["schema"] = str(getattr(request.app.state, "db_schema", "awid"))
        checks["rate_limiter"] = type(request.app.state.rate_limiter).__name__
        return {
            "status": "ok" if healthy else "unhealthy",
            "version": service_version,
            "checks": checks,
        }

    @app.get("/live", tags=["ops"])
    async def live() -> dict:
        # Checks no dependency: a Redis or database outage must not make an
        # orchestrator restart a process that is serving requests.
        return {"status": "ok"}

    @app.get("/health", tags=["ops"])
    @app.get("/ready", tags=["ops"])
    @app.get("/ops/health", tags=["ops"])
    async def health(request: Request) -> JSONResponse:
        payload = await _health_payload(request)
        return JSONResponse(
            status_code=200 if payload["status"] == "ok" else 503, content=payload
        )

    app.state.rotate_max_body_bytes = rotate_max_body_bytes_from_env()
    app.state.max_request_body_bytes = _max_request_body_bytes(
        app.state.rotate_max_body_bytes
    )
    app.add_middleware(
        RequestBodyLimitMiddleware, max_body_bytes=app.state.max_request_body_bytes
    )

    # Covering controller signatures use configuration, never Host/forwarded headers.
    app.state.awid_public_origins = tuple(
        value.strip()
        for value in os.getenv("AWID_PUBLIC_ORIGINS", "").split(",")
        if value.strip()
    )
    # Before the signer reads them: its own parser would quote a bad one.
    _require_origins(app.state.awid_public_origins)
    app.state.standing_signer = load_standing_signer(
        os.getenv("AWID_STANDING_SIGNING_KEY_FILE"), app.state.awid_public_origins
    )

    app.include_router(did_router)
    app.include_router(dns_namespaces_router)
    app.include_router(dns_addresses_router)
    app.include_router(a2a_publications_router)
    app.include_router(teams_router)
    app.include_router(id_certificates_router)
    app.include_router(revocation_feed_router)


app = create_app()
