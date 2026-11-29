"""One periodic operation for native and host-owned serving maintenance.

Presence requires the complete registry-aware R2 grant component. Unknown
membership evidence remains a failure, never an offline observation.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from enum import StrEnum
import logging
from typing import TYPE_CHECKING

from awid.registry import RegistryClient
from redis.asyncio import Redis

from aweb.application_state import RegistryClientUnavailable
from aweb.hooks import MutationCallback
from aweb.outbox_recovery import OUTBOX_RECOVERY_INTERVAL_SECONDS, recover_outboxes
from aweb.presence_transitions import PresenceReconciliationResult, reconcile_presence

if TYPE_CHECKING:
    from aweb.embedding import DatabaseInfrastructure


logger = logging.getLogger(__name__)


class NativeMaintenanceStage(StrEnum):
    OUTBOX_RECOVERY = "outbox_recovery"
    PRESENCE_RECONCILIATION = "presence_reconciliation"


@dataclass(frozen=True, kw_only=True)
class NativeMaintenanceFailure:
    stage: NativeMaintenanceStage
    error: Exception


@dataclass(frozen=True, kw_only=True)
class NativeMaintenanceResult:
    # None when another process of the deployment holds this interval.
    presence: PresenceReconciliationResult | None


class NativeMaintenanceError(RuntimeError):
    """All stages were attempted; named failures remain visible and retryable."""

    def __init__(
        self,
        *,
        failures: tuple[NativeMaintenanceFailure, ...],
        completed_stages: frozenset[NativeMaintenanceStage],
    ):
        self.failures = failures
        self.completed_stages = completed_stages
        stages = ", ".join(failure.stage.value for failure in failures)
        super().__init__(
            f"Native maintenance failed at {stages}. Restore the named stage's database, "
            "registry or publisher dependency and retry maintenance; inspect failures for the cause."
        )


@asynccontextmanager
async def maintenance_stage_ownership(db, *, name: str) -> AsyncIterator[bool]:
    """Yield whether this process holds the stage for the whole body.

    A transaction-scoped advisory lock in the deployment's database: Postgres
    releases it when the body ends, when it is canceled and when the connection
    is lost, and it stays correct behind a transaction pooler. The transaction
    writes nothing; it holds one pool connection while the body runs.
    """
    async with db.transaction() as tx:
        owned = await tx.fetch_value(
            "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))",
            f"aweb.maintenance.{name}",
        )
        yield owned is True


# A claim covers most of an interval, not all of it: a fixed-rate host's next
# on-time tick, which can land a little before a full interval has passed on
# the database clock, still finds it passed. Processes still run the stage at
# most once per 90% of the interval between them.
_INTERVAL_CLAIM_FRACTION = 0.9


async def claim_maintenance_interval(db, *, name: str, seconds: float) -> bool:
    """Claim one interval of a maintenance stage for this deployment.

    The claim succeeds only when the stage's previous interval has passed, so of
    the processes that share the deployment's database exactly one runs the stage
    per interval. One statement; the row is never released early.
    """
    claimed = await db.fetch_value(
        """
        INSERT INTO {{tables.maintenance_leases}} AS lease (name, expires_at)
        VALUES ($1, clock_timestamp() + make_interval(secs => $2::double precision))
        ON CONFLICT (name) DO UPDATE SET expires_at = EXCLUDED.expires_at
        WHERE lease.expires_at <= clock_timestamp()
        RETURNING true
        """,
        name,
        seconds,
    )
    return claimed is True


async def run_native_maintenance(
    *,
    db_infra: DatabaseInfrastructure,
    redis: Redis,
    registry_client: RegistryClient | None,
    on_mutation: MutationCallback | None,
    interval_seconds: float = OUTBOX_RECOVERY_INTERVAL_SECONDS,
) -> NativeMaintenanceResult:
    """Attempt outbox recovery and unattended presence before reporting failure.

    Pass the exact application_registry_client selected by the serving owner.
    A missing configuration is accepted only to report a named presence failure
    while preserving mounted servers' existing automatic outbox progress. It
    never selects a shadow client, skips authority checks or publishes offline.
    Hosts invoke this at their existing outbox_recovery interval and pass it as
    interval_seconds; NATIVE-owned resources use the same function. Presence is
    reconciled by one process of the deployment per interval, and never by two at
    once: the others report presence as None. No connections are constructed or
    closed.
    """
    failures = []
    completed = set()
    presence = None
    try:
        await recover_outboxes(
            aweb_db=db_infra.get_manager("aweb"),
            redis=redis,
            on_mutation=on_mutation,
        )
        completed.add(NativeMaintenanceStage.OUTBOX_RECOVERY)
    except Exception as exc:
        logger.exception("Native maintenance outbox recovery failed")
        failures.append(
            NativeMaintenanceFailure(
                stage=NativeMaintenanceStage.OUTBOX_RECOVERY, error=exc
            )
        )
    try:
        if registry_client is None:
            raise RegistryClientUnavailable()
        db = db_infra.get_manager("aweb")
        stage = NativeMaintenanceStage.PRESENCE_RECONCILIATION.value
        # Ownership keeps a slow sweep exclusive; the claim keeps the cadence.
        async with maintenance_stage_ownership(db, name=stage) as owned:
            if owned and await claim_maintenance_interval(
                db, name=stage, seconds=interval_seconds * _INTERVAL_CLAIM_FRACTION
            ):
                presence = await reconcile_presence(
                    db_infra, redis, registry_client=registry_client
                )
        completed.add(NativeMaintenanceStage.PRESENCE_RECONCILIATION)
    except Exception as exc:
        logger.exception("Native maintenance presence reconciliation failed")
        failures.append(
            NativeMaintenanceFailure(
                stage=NativeMaintenanceStage.PRESENCE_RECONCILIATION, error=exc
            )
        )
    if failures:
        raise NativeMaintenanceError(
            failures=tuple(failures), completed_stages=frozenset(completed)
        )
    return NativeMaintenanceResult(presence=presence)
