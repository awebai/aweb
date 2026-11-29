"""One periodic operation for native and host-owned serving maintenance.

Presence requires the complete registry-aware R2 grant component. Unknown
membership evidence remains a failure, never an offline observation.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
import logging
from typing import TYPE_CHECKING, Any

from awid.registry import RegistryClient
from redis.asyncio import Redis

from aweb.application_state import RegistryClientUnavailable
from aweb.db import TransactionInfra
from aweb.hooks import MutationCallback
from aweb.outbox_recovery import OUTBOX_RECOVERY_INTERVAL_SECONDS, recover_outboxes
from aweb.presence_transitions import (
    PresenceReconciliationError,
    PresenceReconciliationResult,
    reconcile_presence,
)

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
async def maintenance_stage_ownership(db, *, name: str) -> AsyncIterator[Any | None]:
    """Yield the transaction that owns the stage for this deployment, or None.

    The owner is a transaction holding a transaction-scoped advisory lock in the
    deployment's database. Run the stage's statements on it: the stage then needs
    only that one connection, and if the connection is lost the stage's next
    statement fails, so a sweep cannot outlive its ownership. Postgres releases
    the lock when the body ends, on cancellation and on connection loss, and
    transaction scope stays correct behind a transaction pooler.
    """
    async with db.transaction() as tx:
        owned = await tx.fetch_value(
            "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))",
            f"aweb.maintenance.{name}",
        )
        yield tx if owned is True else None


# A recorded interval covers most of the tick, not all of it: a fixed-rate
# host's next on-time tick, which can land a little before a full interval has
# passed on the database clock, still finds it passed. Processes still run the
# stage at most once per 90% of the interval between them.
_INTERVAL_CLAIM_FRACTION = 0.9


async def maintenance_interval_started(owner, *, name: str) -> datetime | None:
    """Return the database time if the stage's previous interval has passed.

    Read-only, on the owning transaction: under ownership no other process can
    decide the same interval, and the transaction takes no ID until the
    interval is recorded at the end of the work.
    """
    row = await owner.fetch_one(
        """
        SELECT clock_timestamp() AS now,
               (SELECT expires_at FROM {{tables.maintenance_leases}} WHERE name = $1)
                   AS expires_at
        """,
        name,
    )
    if row["expires_at"] is not None and row["expires_at"] > row["now"]:
        return None
    return row["now"]


async def record_maintenance_interval(
    owner, *, name: str, started_at: datetime, seconds: float
) -> None:
    """Record that the stage ran, so the next run waits for its interval."""
    await owner.execute(
        """
        INSERT INTO {{tables.maintenance_leases}} AS lease (name, expires_at)
        VALUES ($1, $2::timestamptz + make_interval(secs => $3::double precision))
        ON CONFLICT (name) DO UPDATE SET expires_at = EXCLUDED.expires_at
        """,
        name,
        started_at,
        seconds,
    )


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
        stage = NativeMaintenanceStage.PRESENCE_RECONCILIATION.value
        incomplete = None
        # Ownership keeps a sweep exclusive for as long as it runs; the recorded
        # interval keeps the cadence. Both use the owner's one connection.
        async with maintenance_stage_ownership(
            db_infra.get_manager("aweb"), name=stage
        ) as owner:
            started_at = (
                await maintenance_interval_started(owner, name=stage)
                if owner is not None
                else None
            )
            if started_at is not None:
                try:
                    presence = await reconcile_presence(
                        TransactionInfra(db_infra, owner),
                        redis,
                        registry_client=registry_client,
                    )
                except PresenceReconciliationError as exc:
                    # Some teams failed and the owner's connection still
                    # answers: the sweep ran, so it spends the interval and
                    # reports the failure after the record commits. A lost
                    # connection raises another error, records nothing and
                    # leaves the stage to the next owner.
                    incomplete = exc
                await record_maintenance_interval(
                    owner,
                    name=stage,
                    started_at=started_at,
                    seconds=interval_seconds * _INTERVAL_CLAIM_FRACTION,
                )
        if incomplete is not None:
            raise incomplete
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
