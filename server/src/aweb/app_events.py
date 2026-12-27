"""App-emitted event auth, subscriptions, and matching."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from fastapi import Request

from aweb.agent_wake import agent_wake_key, record_agent_wake
from aweb.recipient_changes import (
    ChangeTarget,
    append_change_targets,
    change_transaction,
)
from aweb.app_credentials import APP_EVENT, verify_app_credential
from aweb.app_registry import (
    get_installed_app_event_type,
    normalize_app_event_type,
    normalize_delivery_intent,
    validate_team_id,
)
from aweb.service_errors import ForbiddenError, NotFoundError, ValidationError

APP_EVENT_LOOKBACK_SECONDS = 300


@dataclass(frozen=True)
class AppEventAuth:
    team_id: str
    app_id: str
    kid: str
    did_key: str


@dataclass(frozen=True)
class AppEventRecord:
    event_id: str
    team_id: str
    app_id: str
    event_type: str
    resource_ref: str | None
    delivery_intent: str
    producer_delivery_intent: str
    payload: dict[str, Any]
    created_at: str


@dataclass(frozen=True)
class AppEventSubscription:
    subscription_id: str
    team_id: str
    agent_id: str
    event_type: str
    resource_ref: str | None
    delivery_intent: str
    created_at: str
    updated_at: str


async def verify_app_event_auth(request: Request, db) -> AppEventAuth:
    credential = await verify_app_credential(request, db, APP_EVENT)
    return AppEventAuth(
        team_id=credential.team_id,
        app_id=credential.app_id,
        kid=credential.kid,
        did_key=credential.did_key,
    )


def _to_jsonable_payload(payload: dict[str, Any] | None) -> str:
    try:
        return json.dumps(payload or {}, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ValidationError("payload must be JSON serializable") from exc


def _row_timestamp(value) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat()
    return str(value or "")


def _payload_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return {}
        return dict(parsed) if isinstance(parsed, dict) else {}
    return {}


async def emit_app_event(
    db,
    *,
    auth: AppEventAuth,
    event_type: str,
    resource_ref: str | None,
    producer_delivery_intent: str | None,
    payload: dict[str, Any] | None,
) -> AppEventRecord:
    body_app_id, local_type = normalize_app_event_type(event_type)
    if body_app_id != auth.app_id:
        raise ForbiddenError("App may only emit its own event namespace")
    installed_event = await get_installed_app_event_type(
        db,
        team_id=auth.team_id,
        app_id=auth.app_id,
        local_event_type=local_type,
    )
    if installed_event is None:
        raise ForbiddenError(
            "App is not installed for this team or event is not declared"
        )
    intent = normalize_delivery_intent(
        producer_delivery_intent,
        default=installed_event.get("default_delivery_intent") or "ambient",
    )
    payload_json = _to_jsonable_payload(payload)
    # One statement inserts the event and names the agents it reaches.
    async with change_transaction(db) as tx:
        row = await tx.fetch_one(
            """
            WITH inserted AS (
                INSERT INTO {{tables.app_events}} (
                    team_id, app_id, event_type, resource_ref, producer_delivery_intent,
                    payload, producer_key_id, producer_did_key
                )
                VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6::jsonb, $7, $8)
                RETURNING event_id, team_id, app_id, event_type, resource_ref,
                          producer_delivery_intent, payload, created_at
            )
            SELECT inserted.*,
                   ARRAY(
                       SELECT DISTINCT s.agent_id::text
                       FROM {{tables.app_event_subscriptions}} AS s
                       WHERE s.team_id = inserted.team_id
                         AND s.event_type = inserted.event_type
                         AND (s.resource_ref IS NULL OR s.resource_ref = inserted.resource_ref)
                   ) AS subscriber_agent_ids
            FROM inserted
            """,
            auth.team_id,
            auth.app_id,
            f"{auth.app_id}/{local_type}",
            (resource_ref or "").strip(),
            intent,
            payload_json,
            auth.kid,
            auth.did_key,
        )
        await append_change_targets(
            tx,
            [
                ChangeTarget(
                    agent_wake_key(agent_id),
                    "app_event",
                    row["event_id"],
                    team_id=auth.team_id,
                    actor_id=UUID(agent_id),
                )
                for agent_id in row["subscriber_agent_ids"] or ()
            ],
        )
    for agent_id in row["subscriber_agent_ids"] or ():
        record_agent_wake(agent_wake_key(agent_id), "app")
    return AppEventRecord(
        event_id=str(row["event_id"]),
        team_id=row["team_id"],
        app_id=row["app_id"],
        event_type=row["event_type"],
        resource_ref=row.get("resource_ref"),
        delivery_intent=intent,
        producer_delivery_intent=row["producer_delivery_intent"],
        payload=_payload_dict(row.get("payload")),
        created_at=_row_timestamp(row["created_at"]),
    )


async def default_delivery_intent_for_subscription(
    db, *, team_id: str, event_type: str
) -> str:
    app_id, local_type = normalize_app_event_type(event_type)
    row = await get_installed_app_event_type(
        db,
        team_id=team_id,
        app_id=app_id,
        local_event_type=local_type,
    )
    if row is None:
        raise ValidationError("event type is not declared by an installed app")
    return row.get("default_delivery_intent") or "ambient"


async def upsert_app_event_subscription(
    db,
    *,
    team_id: str,
    agent_id: str,
    event_type: str,
    resource_ref: str | None,
    delivery_intent: str | None,
) -> AppEventSubscription:
    team_id = validate_team_id(team_id)
    app_id, local_type = normalize_app_event_type(event_type)
    full_event_type = f"{app_id}/{local_type}"
    default_intent = await default_delivery_intent_for_subscription(
        db, team_id=team_id, event_type=full_event_type
    )
    intent = normalize_delivery_intent(delivery_intent, default=default_intent)
    async with change_transaction(db) as tx:
        row = await tx.fetch_one(
            """
            INSERT INTO {{tables.app_event_subscriptions}} (
                team_id, agent_id, event_type, resource_ref, delivery_intent, updated_at
            )
            VALUES ($1, $2::UUID, $3, NULLIF($4, ''), $5, NOW())
            ON CONFLICT (team_id, agent_id, event_type, (COALESCE(resource_ref, '')))
            DO UPDATE SET delivery_intent = EXCLUDED.delivery_intent, updated_at = NOW()
            RETURNING subscription_id, team_id, agent_id, event_type, resource_ref,
                      delivery_intent, created_at, updated_at
            """,
            team_id,
            agent_id,
            full_event_type,
            (resource_ref or "").strip(),
            intent,
        )
        await append_change_targets(
            tx,
            [
                ChangeTarget(
                    agent_wake_key(str(row["agent_id"])),
                    "app_subscription",
                    row["subscription_id"],
                    team_id=team_id,
                    actor_id=row["agent_id"],
                ),
            ],
        )
    # A new subscription can surface events already inside the lookback.
    record_agent_wake(agent_wake_key(str(row["agent_id"])), "app")
    return _subscription_from_row(row)


async def delete_app_event_subscription(
    db, *, team_id: str, agent_id: str, event_type: str, resource_ref: str | None
) -> AppEventSubscription:
    """The agent's own subscription to the type, for that resource or for every
    one, taken back. The app need not be installed any more."""
    app_id, local_type = normalize_app_event_type(event_type)
    row = await db.fetch_one(
        """
        DELETE FROM {{tables.app_event_subscriptions}}
        WHERE team_id = $1 AND agent_id = $2::UUID AND event_type = $3
          AND COALESCE(resource_ref, '') = $4
        RETURNING subscription_id, team_id, agent_id, event_type, resource_ref,
                  delivery_intent, created_at, updated_at
        """,
        validate_team_id(team_id),
        agent_id,
        f"{app_id}/{local_type}",
        (resource_ref or "").strip(),
    )
    if row is None:
        raise NotFoundError("subscription_not_found")
    return _subscription_from_row(row)


async def list_app_event_subscriptions(
    db, *, team_id: str, agent_id: str
) -> list[AppEventSubscription]:
    rows = await db.fetch_all(
        """
        SELECT subscription_id, team_id, agent_id, event_type, resource_ref,
               delivery_intent, created_at, updated_at
        FROM {{tables.app_event_subscriptions}}
        WHERE team_id = $1 AND agent_id = $2::UUID
        ORDER BY event_type ASC, resource_ref ASC NULLS FIRST
        """,
        validate_team_id(team_id),
        agent_id,
    )
    return [_subscription_from_row(row) for row in rows]


def _subscription_from_row(row) -> AppEventSubscription:
    return AppEventSubscription(
        subscription_id=str(row["subscription_id"]),
        team_id=row["team_id"],
        agent_id=str(row["agent_id"]),
        event_type=row["event_type"],
        resource_ref=row.get("resource_ref"),
        delivery_intent=row["delivery_intent"],
        created_at=_row_timestamp(row["created_at"]),
        updated_at=_row_timestamp(row["updated_at"]),
    )


async def current_app_events_for_agent(
    db,
    *,
    team_id: str,
    agent_id: str,
    since: datetime | None = None,
    event_id: UUID | None = None,
    subscription_id: UUID | None = None,
) -> list[dict[str, Any]]:
    since = since or (
        datetime.now(timezone.utc) - timedelta(seconds=APP_EVENT_LOOKBACK_SECONDS)
    )
    rows = await db.fetch_all(
        """
        WITH matches AS (
            SELECT
                e.event_id,
                e.team_id,
                e.app_id,
                e.event_type,
                e.resource_ref,
                e.producer_delivery_intent,
                e.payload,
                e.created_at,
                s.delivery_intent,
                CASE s.delivery_intent
                    WHEN 'steer' THEN 3
                    WHEN 'wake' THEN 2
                    ELSE 1
                END AS intent_rank
            FROM {{tables.app_events}} AS e
            JOIN {{tables.app_event_subscriptions}} AS s
              ON s.team_id = e.team_id
             AND s.event_type = e.event_type
             AND (s.resource_ref IS NULL OR s.resource_ref = e.resource_ref)
            WHERE e.team_id = $1
              AND s.agent_id = $2::UUID
              AND e.created_at >= $3
              AND ($4::uuid IS NULL OR e.event_id = $4)
              AND ($5::uuid IS NULL OR s.subscription_id = $5)
        ),
        ranked AS (
            SELECT *, ROW_NUMBER() OVER (
                PARTITION BY event_id
                ORDER BY intent_rank DESC, delivery_intent ASC
            ) AS rn
            FROM matches
        )
        SELECT event_id, team_id, app_id, event_type, resource_ref,
               producer_delivery_intent, payload, created_at, delivery_intent
        FROM ranked
        WHERE rn = 1
        ORDER BY created_at ASC, event_id ASC
        LIMIT $6
        """,
        validate_team_id(team_id),
        agent_id,
        since,
        event_id,
        subscription_id,
        500 if subscription_id is not None else None,
    )
    return [
        {
            "type": "app_event",
            "event_id": str(row["event_id"]),
            "app_id": row["app_id"],
            "app_event_type": row["event_type"],
            "resource_ref": row.get("resource_ref") or "",
            "delivery_intent": row["delivery_intent"],
            "producer_delivery_intent": row["producer_delivery_intent"],
            "payload": _payload_dict(row.get("payload")),
            "created_at": _row_timestamp(row["created_at"]),
        }
        for row in rows
    ]
