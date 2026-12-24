from __future__ import annotations

import os

from pgdbm import DatabaseConfig

DEFAULT_TRANSACTION_POOLER_MIN_CONNECTIONS = 1
DEFAULT_TRANSACTION_POOLER_MAX_CONNECTIONS = 5


def build_database_config(
    *,
    connection_string: str,
    schema: str | None = None,
    min_connections: int | None = None,
    max_connections: int | None = None,
    server_settings: dict[str, str] | None = None,
    statement_cache_size: int | None = None,
    shared_pool_search_path: str | None = "pg_catalog",
    uses_transaction_pooler: bool = False,
    pooler_max_connections: int = DEFAULT_TRANSACTION_POOLER_MAX_CONNECTIONS,
) -> DatabaseConfig:
    kwargs: dict[str, object] = {
        "connection_string": connection_string,
    }

    if uses_transaction_pooler:
        effective_max = pooler_max_connections
        if max_connections is not None:
            effective_max = min(max_connections, pooler_max_connections)
        effective_min = DEFAULT_TRANSACTION_POOLER_MIN_CONNECTIONS
        if min_connections is not None:
            effective_min = min(min_connections, effective_max)
        min_connections = effective_min
        max_connections = effective_max

    if schema is not None:
        kwargs["schema"] = schema
    if server_settings is not None:
        kwargs["server_settings"] = server_settings
    if min_connections is not None:
        kwargs["min_connections"] = min_connections
    if max_connections is not None:
        kwargs["max_connections"] = max_connections
    if statement_cache_size is not None:
        kwargs["statement_cache_size"] = statement_cache_size
    elif uses_transaction_pooler:
        kwargs["statement_cache_size"] = 0
    kwargs["shared_pool_search_path"] = shared_pool_search_path

    return DatabaseConfig(**kwargs)


def pool_sizes_from_env(
    min_name: str, max_name: str, *, uses_transaction_pooler: bool
) -> tuple[int | None, int | None]:
    """The pool's ordinary bounds from two optional settings; None keeps
    pgdbm's default for that side."""
    min_connections = _env_int_at_least(min_name, 0)
    max_connections = _env_int_at_least(max_name, 1)
    if not uses_transaction_pooler:
        # The transaction pooler clamps the pair itself; without it, a side
        # left unset takes pgdbm's default and the pair must still be ordered.
        _require_ordered_pool_sizes(
            min_name, min_connections, max_name, max_connections
        )
    return min_connections, max_connections


def _env_int_at_least(name: str, minimum: int) -> int | None:
    """An optional integer setting; unset or blank is None."""
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from None
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}, got {value}")
    return value


def _require_ordered_pool_sizes(
    min_name: str,
    min_connections: int | None,
    max_name: str,
    max_connections: int | None,
) -> None:
    """Refuse a pool whose minimum exceeds its maximum, naming the setting."""
    defaults = DatabaseConfig.model_fields
    if min_connections is not None and max_connections is not None:
        if min_connections > max_connections:
            raise ValueError(
                f"{min_name} ({min_connections}) exceeds {max_name} ({max_connections})"
            )
    elif max_connections is not None:
        default_min = defaults["min_connections"].default
        if max_connections < default_min:
            raise ValueError(
                f"{max_name} ({max_connections}) is below the "
                f"default minimum of {default_min}; set {min_name} too"
            )
    elif min_connections is not None:
        default_max = defaults["max_connections"].default
        if min_connections > default_max:
            raise ValueError(
                f"{min_name} ({min_connections}) exceeds the "
                f"default maximum of {default_max}; set {max_name} too"
            )
