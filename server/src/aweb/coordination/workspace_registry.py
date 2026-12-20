from __future__ import annotations

import re
from urllib.parse import urlparse

from pgdbm import AsyncDatabaseManager


def canonicalize_git_url(origin_url: str) -> str:
    """
    Normalize a git origin URL to canonical form.

    Converts various git URL formats to a consistent canonical form:
    - git@github.com:org/repo.git -> github.com/org/repo
    - https://github.com/org/repo.git -> github.com/org/repo
    - ssh://git@github.com:22/org/repo.git -> github.com/org/repo

    Args:
        origin_url: Git origin URL in any format

    Returns:
        Canonical form: host/path (e.g., github.com/org/repo)

    Raises:
        ValueError: If the URL cannot be parsed
    """
    if not origin_url or not origin_url.strip():
        raise ValueError("Empty origin URL")

    url = origin_url.strip()

    # Handle scp-like SSH format: [user@]host:path. The host may be an
    # SSH-config alias (a `Host github-co-aweb` block routing to a deploy
    # key), so it is not required to look like a DNS name.
    ssh_match = None
    if "://" not in url:
        ssh_match = re.match(
            r"^(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9._-]+):([^/\\].*)$", url
        )
    if ssh_match:
        host = ssh_match.group(1)
        path = ssh_match.group(2)
    else:
        # Handle URL format (https://, http://, ssh://)
        parsed = urlparse(url)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError(f"Invalid git URL: {origin_url}")

        host = parsed.hostname
        if not host:
            raise ValueError(f"Invalid git URL: {origin_url}")

        # For ssh:// format with user@host:port, parsed.path starts with /
        path = parsed.path.lstrip("/")

    # GitHub documents ssh.github.com:443 as its SSH-over-HTTPS endpoint.
    # Treat it as the same repository host as github.com so machines using
    # different SSH transports share one canonical repo row.
    if host.lower() == "ssh.github.com":
        host = "github.com"

    # Remove .git extension
    if path.endswith(".git"):
        path = path[:-4]

    # Remove trailing slash
    path = path.rstrip("/")

    if not path:
        raise ValueError(f"Invalid git URL (no path): {origin_url}")

    return f"{host}/{path}"


def extract_repo_name(canonical_origin: str) -> str:
    """Extract repo name from canonical origin (last path component)."""
    return canonical_origin.rsplit("/", 1)[-1]


async def ensure_repo(
    aweb_db: AsyncDatabaseManager,
    team_id: str,
    origin_url: str,
) -> str:
    """Ensure a repo exists for the given team and origin.

    A soft-deleted repo row of the team is restored. `aweb_db` is the aweb
    manager or a transaction on it.
    """
    canonical_origin = canonicalize_git_url(origin_url)
    repo_name = extract_repo_name(canonical_origin)

    result = await aweb_db.fetch_one(
        """
        INSERT INTO {{tables.repos}} (team_id, origin_url, canonical_origin, name)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (team_id, canonical_origin)
        DO UPDATE SET origin_url = EXCLUDED.origin_url, deleted_at = NULL
        RETURNING id
        """,
        team_id,
        origin_url,
        canonical_origin,
        repo_name,
    )
    return result["id"]
