"""A team-key rotation sent to the real registry, signed as its clients sign it."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from awid.registry_auth import covering_request_headers


async def rotate_team_key_at_registry(
    http,
    controller_key: bytes,
    *,
    domain: str,
    name: str,
    expected: str,
    new: str,
    origin: str = "http://registry.test",
    **records,
):
    """``origin`` is the registry's public origin; ``records`` are the body's
    fields besides the two keys.

    The signing time keeps the clock's precision: the act must be newer than
    the admission it follows, in the same second too.
    """
    path = f"/v1/namespaces/{domain}/teams/{name}/rotate"
    keys = {"expected_team_did_key": expected, "new_team_did_key": new}
    body = json.dumps({**keys, **records}).encode()
    signed = covering_request_headers(
        controller_key,
        registry_url=origin,
        method="POST",
        path=path,
        body=body,
        domain=domain,
        operation="rotate_team_key",
        claims={"name": name, **keys},
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
    return await http.post(
        path, content=body, headers={**signed, "Content-Type": "application/json"}
    )
