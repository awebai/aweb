"""A v4 manifest with an identity tool installs on a team.

The shared manifest reader owns validation; this exercises the server's
install routes over real DNS/TLS and PostgreSQL. The app serves what a v4 app
serves: its v4 manifest beside the v3 projection without the identity tool.
A server whose reader stops at v3 selects that projection, so the digest of
the v4 bytes the administrator confirmed never matches.
"""

import json

import pytest
import test_installation_http as http_fixture

from test_app_manifest_fetch import CATALOG, VARIANT, digest
from test_installation_http import admin, post
from test_installation_manifest_v3 import V3_VARIANT, manifest
from test_verified_installations import current

client = http_fixture.client
db = http_fixture.db
origin = http_fixture.origin
pytestmark = pytest.mark.asyncio
V4_VARIANT = "/.well-known/aweb-app-v4.json"
IDENTITY_TOOL = {
    "name": "whoami",
    "description": "Who the calling agent is, by its own identity",
    "method": "GET",
    "path": "/v1/whoami",
    "input_schema": {
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": False,
    },
    "params": [],
    "auth": "identity",
    "mutation": False,
}


def encode(doc):
    return (json.dumps(doc, indent=2) + "\n").encode()


def publish_v4(origin):
    v2, v3 = manifest(origin, 2), manifest(origin)
    v4 = manifest(origin)
    v4["manifest_version"] = 4
    v4["tools"].append(IDENTITY_TOOL)
    served = {
        2: (VARIANT, encode(v2)),
        3: (V3_VARIANT, encode(v3)),
        4: (V4_VARIANT, encode(v4)),
    }
    for path, data in served.values():
        origin.routes[path] = (200, data, [])
    origin.routes[CATALOG] = (
        200,
        json.dumps(
            {
                "catalog_version": 1,
                "app_id": "fixture",
                "variants": [
                    {"manifest_version": version, "url": path, "digest": digest(data)}
                    for version, (path, data) in served.items()
                ],
            }
        ).encode(),
        [],
    )
    return served[4][1]


async def test_a_v4_manifest_with_an_identity_tool_installs_on_a_team(
    client, db, origin
):
    data = publish_v4(origin)
    await admin(db)
    installed = await post(
        client,
        {
            "app_id": "fixture",
            "origin": origin.url,
            "digest": digest(data),
            "granted_scopes": ["fixture:read"],
        },
    )
    assert installed.status_code == 200, installed.text
    assert installed.json()["manifest_version"] == 4
    assert installed.json()["digest"] == digest(data)
    assert (await current(db))["manifest_version"] == 4
    # The pinned bytes are the v4 bytes, identity tool included.
    stored = await db.fetch_value(
        "SELECT manifest_bytes FROM {{tables.team_app_installs}}"
    )
    assert stored == data
    assert "whoami" in {tool["name"] for tool in json.loads(stored)["tools"]}
    # The identity tool asks for no team scope, so the install's scopes are
    # those of the other tools alone.
    assert installed.json()["granted_scopes"] == ["fixture:read"]
