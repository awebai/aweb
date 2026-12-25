"""A checked certificate still needs an active member row.

The member is registered and connected through the real routes. The row that a
host passes with the certificate then says each status in turn.
"""

import pytest
from test_dashboard_privacy import privacy_app as privacy_app
from test_team_auth_deps import _admitted_cert_info

from aweb.member_status import MemberStatus
from aweb.member_team_key import MemberProjection, read_member_projection
from aweb.team_auth_deps import resolve_team_identity

__all__ = ["privacy_app"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", list(MemberStatus))
async def test_checked_certificate_context_still_requires_an_active_native_row(
    privacy_app, status
):
    member, checked = await _admitted_cert_info(privacy_app, alias="bob")
    db = privacy_app.infra.get_manager("aweb")
    row = await read_member_projection(db, agent_id=member.id)
    checked["agent_row"] = MemberProjection.from_row({**dict(row), "status": status})

    if status is MemberStatus.ACTIVE:
        identity = await resolve_team_identity(db, checked)
        assert identity.agent_id == str(member.id)
    else:
        with pytest.raises(ValueError, match="Reconnect with a certificate"):
            await resolve_team_identity(db, checked)
