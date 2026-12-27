"""What the MCP readers show of a message, by the status of its sender."""

from enum import StrEnum

import pytest

from aweb.mcp.tools._common import told_of_sender
from aweb.messaging.sender_membership import SenderMembership
from aweb.messaging.sender_reading import SHOWN, SenderReading, SenderStatus, _said


class _Later(StrEnum):
    """A status that is added one day and that nobody has decided on."""

    WORD = "a_status_nobody_has_defined"


def _shown(status):
    status, notice = _said(status)
    reading = SenderReading(
        status=status,
        membership=SenderMembership(),
        notice=notice,
        has_permanent_id=False,
    )
    return told_of_sender(
        {"message_id": "m", "subject": "the subject", "body": "the text"}, reading
    )


@pytest.mark.parametrize(
    "status", [_Later.WORD, SenderStatus.FAILED, SenderStatus.IDENTITY_MISMATCH]
)
def test_the_text_is_withheld_and_says_why(status):
    message = _shown(status)
    assert message["content_withheld"] is True
    assert message["body"] == message["subject"] == ""
    assert message["sender_notice"].startswith("The text is withheld: ")


@pytest.mark.parametrize("status", sorted(SHOWN))
def test_the_text_of_a_status_that_is_shown(status):
    message = _shown(status)
    assert message["content_withheld"] is False
    assert (message["subject"], message["body"]) == ("the subject", "the text")
