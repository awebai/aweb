"""The mail a hosted identity signs: one builder, and the vectors that the aweb
client runs too (cli/go/aweb/awid/hosted_mail_fields_test.go)."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from awid.signing import sign_message

from aweb.mcp.signing import HostedMessageSigningResult, sign_hosted_message
from aweb.messaging.mail_fields import MailFieldsRefused, mail_fields

_VECTORS = Path(__file__).resolve().parents[2] / "docs" / "vectors"
VECTORS = json.loads((_VECTORS / "hosted-mail-fields-v1.json").read_text())
PERSON = VECTORS["person"]


@pytest.mark.asyncio
@pytest.mark.parametrize("vector", VECTORS["mails"], ids=lambda v: v["name"])
async def test_the_hosted_signer_signs_the_built_mail(vector):
    async def signer(*, payload, **_):
        signed = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        key = bytes.fromhex(PERSON["seed_hex"])
        return HostedMessageSigningResult(
            from_did=PERSON["did"],
            signature=sign_message(key, signed.encode()),
            signed_payload=signed,
        )

    signed = await sign_hosted_message(
        auth=SimpleNamespace(
            trusted_proxy=True, workspace_id="workspace", did_key=PERSON["did"]
        ),
        signer=signer,
        message_type="mail",
        payload=mail_fields(**vector["fields"]),
    )
    assert signed is not None
    assert signed.signed_payload == vector["signed_payload"]
    assert signed.signature == vector["signature"]


@pytest.mark.parametrize("vector", VECTORS["refused"], ids=lambda v: v["name"])
def test_fields_that_no_reader_would_read_are_refused(vector):
    with pytest.raises(MailFieldsRefused):
        mail_fields(**vector["fields"])


def test_an_answer_to_several_questions_needs_its_body():
    # Its words are the sender's to write: the act does not fix them.
    fields = next(v["fields"] for v in VECTORS["mails"] if v["name"] == "an answer")
    several = {
        "act": "answer",
        "answers": [{"choice": 1, "text": "Red"}, {"text": "In words"}],
        "question": fields["thread_act"]["question"],
    }
    built = mail_fields(**fields | {"thread_act": several, "body": "Red, in words"})
    assert (built["body"], built["thread_act"]) == ("Red, in words", several)
    with pytest.raises(MailFieldsRefused, match="needs a body"):
        mail_fields(**fields | {"thread_act": several, "body": ""})


def test_the_words_of_every_line_vector_are_the_clients():
    lines = json.loads((_VECTORS / "thread-line-v1.json").read_text())
    from aweb.messaging.thread_lines import line_begins

    read = [v for v in lines["messages"] if v["line"] is not None]
    assert read
    for vector in read:
        assert (
            line_begins(vector["line"], vector["body"].lstrip().replace("\r\n", "\n"))
            is vector["agrees_with_body"]
        ), vector["name"]
