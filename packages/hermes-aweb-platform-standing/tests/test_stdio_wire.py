"""The lines `aweb channel stdio` writes, read by the rule channel-core's
parseStdioLine applies (packages/channel-core/src/stdio_wire.ts): a typed
stream_state line is status, an untyped well-formed awakening is input, and
every other line is ignored."""

import importlib.util
import json
import unittest
from pathlib import Path

from hermes_output import use_temp_hermes_home

use_temp_hermes_home()

spec = importlib.util.spec_from_file_location(
    "stdio_wire_adapter", Path(__file__).resolve().parents[1] / "adapter.py"
)
adapter_module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(adapter_module)
parse = adapter_module.parse_stdio_line

MAIL = {
    "kind": "mail",
    "content": "please review",
    "deliveryIntent": "wake",
    "meta": {"type": "mail", "message_id": "m-1", "from": "alice"},
}


class StdioLineTests(unittest.TestCase):
    def test_a_stream_state_line_is_status_with_its_wire_fields(self):
        for line in (
            {"type": "stream_state", "state": "connected"},
            {
                "type": "stream_state",
                "state": "disconnected",
                "cause": "connection refused",
                "retry_in_ms": 2000,
            },
            {
                "type": "stream_state",
                "state": "refused",
                "cause": "403",
                "detail": "grant revoked",
                "retry_in_ms": 30000,
                "next_attempt_at_ms": 1765000000123,
                "starts_episode": True,
            },
            {"type": "stream_state", "state": "reconnected", "ended_refusal": "401"},
        ):
            with self.subTest(line=line):
                state = dict(line)
                del state["type"]
                self.assertEqual(parse(json.dumps(line)), ("stream_state", state))

    def test_a_malformed_stream_state_line_is_ignored(self):
        for line in (
            {"type": "stream_state", "state": "paused"},
            {"type": "stream_state"},
            {"type": "stream_state", "state": "refused", "cause": 403},
            {"type": "stream_state", "state": "refused", "retry_in_ms": -1},
            {"type": "stream_state", "state": "refused", "retry_in_ms": 1.5},
            {"type": "stream_state", "state": "refused", "retry_in_ms": True},
            {"type": "stream_state", "state": "refused", "next_attempt_at_ms": 2**53},
            {"type": "stream_state", "state": "refused", "starts_episode": False},
            {"type": "stream_state", "state": []},
            {"type": "stream_state", "state": {}},
        ):
            with self.subTest(line=line):
                self.assertEqual(
                    parse(json.dumps(line)), ("ignored", "malformed stream_state line")
                )

    def test_an_integral_number_is_an_integer(self):
        # JSON does not tell 30000 from 30000.0; channel-core reads both as one number.
        self.assertEqual(
            parse(
                '{"type":"stream_state","state":"disconnected","retry_in_ms":30000.0}'
            ),
            ("stream_state", {"state": "disconnected", "retry_in_ms": 30000}),
        )

    def test_a_well_formed_awakening_is_input(self):
        self.assertEqual(parse(json.dumps(MAIL)), ("awakening", MAIL))
        chat = {"kind": "chat", "content": "", "deliveryIntent": "steer", "meta": {}}
        self.assertEqual(parse(json.dumps(chat)), ("awakening", chat))

    def test_every_other_line_is_ignored(self):
        for text, reason in (
            ("not json", "not JSON"),
            (
                '{"type":"stream_state","state":"connected","retry_in_ms":NaN}',
                "not JSON",
            ),
            ("[1]", "not a JSON object"),
            ('"mail"', "not a JSON object"),
            ('{"type":"connected"}', 'unknown line type "connected"'),
            (json.dumps({**MAIL, "type": "mail"}), 'unknown line type "mail"'),
            (json.dumps({**MAIL, "kind": "note"}), "malformed awakening line"),
            (json.dumps({**MAIL, "content": None}), "malformed awakening line"),
            (
                json.dumps({**MAIL, "deliveryIntent": "urgent"}),
                "malformed awakening line",
            ),
            (
                json.dumps({**MAIL, "meta": {"message_id": 1}}),
                "malformed awakening line",
            ),
            (json.dumps({**MAIL, "meta": ["m-1"]}), "malformed awakening line"),
            (json.dumps({**MAIL, "kind": []}), "malformed awakening line"),
            (json.dumps({**MAIL, "kind": {}}), "malformed awakening line"),
            (json.dumps({**MAIL, "deliveryIntent": []}), "malformed awakening line"),
            (json.dumps({**MAIL, "deliveryIntent": {}}), "malformed awakening line"),
        ):
            with self.subTest(text=text):
                self.assertEqual(parse(text), ("ignored", reason))


if __name__ == "__main__":
    unittest.main()
