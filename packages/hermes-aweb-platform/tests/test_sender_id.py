"""Who may reach Hermes: a verified sender, by ID and never by name or address."""

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
from hermes_output import (  # noqa: E402
    HermesTestCase,
    prepare_hermes_home,
    use_temp_hermes_home,
)

use_temp_hermes_home()

from gateway.platform_registry import PlatformEntry, platform_registry  # noqa: E402

PACKAGE = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location(
    "aweb_platform_sender_id", PACKAGE / "adapter.py"
)
adapter_mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = adapter_mod
spec.loader.exec_module(adapter_mod)
# As Hermes registers the plugin: this names the setting that holds the list.
adapter_mod.register(
    SimpleNamespace(
        register_platform=lambda **entry: platform_registry.register(
            PlatformEntry(**entry)
        )
    )
)

ALICE = "did:aw:3FzG8oBSd9V"
LOCAL_ALICE = "did:key:z6MksvU2YZCiNo7HwUSPCrjh22GQ5Gz5yq7vYFzjYgyKPkAA"
OTHER_LOCAL = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
LIST = "AWEB_ALLOWED_USERS"


class SenderIDTests(unittest.TestCase):
    def test_the_id_is_the_permanent_one_or_else_the_key_and_only_when_verified(self):
        message = {
            "from_address": "acme.test/alice",
            "from_alias": "alice",
            "from_did": LOCAL_ALICE,
            "from_stable_id": ALICE,
            "verification_status": "verified",
        }
        self.assertEqual(adapter_mod.sender_id(message), ALICE)
        self.assertEqual(
            adapter_mod.sender_id({**message, "from_stable_id": ""}), LOCAL_ALICE
        )
        for status in (
            "unverified",
            "failed",
            "verification_stale",
            "identity_mismatch",
            "a_status_nobody_has_defined",
            None,
        ):
            with self.subTest(status=status):
                self.assertEqual(
                    adapter_mod.sender_id({**message, "verification_status": status}),
                    "",
                )
        nameless = {"from_alias": "alice", "verification_status": "verified"}
        self.assertEqual(adapter_mod.sender_id(nameless), "")

    def test_a_claimed_permanent_id_is_the_senders_own_or_the_message_is_refused(self):
        """A team member without a permanent ID who claims one signs with their
        own key, and the released aw answers verified."""
        mallory = {
            "from_alias": "mallory",
            "from_did": LOCAL_ALICE,
            "from_stable_id": ALICE,
            "verification_status": "verified",
        }
        other = "did:aw:4GzH9pCTe1W"
        for state, stored, trusted in (
            ("active", "", False),
            ("active", None, False),
            ("inactive", "", False),
            ("active", other, False),
            ("active", ALICE, True),
            # The server knows no such member: a sender of another team, whose
            # permanent ID the client has checked at the registry.
            ("unknown", "", True),
        ):
            with self.subTest(state=state, stored=stored):
                member = {
                    "team_id": "ops:acme.test",
                    "state": state,
                    "member_did_aw": stored,
                }
                self.assertEqual(
                    adapter_mod.sender_id({**mallory, "sender_membership": member}),
                    ALICE if trusted else "",
                )
        # A mail names the sender's row, so the server has looked them up even
        # when the registry could not be reached; without a team it has not.
        for team, stored, trusted in (
            ("ops:acme.test", "", False),
            ("ops:acme.test", ALICE, True),
            ("", "", True),
        ):
            with self.subTest(team=team, stored=stored):
                member = {"team_id": team, "state": "unknown", "member_did_aw": stored}
                self.assertEqual(
                    adapter_mod.sender_id(
                        {**mallory, "from_agent_id": "row", "sender_membership": member}
                    ),
                    ALICE if trusted else "",
                )
        # Not an ID at all, as one that a list shared with Telegram may hold.
        for claimed in ("123456789", "alice", "acme.test/alice", LOCAL_ALICE):
            with self.subTest(claimed=claimed):
                self.assertEqual(
                    adapter_mod.sender_id({**mallory, "from_stable_id": claimed}), ""
                )
        self.assertEqual(
            adapter_mod.sender_id(
                {"from_did": "123456789", "verification_status": "verified"}
            ),
            "",
        )

    def test_a_sender_is_shown_by_address_or_by_name_with_another_team(self):
        for shown, team, said in (
            ("acme.test/alice", "ops:acme.test", "acme.test/alice"),
            ("alice", "main:acme.test", "alice"),
            ("alice", "ops:acme.test", "ops~alice"),
            ("alice", "", "alice"),
            ("", "", "aweb"),
        ):
            with self.subTest(shown=shown, team=team):
                self.assertEqual(
                    adapter_mod.sender_name(shown, team, "main:acme.test"), said
                )

    def test_both_adapters_hold_the_same_text(self):
        def shared(name):
            path = PACKAGE.parent / name / "adapter.py"
            if not path.exists():
                self.skipTest("the other adapter is not beside this one")
            text = path.read_text()
            start = text.index("# --- Who sent a message")
            return text[start : text.index("# --- end of the shared text")]

        self.assertEqual(
            shared("hermes-aweb-platform"), shared("hermes-aweb-platform-standing")
        )


class AllowedSendersTests(HermesTestCase):
    def setUp(self):
        super().setUp()
        home = tempfile.TemporaryDirectory(prefix="aweb-senders-")
        self.addCleanup(home.cleanup)
        prepare_hermes_home(home.name)
        env = patch.dict(os.environ, {"HERMES_HOME": home.name})
        env.start()
        self.addCleanup(env.stop)

    def problem(self, extra=None, **settings):
        with patch.dict(
            os.environ, {LIST: "", "GATEWAY_ALLOWED_USERS": "", **settings}
        ):
            config = adapter_mod.PlatformConfig(enabled=True, extra=extra or {})
            return adapter_mod.AwebAdapter(config)._allowed_senders_problem()

    async def test_ids_and_everyone_are_accepted(self):
        for entries in ("", "*", ALICE, LOCAL_ALICE, f"{ALICE}, {LOCAL_ALICE}"):
            with self.subTest(entries=entries):
                self.assertIsNone(self.problem(**{LIST: entries}))

    async def test_a_name_or_an_address_is_refused_with_what_to_write_instead(self):
        for wrong in (
            "alice",
            "acme.test/alice",
            "ops~alice",
            "did:aw:",
            "did:web:acme.test",
        ):
            with self.subTest(wrong=wrong):
                said = self.problem(**{LIST: f"{ALICE},{wrong}"})
                self.assertIn(f"{LIST} names {wrong}.", said)
                self.assertIn("did:aw:", said)
                self.assertIn("mail show --message-id ID --json", said)
        self.assertIn("allow_from names alice", self.problem({"allow_from": ["alice"]}))

    async def test_a_list_shared_with_other_platforms_refuses_only_an_aweb_address(
        self,
    ):
        others = "123456789,@bob:matrix.test,users/42,bob@mail.test"
        self.assertIsNone(self.problem(GATEWAY_ALLOWED_USERS=others))
        self.assertIn(
            "GATEWAY_ALLOWED_USERS names acme.test/alice",
            self.problem(GATEWAY_ALLOWED_USERS=others + ",acme.test/alice"),
        )

    async def test_the_gateway_does_not_start_with_such_an_entry(self):
        with patch.dict(os.environ, {LIST: "acme.test/alice"}):
            adapter = adapter_mod.AwebAdapter(
                adapter_mod.PlatformConfig(enabled=True, extra={})
            )
            with patch.object(adapter, "_set_fatal_error") as fatal:
                self.assertFalse(await adapter.connect())
        code, said = fatal.call_args.args
        self.assertEqual(code, "allowed_senders_invalid")
        self.assertIn("acme.test/alice", said)
        self.assertEqual(fatal.call_args.kwargs, {"retryable": False})


class HermesAuthorizationTests(HermesTestCase):
    async def test_of_two_yaras_in_two_teams_hermes_admits_the_listed_one(self):
        from gateway.config import Platform
        from gateway.run import GatewayRunner

        runner = GatewayRunner()
        self.addCleanup(runner.close_all_session_db_handles)
        if hasattr(runner.session_store, "close_all_db_handles"):
            self.addCleanup(runner.session_store.close_all_db_handles)
        adapter = adapter_mod.AwebAdapter(
            adapter_mod.PlatformConfig(enabled=True, extra={})
        )
        runner.adapters[Platform("aweb")] = adapter

        def admitted(message):
            source = adapter.build_source(
                chat_id="mail:1",
                chat_type="dm",
                user_id=adapter_mod.sender_id(message),
                user_name=adapter_mod.sender_name(
                    message["from_alias"],
                    message["sender_membership"]["team_id"],
                    "main:acme.test",
                ),
            )
            return source.user_name, runner._is_user_authorized_for_source(
                source, allow_adapter_delegation=False
            )

        def yara(team, stored="", **ids):
            return {
                "from_alias": "yara",
                "verification_status": "verified",
                "sender_membership": {
                    "team_id": team,
                    "state": "active",
                    "member_did_aw": stored,
                },
                **ids,
            }

        ours = yara("main:acme.test", from_did=LOCAL_ALICE)
        theirs = yara("ops:acme.test", from_did=OTHER_LOCAL)
        permanent = yara("ops:acme.test", stored=ALICE, from_stable_id=ALICE)
        claimed = yara("ops:acme.test", from_did=OTHER_LOCAL, from_stable_id=ALICE)
        for listed, admits in (
            (LOCAL_ALICE, (True, False, False, False)),
            (ALICE, (False, False, True, False)),
        ):
            with self.subTest(listed=listed), patch.dict(os.environ, {LIST: listed}):
                self.assertEqual(
                    [admitted(m) for m in (ours, theirs, permanent, claimed)],
                    list(zip(("yara", "ops~yara", "ops~yara", "ops~yara"), admits)),
                )


if __name__ == "__main__":
    unittest.main()
