"""Controls for seat_case.py's judges: each accepts the shape the client and the seat start write and refuses each way
it can be wrong.
Run: python3 -B test_seat_case.py"""

import copy
import unittest

import seat_case as sc

TEAM, REGISTRY = "admin:awebai.org", "https://registry.awebai.org"
BINDING, ATTEMPT = (
    "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10",
    "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d",
)
SEAT, ALIAS = "did:key:z6MkSeat", "seat-1"


def admitted() -> dict:
    return {
        "surface": {"name": "standing-seat-binding", "version": 1},
        "mode": "effect",
        "operation": "admit",
        "binding_id": BINDING,
        "attempt_key": ATTEMPT,
        "intent_sha256": "c" * 64,
        "status": "admitted",
        "admission": {
            "team_id": TEAM,
            "registry_url": REGISTRY,
            "member_did_key": SEAT,
            "certificate_id": "cert-1",
            "certificate_sha256": "b" * 64,
        },
        "registration": "current",
    }


class Started(unittest.TestCase):
    def results(self):
        admit = admitted()
        files = {
            f"{i:02d}-result.json": {"step": step} for i, step in enumerate(sc.STEPS, 1)
        }
        files["01-result.json"] = {"status": "created", "seat": {"did_key": SEAT}}
        files["07-result.json"] = admit
        files["08-result.json"] = {
            "status": "installed",
            "team_id": TEAM,
            "alias": ALIAS,
            "certificate_id": "cert-1",
            "binding_id": BINDING,
        }
        return files, admit["admission"]

    def test_every_step_has_its_result_the_admit_is_the_answer_and_the_fetch_its_certificate(
        self,
    ):
        files, admission = self.results()
        sc.check_started(files, admission, BINDING, TEAM)
        for change in (
            lambda f: f.pop("10-result.json"),
            lambda f: f["01-result.json"]["seat"].update(did_key="did:key:z6MkOther"),
            lambda f: f["07-result.json"].update(status="pending"),
            lambda f: f["08-result.json"].update(certificate_id="cert-2"),
            lambda f: f["08-result.json"].update(binding_id="other"),
            lambda f: f["08-result.json"].update(team_id="admin:other.test"),
        ):
            changed = copy.deepcopy(files)
            change(changed)
            with self.assertRaises(sc.Refused):
                sc.check_started(changed, admission, BINDING, TEAM)

    def test_a_claude_agent_s_start_ends_at_the_connect(self):
        files, admission = self.results()
        with self.assertRaises(sc.Refused):
            sc.check_started(files, admission, BINDING, TEAM, channel=True)
        files.pop("10-result.json")
        sc.check_started(files, admission, BINDING, TEAM, channel=True)
        with self.assertRaises(sc.Refused):
            sc.check_started(files, admission, BINDING, TEAM)
        files.pop("09-result.json")
        with self.assertRaises(sc.Refused):
            sc.check_started(files, admission, BINDING, TEAM, channel=True)


HOME = "/w/cwd/agents/seat/instances/seat-1"
SEAT_HOME = f"{HOME}/.aweb-standing-seat"


def registered() -> dict:
    return {
        "status": "registered",
        "home": HOME,
        "identity_home": SEAT_HOME,
        "team_id": TEAM,
        "delivery": "channel",
        "runtime_delivery": "external",
    }


def wake_status() -> dict:
    return {
        "updated_at": "2026-12-09T10:00:00Z",
        "state_dir": "/w/user/.config/aweb-standing/wake",
        "daemon_running": False,
        "max_streams": 64,
        "streams": [],
        "instances": [
            {
                "home": HOME,
                "identity_home": SEAT_HOME,
                "delivery": "channel",
                "phase": "pending",
                "paused": False,
                "receive_identities": [
                    {
                        "identity_home": SEAT_HOME,
                        "team_id": TEAM,
                        "stream_admitted": False,
                    }
                ],
            }
        ],
        "readiness": {
            "home": HOME,
            "ready": False,
            "code": "daemon_not_running",
            "reason": "Start the wake service.",
        },
        "control_error": "no standing wake store",
    }


class Wake(unittest.TestCase):
    def test_the_seat_s_home_is_registered_for_its_own_identity_in_the_team(self):
        self.assertEqual(
            sc.check_registered(registered(), wake_status(), HOME, TEAM),
            wake_status()["instances"][0],
        )
        for change in (
            lambda r, w: r.update(status="pending"),
            lambda r, w: r.update(home="/elsewhere"),
            lambda r, w: r.update(identity_home=HOME),
            lambda r, w: r.update(team_id="admin:other.test"),
            lambda r, w: w["readiness"].update(code="home_not_registered"),
            lambda r, w: w["readiness"].update(home="/elsewhere"),
            lambda r, w: w.update(daemon_running=True),
            lambda r, w: w.update(instances=[]),
            lambda r, w: w.update(instances=w["instances"] * 2),
            lambda r, w: w["instances"][0].update(identity_home=HOME),
            lambda r, w: w["instances"][0].update(receive_identities=[]),
            lambda r, w: w["instances"][0]["receive_identities"][0].update(
                team_id="admin:other.test"
            ),
            lambda r, w: w.update(registration_faults=[{"path": "x", "reason": "bad"}]),
        ):
            result, status = registered(), wake_status()
            change(result, status)
            with self.assertRaises(sc.Refused):
                sc.check_registered(result, status, HOME, TEAM)


class Channel(unittest.TestCase):
    def test_a_claude_agent_s_launch_loads_the_channel_and_registers_no_wake(self):
        def answers():
            launch = {
                "hooks": {
                    "launch": {
                        "claude": "--plugin-dir '/p' --dangerously-load-development-channels "
                        "plugin:aweb-channel-standing@inline"
                    },
                    "env": {"AWEB_DELIVERY": "channel"},
                }
            }
            status = wake_status()
            status["instances"] = []
            return launch, status

        sc.check_channel(*answers(), HOME)
        for change in (
            lambda x, w: x.clear(),
            lambda x, w: x["hooks"]["launch"].clear(),
            lambda x, w: x["hooks"]["launch"].update(
                claude="--channels plugin:aweb-channel@awebai-marketplace"
            ),
            lambda x, w: x["hooks"]["env"].update(AWEB_DELIVERY="session"),
            lambda x, w: w["readiness"].update(code="paused"),
            lambda x, w: w.update(registration_faults=[{"path": "x", "reason": "bad"}]),
            lambda x, w: w["readiness"].update(home="/elsewhere"),
            lambda x, w: w.update(instances=wake_status()["instances"]),
        ):
            launch, status = answers()
            change(launch, status)
            with self.assertRaises(sc.Refused):
                sc.check_channel(launch, status, HOME)


SENT, CONVERSATION = (
    "11111111-1111-4111-8111-111111111111",
    "22222222-2222-4222-8222-222222222222",
)


def delivered() -> dict:
    return {
        "status": "delivered",
        "message_id": SENT,
        "conversation_id": CONVERSATION,
        "recipient_did": SEAT,
        "recipient_stable_id": "",
        "delivered_at": "2026-12-09T10:00:00Z",
    }


def inbox(*messages) -> dict:
    return {"messages": list(messages), "has_more": False}


def reply(**change) -> dict:
    return {
        "message_id": "33333333-3333-4333-8333-333333333333",
        "conversation_id": CONVERSATION,
        "from_alias": ALIAS,
        "from_did": SEAT,
        "subject": "Re: Hello agent",
        "body": "No inference provider is configured.",
        "verification_status": "verified",
        **change,
    }


if __name__ == "__main__":
    unittest.main()
