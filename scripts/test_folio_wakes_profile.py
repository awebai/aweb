#!/usr/bin/env python3
"""The native folio-wakes selection's effective Compose configuration, as
`docker compose config` resolves the lane's own files: the normal registry
profile, checked by folio_wakes_profile. No container is created."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/e2e"))
from folio_wakes_profile import (  # noqa: E402
    REGISTRY,
    ProfileRefused,
    checked_profile,
)

BASE = ROOT / "scripts/e2e/folio-wakes.compose.yml"
NATIVE = ROOT / "scripts/e2e/folio-wakes-native.compose.yml"
APPS = ROOT / "scripts/e2e/folio-wakes-apps.compose.yml"
TOKEN = "a" * 64


def effective(*files, **values):
    env = dict(
        os.environ,
        FOLIO_WAKES_PROJECT="profile-folio",
        FOLIO_WAKES_ORIGIN="https://folio-wakes.test:8765",
        FOLIO_WAKES_APP_KEY_FILES="{}",
        FOLIO_WAKES_DNS_IP="10.9.8.7",
        FOLIO_WAKES_AWID_SERVICE_TOKEN=TOKEN,
        **values,
    )
    args = [
        "docker",
        "compose",
        "-p",
        "profile-folio",
        "--project-directory",
        str(ROOT),
    ]
    for path in files:
        args += ["-f", str(path)]
    result = subprocess.run(
        args + ["config", "--format", "json"],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


# The runner's values for the released apps, once it has made the team.
APP_VALUES = dict(
    FOLIO_WAKES_TASKS_IMAGE="tasks@sha256:" + "1" * 64,
    FOLIO_WAKES_FOLIO_IMAGE="folio@sha256:" + "2" * 64,
    TEAM_ID="crew:seat-0.test",
    AWID_REGISTRY_URL=REGISTRY,
    TASKS_APP_ID="lane-tasks",
    TASKS_PUBLIC_ORIGIN="https://folio-wakes.test:8766",
    TASKS_APP_EVENTS_ORIGIN="https://folio-wakes.test:38000",
    FOLIO_APP_ID="lane-folio",
    FOLIO_PUBLIC_ORIGIN="https://folio-wakes.test:8767",
    FOLIO_APP_EVENTS_ORIGIN="https://folio-wakes.test:38000",
    TASKS_TEAM_SERVER_INTERNAL_ORIGINS='["https://folio-wakes.test:38000"]',
    TASKS_HOOK_INTERNAL_DESTINATIONS="allowed",
    TASKS_HOOK_INTERNAL_CIDR="10.9.8.6/32",
    TASKS_HOOK_CA_FILE="/runtime/tls/ca.pem",
    FOLIO_TEAM_SERVER_INTERNAL_ORIGINS='["https://folio-wakes.test:38000"]',
    FOLIO_HOOK_INTERNAL_CIDR="10.9.8.6/32",
)


class NativeProfileTests(unittest.TestCase):
    def test_the_native_selection_is_the_normal_registry_profile(self):
        config = effective(BASE, NATIVE)
        redacted = checked_profile(config, TOKEN)
        self.assertEqual(
            sorted(redacted["services"]),
            ["aweb", "awid", "dns", "front", "native", "postgres", "redis"],
        )
        self.assertNotIn(TOKEN, json.dumps(redacted))
        awid = redacted["services"]["awid"]["environment"]
        self.assertEqual(awid["AWID_PUBLIC_ORIGINS"], REGISTRY)
        self.assertEqual(awid["AWID_SERVICE_TOKEN"], "[redacted]")
        # The shipped Redis rate limits apply.
        self.assertEqual(awid["AWID_RATE_LIMIT_BACKEND"], "redis")
        # The registry signs standing with its own key, a per-run seed file
        # that only the registry mounts.
        self.assertEqual(
            awid["AWID_STANDING_SIGNING_KEY_FILE"],
            "/run/secrets/awid/standing-signing.pem",
        )
        holders = sorted(
            name
            for name, service in redacted["services"].items()
            for volume in service.get("volumes", [])
            if volume.get("source") == "registry-secrets"
        )
        self.assertEqual(holders, ["awid"])
        for name in ("awid", "aweb", "native"):
            self.assertEqual(redacted["services"][name]["dns"], ["10.9.8.7"], name)
        aweb = redacted["services"]["aweb"]
        self.assertEqual(
            json.loads(aweb["environment"]["AWEB_APP_INTERNAL_ORIGINS"]),
            ["https://folio-wakes.test:8766", "https://folio-wakes.test:8767"],
        )
        # The operator's network is exactly the team server's own address,
        # read when it starts; the server builds its own manifest fetcher.
        # The server starts through the one script that derives it, which the
        # runner's operator commands use too.
        self.assertEqual(
            aweb["command"],
            [
                "sh",
                "/fixture/e2e/folio_wakes_internal_network.sh",
                "/app/.venv/bin/python",
                "/fixture/e2e/folio_wakes_server.py",
            ],
        )

    def test_the_native_runner_takes_the_app_selection(self):
        native = effective(BASE, NATIVE)["services"]["native"]["environment"]
        self.assertEqual(native["FOLIO_WAKES_NATIVE_APPS"], "tasks,folio")
        native = effective(BASE, NATIVE, FOLIO_WAKES_NATIVE_APPS="tasks")["services"][
            "native"
        ]["environment"]
        self.assertEqual(native["FOLIO_WAKES_NATIVE_APPS"], "tasks")

    def test_the_released_apps_join_the_same_profile(self):
        config = effective(BASE, NATIVE, APPS, **APP_VALUES)
        redacted = checked_profile(config, TOKEN)
        for name in ("tasks", "released-folio"):
            self.assertIn(name, redacted["services"])
        self.assertEqual(
            redacted["services"]["released-folio"]["environment"][
                "FOLIO_AWID_REGISTRY_URL"
            ],
            REGISTRY,
        )

    def test_the_frozen_selection_is_refused(self):
        with self.assertRaises(ProfileRefused) as refused:
            checked_profile(effective(BASE), TOKEN)
        message = str(refused.exception)
        for exception in (
            "AWID_SKIP_DNS_VERIFY",
            "APP_ENV",
            "AWID_RATE_LIMIT_DISABLED",
            "client",
        ):
            self.assertIn(exception, message)

    def test_a_server_without_its_operator_app_origins_is_refused(self):
        # Without them the lane's server script injects the frozen selection's
        # manifest fetcher instead of the server's own.
        config = effective(BASE, NATIVE)
        config["services"]["aweb"]["environment"].pop("AWEB_APP_INTERNAL_ORIGINS")
        with self.assertRaises(ProfileRefused) as refused:
            checked_profile(config, TOKEN)
        self.assertIn(
            "aweb lists no operator app origins (AWEB_APP_INTERNAL_ORIGINS)",
            str(refused.exception),
        )

    def test_a_registry_without_its_standing_key_is_refused(self):
        config = effective(BASE, NATIVE)
        config["services"]["awid"]["environment"].pop("AWID_STANDING_SIGNING_KEY_FILE")
        with self.assertRaises(ProfileRefused) as refused:
            checked_profile(config, TOKEN)
        self.assertIn(
            "awid has no standing signing key (AWID_STANDING_SIGNING_KEY_FILE)",
            str(refused.exception),
        )

    def test_the_registry_key_mounted_elsewhere_is_refused(self):
        config = effective(BASE, NATIVE)
        config["services"]["native"]["volumes"].append(
            {
                "type": "volume",
                "source": "registry-secrets",
                "target": "/registry-secrets",
            }
        )
        config["services"]["redis"]["volumes"] = [
            {
                "type": "volume",
                "source": "registry-secrets",
                "target": "/registry-secrets",
            }
        ]
        with self.assertRaises(ProfileRefused) as refused:
            checked_profile(config, TOKEN)
        self.assertIn("native mounts the registry's secrets", str(refused.exception))
        self.assertIn("redis mounts the registry's secrets", str(refused.exception))

    def test_a_token_held_outside_the_registry_and_its_server_is_refused(self):
        config = effective(BASE, NATIVE)
        config["services"]["native"]["environment"]["AWID_SERVICE_TOKEN"] = TOKEN
        with self.assertRaises(ProfileRefused) as refused:
            checked_profile(config, TOKEN)
        self.assertIn(
            "native holds the registry operator token", str(refused.exception)
        )


if __name__ == "__main__":
    unittest.main()
