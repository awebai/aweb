#!/usr/bin/env python3
"""Folio acceptance admission and resource ownership; no Docker allocation."""

import asyncio
import json
import os
import sys
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class FolioGateTests(unittest.TestCase):
    def run_harness(self, root, **changes):
        docker = root / "docker"
        docker.write_text(
            "#!/usr/bin/env python3\nimport json, os, sys\n"
            'with open(os.environ["CALLS"], "a") as f: f.write(json.dumps(sys.argv[1:])+"\\n")\n'
            'if sys.argv[1] == "ps" and os.environ.get("EXISTING_PROJECT"): print("existing")\n'
        )
        docker.chmod(0o755)
        env = dict(
            os.environ,
            PATH=f"{root}:{os.environ['PATH']}",
            CALLS=str(root / "calls"),
            FOLIO_WAKE_EVIDENCE=str(root / "evidence"),
        )
        for key in (
            "FOLIO_WAKES_PROJECT",
            "AWEB_CANDIDATE_RESOURCE_LABEL",
            "BUILDX_BUILDER",
        ):
            env.pop(key, None)
        env.update(changes)
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/e2e-folio-wakes.sh")],
            env=env,
            text=True,
            capture_output=True,
        )
        calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
        return result, calls

    def test_candidate_projects_are_scoped_and_shared_builder_survives(self):
        for label in ("candidate-alpha", "candidate-beta"):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                result, calls = self.run_harness(
                    Path(directory),
                    AWEB_CANDIDATE_RESOURCE_LABEL=label,
                    BUILDX_BUILDER="shared-gate-builder",
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                project = label + "-folio"
                compose = [args for args in calls if args[0] == "compose"]
                self.assertTrue(compose)
                self.assertTrue(all(args[1:3] == ["-p", project] for args in compose))
                build = next(args for args in compose if "build" in args)
                self.assertEqual(build[-2:], ["--builder", "shared-gate-builder"])
                self.assertFalse(
                    any(
                        args[:2] in (["buildx", "create"], ["buildx", "rm"])
                        for args in calls
                    )
                )
                seed = next(args for args in calls if args[0] == "create")
                self.assertIn(project + "-fixture:/fixture", seed)
                self.assertIn(project + "-aweb", seed)
                self.assertIn("label=com.docker.compose.project=" + project, calls[0])

    def test_the_native_client_runs_after_the_frozen_one_on_the_lane_s_zone(self):
        with tempfile.TemporaryDirectory() as directory:
            result, calls = self.run_harness(
                Path(directory), FOLIO_WAKES_PROJECT="lane-folio"
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            seed = next(args for args in calls if args[0] == "create")
            self.assertIn("lane-folio-zones:/zones", seed)
            self.assertIn("lane-folio-barrier:/barrier", seed)
            compose = [args[7:] for args in calls if args[0] == "compose"]
            created = next(args for args in compose if args[:1] == ["create"])
            self.assertEqual(created, ["create", "--no-build", "folio", "tasks"])
            order = [tuple(args[:5]) for args in compose]
            dns = order.index(("up", "--no-build", "-d", "dns"))
            services = order.index(("up", "--no-build", "-d", "--wait", "postgres"))
            self.assertLess(dns, services)
            databases = [args[-1] for args in compose if args[:1] == ["exec"]]
            self.assertEqual(
                databases,
                [
                    "CREATE DATABASE library OWNER aweb",
                    "CREATE DATABASE tasks OWNER aweb",
                ],
            )
            runs = [args[3] for args in compose if args[:1] == ["run"]]
            self.assertEqual(runs, ["client", "native"])

    def test_standalone_owns_its_builder_and_refuses_an_existing_project(self):
        with tempfile.TemporaryDirectory() as directory:
            result, calls = self.run_harness(
                Path(directory), FOLIO_WAKES_PROJECT="local-folio"
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            create = next(args for args in calls if args[:2] == ["buildx", "create"])
            builder = create[create.index("--name") + 1]
            self.assertIn(["buildx", "rm", builder], calls)
            self.assertIn("memory=2g", create)
            self.assertFalse(
                any("cpu-quota" in arg or "cpu-period" in arg for arg in create), create
            )
        with tempfile.TemporaryDirectory() as directory:
            result, calls = self.run_harness(
                Path(directory),
                FOLIO_WAKES_PROJECT="occupied-folio",
                EXISTING_PROJECT="1",
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("occupied-folio project already exists", result.stderr)
            self.assertEqual(
                len(calls), 1, "Must not allocate or clean another run's project"
            )


sys.path.insert(0, str(ROOT / "scripts/e2e"))
from folio_wakes_barrier import HeldAnswer  # noqa: E402


class HeldAnswerTests(unittest.TestCase):
    """The lane server's barrier, on a stand-in application."""

    def run_request(
        self,
        barrier,
        method="POST",
        path="/v1/identity-grants",
        release_after=None,
        hold_seconds=5,
    ):
        events = []

        async def inner(scope, receive, send):
            events.append("handled")
            await send(
                {
                    "type": "http.response.start",
                    "status": 201,
                    "headers": [(b"x-kept", b"1")],
                }
            )
            await send({"type": "http.response.body", "body": b"created"})

        async def scenario():
            sent = []

            async def send(message):
                events.append("sent")
                sent.append(message)

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def runner():
                if release_after is None:
                    return
                while not (barrier / "held").exists():
                    await asyncio.sleep(0.01)
                events.append("held")
                await asyncio.sleep(release_after)
                (barrier / "release").write_text("")

            app = HeldAnswer(inner, barrier, hold_seconds=hold_seconds)
            await asyncio.gather(
                app({"type": "http", "method": method, "path": path}, receive, send),
                runner(),
            )
            return sent

        return asyncio.run(scenario()), events

    def test_an_unarmed_request_is_answered_at_once(self):
        with tempfile.TemporaryDirectory() as directory:
            sent, events = self.run_request(Path(directory))
            self.assertEqual(events, ["handled", "sent", "sent"])
            self.assertEqual(sent[0]["status"], 201)

    def test_the_armed_request_is_handled_then_answered_only_after_release(self):
        with tempfile.TemporaryDirectory() as directory:
            barrier = Path(directory)
            (barrier / "armed").write_text("POST /v1/identity-grants")
            sent, events = self.run_request(barrier, release_after=0.2)
            self.assertEqual(events, ["handled", "held", "sent", "sent"])
            self.assertEqual(
                [sent[0]["status"], sent[0]["headers"], sent[1]["body"]],
                [201, [(b"x-kept", b"1")], b"created"],
            )
            self.assertEqual(sorted(path.name for path in barrier.iterdir()), [])

    def test_another_request_is_not_held(self):
        with tempfile.TemporaryDirectory() as directory:
            barrier = Path(directory)
            (barrier / "armed").write_text("POST /v1/apps/install")
            sent, events = self.run_request(barrier)
            self.assertEqual(events, ["handled", "sent", "sent"])
            self.assertTrue((barrier / "armed").exists())

    def test_a_hold_never_released_ends_with_a_failure_and_no_markers(self):
        with tempfile.TemporaryDirectory() as directory:
            barrier = Path(directory)
            (barrier / "armed").write_text("POST /v1/identity-grants")
            sent, events = self.run_request(barrier, hold_seconds=0.2)
            self.assertEqual(events, ["handled", "sent", "sent"])
            self.assertEqual(sent[0]["status"], 504)
            self.assertEqual(sorted(path.name for path in barrier.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
