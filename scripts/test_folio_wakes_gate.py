#!/usr/bin/env python3
"""Folio acceptance admission and resource ownership; no Docker allocation."""

import asyncio
import json
import os
import shutil
import sys
import threading
import time
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class FolioGateTests(unittest.TestCase):
    def run_harness(self, root, **changes):
        docker = root / "docker"
        # Compose resolves the lane's configuration for real; nothing else
        # reaches Docker.
        docker.write_text(
            "#!/usr/bin/env python3\nimport json, os, sys\n"
            'with open(os.environ["CALLS"], "a") as f: f.write(json.dumps(sys.argv[1:])+"\\n")\n'
            'if sys.argv[1] == "ps" and os.environ.get("EXISTING_PROJECT"): print("existing")\n'
            'if sys.argv[1] == "compose" and "config" in sys.argv:\n'
            '    os.execv(os.environ["REAL_DOCKER"], ["docker", *sys.argv[1:]])\n'
            'if sys.argv[1] == "start" and os.environ.get("SEED_FAILS"): sys.exit(3)\n'
            'if sys.argv[1:4] == ["container", "rm", "-f"] and os.environ.get("SEED_STAYS"): sys.exit(1)\n'
        )
        docker.chmod(0o755)
        env = dict(
            os.environ,
            PATH=f"{root}:{os.environ['PATH']}",
            CALLS=str(root / "calls"),
            REAL_DOCKER=shutil.which("docker"),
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

    def test_the_seed_is_removed_before_the_project_s_volumes(self):
        # The native seed mounts the registry's key volume: removing the
        # project's volumes while it exists would leave that volume behind.
        # A seed that cannot be removed is reported, and fails a run that
        # had not failed; a run that had failed keeps its own status.
        for name, changes, code, reported in (
            ("normal stop", {}, 0, False),
            ("failed preparation", {"SEED_FAILS": "1"}, 3, False),
            ("seed kept after a normal run", {"SEED_STAYS": "1"}, 1, True),
            (
                "seed kept after failed preparation",
                {"SEED_FAILS": "1", "SEED_STAYS": "1"},
                3,
                True,
            ),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                result, calls = self.run_harness(
                    Path(directory),
                    FOLIO_WAKES_PROJECT="native-folio",
                    FOLIO_WAKES_NATIVE_ONLY="1",
                    **changes,
                )
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                seed = next(args[2] for args in calls if args[0] == "create")
                removed = max(
                    index
                    for index, args in enumerate(calls)
                    if args[:3] == ["container", "rm", "-f"] and args[3] == seed
                )
                down = next(
                    index
                    for index, args in enumerate(calls)
                    if args[0] == "compose" and "down" in args
                )
                self.assertLess(removed, down)
                self.assertIn("-v", calls[down])
                self.assertEqual(
                    f"cleanup: removing seed {seed} failed" in result.stderr,
                    reported,
                    result.stderr,
                )

    def test_the_lane_s_zone_and_databases_precede_its_client(self):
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
            self.assertEqual(created, ["create", "--no-build", "folio"])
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
                    "CREATE DATABASE folio OWNER aweb",
                ],
            )

    def test_the_native_selection_builds_and_runs_no_frozen_client(self):
        with tempfile.TemporaryDirectory() as directory:
            result, calls = self.run_harness(
                Path(directory),
                FOLIO_WAKES_PROJECT="native-folio",
                FOLIO_WAKES_NATIVE_ONLY="1",
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            compose = [args for args in calls if args[0] == "compose"]
            files = [
                args[index + 1]
                for args in compose
                for index, arg in enumerate(args)
                if arg == "-f"
            ]
            self.assertTrue(
                all(
                    args.count("-f") == 2
                    and args[args.index("-f", 7) + 1].endswith(
                        "scripts/e2e/folio-wakes-native.compose.yml"
                    )
                    for args in compose
                ),
                files,
            )
            commands = [args[9:] for args in compose]
            build = next(args for args in commands if args[:1] == ["build"])
            self.assertEqual(build[3:], ["awid", "aweb", "native"])
            started = next(
                args
                for args in commands
                if args[:5] == ["up", "--no-build", "-d", "--wait", "postgres"]
            )
            self.assertIn("front", started)
            runs = [args[3] for args in commands if args[:1] == ["run"]]
            self.assertEqual(runs, ["native"])
            self.assertFalse(any(args[:1] == ["create"] for args in commands))
            # The seed writes the registry's per-run standing key into the
            # volume only the registry mounts.
            seed = next(args for args in calls if args[0] == "create")
            self.assertIn("native-folio-registry-secrets:/registry-secrets", seed)
            self.assertIn("FOLIO_WAKES_REGISTRY_SECRETS=/registry-secrets", seed)
            # The effective configuration is checked before anything starts,
            # and kept with the token redacted.
            checked = next(i for i, args in enumerate(commands) if "config" in args)
            self.assertLess(checked, commands.index(started))
            evidence = Path(directory) / "evidence"
            profile = json.loads((evidence / "native-profile.json").read_text())
            self.assertEqual(
                profile["services"]["awid"]["environment"]["AWID_SERVICE_TOKEN"],
                "[redacted]",
            )
            launched = (evidence / "commands.txt").read_text().splitlines()
            self.assertEqual(
                [line.split(": ", 1)[0] for line in launched], ["build", "up", "run"]
            )
            self.assertIn("folio-wakes-native.compose.yml", launched[0])

    def test_the_default_selection_runs_only_the_frozen_client(self):
        with tempfile.TemporaryDirectory() as directory:
            result, calls = self.run_harness(
                Path(directory), FOLIO_WAKES_PROJECT="default-folio"
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            compose = [args[7:] for args in calls if args[0] == "compose"]
            self.assertFalse(
                any(
                    "folio-wakes-native.compose.yml" in arg
                    for args in compose
                    for arg in args
                )
            )
            runs = [args[3] for args in compose if args[:1] == ["run"]]
            self.assertEqual(runs, ["client"])
            seed = next(args for args in calls if args[0] == "create")
            self.assertFalse(any("registry-secrets" in arg for arg in seed), seed)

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
from folio_wakes_barrier import HeldAnswer, holding, release, stop  # noqa: E402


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


class HoldingTests(unittest.TestCase):
    """The runner's side: the command and the hold it owns are released and
    reaped however the case ends."""

    def serve(self, barrier, stop):
        # Stands in for the server: holds the armed request until released.
        def run():
            while not stop.is_set():
                if (barrier / "armed").exists():
                    (barrier / "armed").unlink()
                    (barrier / "held").write_text("")
                    while not (barrier / "release").exists() and not stop.is_set():
                        time.sleep(0.01)
                    for name in ("release", "held"):
                        (barrier / name).unlink(missing_ok=True)
                time.sleep(0.01)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread

    def test_a_failure_after_the_hold_releases_and_reaps_the_command_and_keeps_the_failure(
        self,
    ):
        with tempfile.TemporaryDirectory() as directory:
            barrier, stopped = Path(directory), threading.Event()
            self.serve(barrier, stopped)
            sleeper = [sys.executable, "-c", "import time; time.sleep(60)"]
            started = time.monotonic()
            with self.assertRaisesRegex(AssertionError, "the case failed while held"):
                with holding(
                    "POST /v1/identity-grants", sleeper, barrier, wait=5, grace=0.5
                ) as process:
                    raise AssertionError("the case failed while held")
            stopped.set()
            self.assertIsNotNone(process.returncode, "the command was left running")
            self.assertLess(time.monotonic() - started, 20)
            self.assertEqual(sorted(path.name for path in barrier.iterdir()), [])

    def test_a_released_command_ends_normally(self):
        with tempfile.TemporaryDirectory() as directory:
            barrier, stopped = Path(directory), threading.Event()
            self.serve(barrier, stopped)
            quick = [
                sys.executable,
                "-c",
                "import time; time.sleep(0.3); print('done')",
            ]
            with holding(
                "POST /v1/apps/install", quick, barrier, wait=5, grace=0.5
            ) as process:
                out, _ = release(process, barrier, timeout=10)
            stopped.set()
            self.assertEqual((process.returncode, out.strip()), (0, "done"))
            self.assertEqual(sorted(path.name for path in barrier.iterdir()), [])

    def test_a_hold_that_never_comes_stops_the_command(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            tempfile.TemporaryDirectory() as scratch,
        ):
            barrier, pidfile = Path(directory), Path(scratch) / "pid"
            sleeper = [
                sys.executable,
                "-c",
                f"import os, time; open({str(pidfile)!r}, 'w').write(str(os.getpid())); time.sleep(60)",
            ]
            with self.assertRaisesRegex(AssertionError, "was never held"):
                with holding(
                    "POST /v1/apps/install", sleeper, barrier, wait=1, grace=0.5
                ):
                    self.fail("the body ran without a hold")
            # Reaped: not even a zombie is left.
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pidfile.read_text()), 0)
            self.assertEqual(sorted(path.name for path in barrier.iterdir()), [])


class StopTests(unittest.TestCase):
    def test_stopping_an_exited_command_still_releases_the_held_answer(self):
        # The server must see the release before it is cleared, even when the
        # command has already ended: the held answer goes out, not the 504.
        with tempfile.TemporaryDirectory() as directory:
            barrier = Path(directory)
            (barrier / "armed").write_text("POST /v1/identity-grants")
            sent = []

            async def inner(scope, receive, send):
                await send(
                    {"type": "http.response.start", "status": 201, "headers": []}
                )
                await send({"type": "http.response.body", "body": b"created"})

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def keep(message):
                sent.append(message)

            server = threading.Thread(
                target=lambda: asyncio.run(
                    HeldAnswer(inner, barrier, hold_seconds=5)(
                        {
                            "type": "http",
                            "method": "POST",
                            "path": "/v1/identity-grants",
                        },
                        receive,
                        keep,
                    )
                )
            )
            server.start()
            while not (barrier / "held").exists():
                time.sleep(0.01)
            exited = subprocess.Popen(
                [sys.executable, "-c", "pass"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            exited.wait(timeout=10)
            stop(exited, barrier, grace=1)
            server.join(timeout=10)
            self.assertFalse(server.is_alive())
            self.assertEqual(sent[0]["status"], 201)
            self.assertEqual(sorted(path.name for path in barrier.iterdir()), [])


class HoldingExitedTests(unittest.TestCase):
    def run_server(self, barrier, sent):
        # The real barrier, serving one request once holding() arms it.
        async def inner(scope, receive, send):
            await send({"type": "http.response.start", "status": 201, "headers": []})
            await send({"type": "http.response.body", "body": b"created"})

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def keep(message):
            sent.append(message)

        def serve():
            while not (barrier / "armed").exists():
                time.sleep(0.01)
            asyncio.run(
                HeldAnswer(inner, barrier, hold_seconds=5)(
                    {"type": "http", "method": "POST", "path": "/v1/identity-grants"},
                    receive,
                    keep,
                )
            )

        server = threading.Thread(target=serve)
        server.start()
        return server

    def test_a_failure_after_the_command_exited_still_releases_the_held_answer(self):
        with tempfile.TemporaryDirectory() as directory:
            barrier, sent = Path(directory), []
            server = self.run_server(barrier, sent)
            quick = [sys.executable, "-c", "pass"]
            with self.assertRaisesRegex(
                AssertionError, "failed after the command ended"
            ):
                with holding(
                    "POST /v1/identity-grants", quick, barrier, wait=5, grace=1
                ) as process:
                    process.wait(timeout=10)
                    raise AssertionError("failed after the command ended")
            server.join(timeout=10)
            self.assertFalse(server.is_alive())
            self.assertEqual(sent[0]["status"], 201)
            self.assertEqual(sorted(path.name for path in barrier.iterdir()), [])
            # Its output was collected: no pipe is left open.
            self.assertTrue(process.stdout.closed and process.stderr.closed)

    def test_a_release_the_server_never_takes_is_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            barrier = Path(directory)

            def hold_forever():
                # A hold nobody serves: it marks held and never takes the release.
                while not (barrier / "armed").exists():
                    time.sleep(0.01)
                (barrier / "armed").unlink()
                (barrier / "held").write_text("")

            threading.Thread(target=hold_forever, daemon=True).start()
            quick = [sys.executable, "-c", "pass"]
            with self.assertRaisesRegex(AssertionError, "never took the release"):
                with holding(
                    "POST /v1/identity-grants", quick, barrier, wait=5, grace=1, ack=0.3
                ) as process:
                    process.wait(timeout=10)
            self.assertEqual(sorted(path.name for path in barrier.iterdir()), [])
            self.assertTrue(process.stdout.closed and process.stderr.closed)


if __name__ == "__main__":
    unittest.main()
