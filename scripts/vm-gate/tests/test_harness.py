"""Exercise publication and admission with the same disk bytes QEMU transports."""

import hashlib
import json
import tempfile
import unittest
from io import BytesIO
from pathlib import Path

from vm_gate import harness_store as store


class PairPublication(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.seed = {
            "cohort_seed": "17",
            "scale_parameters": {"full": 30, "small": 3},
            "cloner_version": "fixture",
        }
        self.build = {
            "operation": "build",
            "seed": self.seed,
            "sha": "a" * 40,
            "export_bytes": {"full": 1024, "small": 512},
            "guest_peak_bytes": 8192,
            "reserve_bytes": 1024,
        }

    def candidate(self, index):
        run = "vm-" + str(index) * 32
        disks = store.admit(self.root, run, self.build)
        for scale, disk in disks.items():
            data = (str(index) + scale).encode()
            meta = {
                "seed": self.seed,
                "scale": scale,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "migration_heads": {"pilot": "v1"},
                "created_at": "2026-11-28T00:00:00Z",
            }
            store.write_disk(
                disk, meta, BytesIO(data), self.build["export_bytes"][scale]
            )
        return run

    def test_first_build_and_interrupted_second_export(self):
        first = self.candidate(1)
        receipt = store.publish(self.root, first, self.build)
        before = (self.root / "current").resolve()
        second = self.candidate(2)
        (self.root / second / "small.disk").write_bytes(b"incomplete")
        with self.assertRaises(ValueError):
            store.publish(self.root, second, self.build)
        self.assertEqual((self.root / "current").resolve(), before)
        for scale in ("small", "full"):
            req = {
                "operation": "measure",
                "scale": scale,
                "guest_peak_bytes": 8192,
                "reserve_bytes": 1024,
                "manifest_sha256": receipt[scale]["manifest_sha256"],
            }
            selected = store.admit(self.root, "vm-" + "3" * 32, req)
            self.assertEqual(selected[scale], before / (scale + ".disk"))

    def test_failed_parent_sync_after_switch_preserves_the_previous_pair(self):
        from unittest.mock import patch

        first = self.candidate(1)
        old = store.publish(self.root, first, self.build)
        second = self.candidate(2)
        sync = store.sync_dir

        def fail_switched_parent(path):
            if path == self.root and (path / "current").readlink().name == second:
                raise OSError("injected post-rename sync failure")
            sync(path)

        with (
            patch.object(store, "sync_dir", side_effect=fail_switched_parent),
            self.assertRaisesRegex(OSError, "post-rename"),
        ):
            store.publish(self.root, second, self.build)
        store.collect_old(self.root)
        self.assertEqual((self.root / "current").readlink().name, first)
        for scale, record in old.items():
            self.assertEqual(
                store.read_disk(
                    self.root / first / (scale + ".disk"), scale, store.CAP
                ),
                record,
            )

    def test_reconcile_interrupted_switch_on_both_sides_of_the_commit(self):
        from unittest.mock import patch

        from vm_gate import merak_host

        host = self.root
        self.root = host / "datasets"
        first = self.candidate(1)
        store.publish(self.root, first, self.build)
        for index, committed in [(2, False), (3, True)]:
            run = self.candidate(index)
            # As in serve(), exact removal evidence is durable before publish.
            path = host / (run + ".closure.json")
            store.durable_json(
                path,
                {
                    "run_id": run,
                    "container_ids": ["removed"],
                    "exact_ids_absent": True,
                    "finalization_pending": True,
                },
            )
            sync = store.sync_dir

            def interrupt(directory, run=run, committed=committed, sync=sync):
                if (
                    directory == self.root
                    and (directory / "current").readlink().name == run
                    and ((directory / (run + ".published.json")).exists() == committed)
                ):
                    raise KeyboardInterrupt
                sync(directory)

            with (
                patch.object(store, "sync_dir", side_effect=interrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                store.publish(self.root, run, self.build)
            with patch.object(merak_host, "ROOT", host):
                receipt = merak_host.reconcile(run, store)
                self.assertEqual(merak_host.reconcile(run, store), receipt)
            self.assertEqual(receipt["container_ids"], ["removed"])
            self.assertEqual(receipt["slot_verdict"], "unverified")
            self.assertEqual("published" in receipt, committed)
            self.assertEqual(
                (self.root / "current").readlink().name, run if committed else first
            )
            self.assertFalse((self.root / (first if committed else run)).exists())

    def test_after_commit_gc_error_preserves_the_receipt_and_both_generations(self):
        from unittest.mock import patch

        from vm_gate import merak, merak_host

        host = self.root
        self.root = host / "datasets"
        first = self.candidate(1)
        store.publish(self.root, first, self.build)
        second = self.candidate(2)
        records = store.publish(self.root, second, self.build)
        closure = {"run_id": second, "slot_verdict": "within_window"}
        with (
            patch.object(merak_host, "ROOT", host),
            patch.object(store.shutil, "rmtree", side_effect=OSError("old pair busy")),
        ):
            merak_host.settle_dataset(store, closure)
        self.assertEqual(closure["published"], records)
        self.assertEqual(closure["dataset_cleanup_error"], "old pair busy")
        self.assertNotIn("publication_error", closure)
        self.assertTrue((self.root / first).exists())
        self.assertEqual((self.root / "current").readlink().name, second)
        summary = {"exit": 0, "infrastructure": None}
        merak.judge_harness_closure(self.build, summary, closure)
        self.assertEqual(summary["exit"], 70)
        store.collect_old(self.root)
        self.assertFalse((self.root / first).exists())

    def test_changed_dump_refused_before_use(self):
        run = self.candidate(1)
        receipt = store.publish(self.root, run, self.build)
        disk = self.root / "current" / "full.disk"
        with disk.open("r+b") as out:
            out.seek(store.HEADER)
            out.write(b"X")
        with self.assertRaisesRegex(ValueError, "digest"):
            store.admit(
                self.root,
                "vm-" + "2" * 32,
                {
                    "operation": "measure",
                    "scale": "full",
                    "guest_peak_bytes": 8192,
                    "reserve_bytes": 1024,
                    "manifest_sha256": receipt["full"]["manifest_sha256"],
                },
            )

    def test_replacement_changes_both_scales_and_reclaims_previous_generation(self):
        first = self.candidate(1)
        store.publish(self.root, first, self.build)
        second = self.candidate(2)
        new = store.publish(self.root, second, self.build)
        store.collect_old(self.root)
        self.assertFalse((self.root / first).exists())
        for scale in store.SCALES:
            out = BytesIO()
            record = store.read_disk(
                self.root / "current" / (scale + ".disk"), scale, store.CAP, out
            )
            self.assertEqual(record, new[scale])
            self.assertEqual(out.getvalue(), ("2" + scale).encode())

    def test_reject_manifest_or_disk_budget_before_allocating(self):
        run = self.candidate(1)
        store.publish(self.root, run, self.build)
        next_run = "vm-" + "f" * 32
        with self.assertRaisesRegex(ValueError, "manifest digest"):
            store.admit(
                self.root,
                next_run,
                dict(
                    self.build,
                    operation="measure",
                    scale="small",
                    manifest_sha256="f" * 64,
                ),
            )
        for req in [
            dict(self.build, reserve_bytes=10**20),
            dict(self.build, export_bytes={"full": store.CAP, "small": 1}),
        ]:
            with self.assertRaises(ValueError):
                store.admit(self.root, next_run, req)
            self.assertFalse((self.root / next_run).exists())

    def test_expired_window_or_incompatible_pair_preserves_published_generation(self):
        first = self.candidate(1)
        store.publish(self.root, first, self.build)
        second = self.candidate(2)
        with self.assertRaisesRegex(ValueError, "window"):
            store.publish(self.root, second, self.build, deadline=0)
        disk = self.root / second / "small.disk"
        meta = store.read_disk(disk, "small", 512)["manifest"]
        store.write_disk(
            disk, dict(meta, migration_heads={"pilot": "v2"}), BytesIO(b"2small"), 512
        )
        with self.assertRaisesRegex(ValueError, "migration heads"):
            store.publish(self.root, second, self.build)
        self.assertEqual(
            (self.root / "current").resolve(), (self.root / first).resolve()
        )


class Interface(unittest.TestCase):
    def test_only_fixed_operations_and_one_scenario(self):
        from vm_gate import harness
        from vm_gate.cli import parser
        from vm_gate.errors import Refused

        settings = {
            "harness_cleanup_reserve_bytes": 10,
            "harness_slot_seconds": {"measure": 500},
        }
        args = [
            "harness",
            "measure",
            "--repo",
            ".",
            "--sha",
            "a" * 40,
            "--guest-peak-bytes",
            "10",
            "--scale",
            "small",
            "--manifest-sha256",
            "b" * 64,
            "--scenario",
            "restore",
        ]
        request = harness.request_for(parser().parse_args(args), settings)
        self.assertEqual(request["scenario"], "restore")
        for bad in [
            args + ["--scenario", "mail"],
            args + ["--command", "true"],
            [*args[:1], "shell", *args[2:]],
        ]:
            with self.assertRaises(Refused):
                harness.request_for(parser().parse_args(bad), settings)

    def test_measure_runs_real_make_and_retains_report_independently_of_output(self):
        import subprocess
        from unittest.mock import patch

        from vm_gate import harness_guest

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pilot, output = root / "pilot", root / "output"
            pilot.mkdir()
            output.mkdir()
            (root / "input.dump").write_bytes(b"fixture")
            (root / "input.json").write_text('{"scale":"small"}')
            (root / "request.json").write_text(
                json.dumps(
                    {"operation": "measure", "sha": "a" * 40, "scenario": "restore"}
                )
            )
            recipe = (
                'harness-run:\n\t@test "$$HARNESS_SCENARIO" = restore\n'
                '\t@test -s "$$HARNESS_MANIFEST" && test -s "$$HARNESS_DATASET"\n'
                '\t@touch "$$HARNESS_SCENARIO_STARTED"\n'
                '\t@echo \'{"sample":17}\' > "$$HARNESS_OUTPUT/report.json"\n'
            )
            with (
                patch.object(harness_guest, "ROOT", root),
                patch.object(harness_guest, "LOGS", root / "logs"),
            ):
                (pilot / "Makefile").write_text(recipe)
                harness_guest.main()
                (output / "report.json").unlink()
                self.assertEqual(
                    json.loads((root / "logs/report.json").read_bytes()), {"sample": 17}
                )
                (pilot / "Makefile").write_text(recipe + "\t@false\n")
                with self.assertRaises(subprocess.CalledProcessError):
                    harness_guest.main()
                self.assertEqual(
                    json.loads((root / "logs/report.json").read_bytes()), {"sample": 17}
                )

    def test_block_disks_are_readonly_only_for_measurements(self):
        from vm_gate.merak_host import harness_mounts

        disks = {"small": Path("/store/vm-123/small.disk")}
        args = harness_mounts(disks, "measure")
        self.assertIn("VM_HARNESS_MODE=small", args)
        self.assertIn(
            "type=bind,src=/store/vm-123/small.disk,dst=/harness-small.disk,readonly",
            args,
        )
        build = harness_mounts(disks, "build")
        self.assertIn("VM_HARNESS_MODE=build", build)
        self.assertFalse(any("readonly" in value for value in build))

    def test_host_admits_publishes_after_shutdown_and_refuses_stale_digest_before_boot(
        self,
    ):
        import os
        from contextlib import ExitStack
        from unittest.mock import patch

        from vm_gate import harness_guest, merak_host

        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            base = root / "base"
            base.mkdir()
            sha = hashlib.sha256(b"base").hexdigest()
            (base / (sha + ".raw")).write_bytes(b"base")
            (base / (sha + ".raw")).chmod(0o444)
            run = "vm-" + "1" * 32
            seed = {
                "cohort_seed": 1,
                "scale_parameters": {"full": 2, "small": 1},
                "cloner_version": "1",
            }
            build = {
                "operation": "build",
                "sha": "a" * 40,
                "seed": seed,
                "export_bytes": {"full": 64, "small": 32},
                "reserve_bytes": 100,
                "guest_peak_bytes": 100,
                "slot_seconds": 300,
            }
            spec = {
                "run": run,
                "base": sha,
                "launcher": "sha256:" + "b" * 64,
                "duration": 30,
                "cleanup_seconds": 2,
                "harness": build,
                "firewall_sha256": "c" * 64,
                "seed": {},
            }
            guest = root / "guest"
            pilot = guest / "pilot"
            pilot.mkdir(parents=True)
            (guest / "output").mkdir()
            (guest / "request.json").write_text(json.dumps(build))
            (guest / "seed.json").write_text(json.dumps(seed))
            recipe = ["harness-build:"]
            for scale in store.SCALES:
                data = scale.encode()
                meta = {
                    "scale": scale,
                    "seed": seed,
                    "migration_heads": {"pilot": "v1"},
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "created_at": "2026-11-28T12:00:00Z",
                }
                recipe.extend(
                    [
                        f'\t@printf %s {scale} > "$$HARNESS_OUTPUT/{scale}.dump"',
                        f"\t@echo '{json.dumps(meta)}' > \"$$HARNESS_OUTPUT/{scale}.json\"",
                    ]
                )
            (pilot / "Makefile").write_text("\n".join(recipe) + "\n")

            def finish_guest(job, duration):
                harness_guest.main()
                return {}

            def remove(job):
                self.assertFalse((root / "datasets/current").exists())
                import shutil

                shutil.rmtree(job)
                return {"run_id": job.name}

            stack.enter_context(patch.object(merak_host, "ROOT", root))
            stack.enter_context(
                patch.object(merak_host, "host_capacity", return_value=(4, 14000))
            )
            stack.enter_context(
                patch.object(merak_host, "observe_guest", side_effect=finish_guest)
            )
            removal = stack.enter_context(
                patch.object(merak_host, "remove_guest", side_effect=remove)
            )
            stack.enter_context(
                patch.object(
                    merak_host,
                    "firewall",
                    return_value={
                        "helper_sha256": spec["firewall_sha256"],
                        "bridge": "fixture",
                        "dns": ["1", "2"],
                    },
                )
            )
            docker = stack.enter_context(
                patch.object(merak_host, "docker", return_value="1")
            )
            stack.enter_context(patch.object(merak_host, "notify"))
            stack.enter_context(patch.object(harness_guest, "ROOT", guest))
            stack.enter_context(patch.object(harness_guest, "LOGS", root / "logs"))
            stack.enter_context(
                patch.object(
                    harness_guest,
                    "device",
                    side_effect=lambda scale: (
                        root / "datasets" / run / (scale + ".disk")
                    ),
                )
            )
            read, write = os.pipe()
            with os.fdopen(write, "w") as controller:
                controller.write(run + "\n")
            stream = stack.enter_context(os.fdopen(read))
            stack.enter_context(patch.object(merak_host.sys, "stdin", stream))
            merak_host.serve(spec, store)
            receipt = merak_host.reconcile(run, store)
            self.assertEqual(set(receipt["published"]), set(store.SCALES))
            self.assertGreater(receipt["slot_seconds"], 0)
            self.assertEqual(receipt["slot_verdict"], "within_window")
            self.assertEqual(receipt["capacity"]["launcher_cgroup_peak_bytes"], 1)
            docker.reset_mock()

            def remove_later(job):
                import shutil

                shutil.rmtree(job)
                return {"run_id": job.name}

            removal.side_effect = remove_later
            with patch.object(merak_host, "notify") as emitted:
                merak_host.serve(
                    dict(
                        spec,
                        run="vm-" + "2" * 32,
                        harness=dict(
                            build,
                            operation="measure",
                            scale="small",
                            manifest_sha256="0" * 64,
                        ),
                    ),
                    store,
                )
            docker.assert_not_called()
            self.assertIn(
                "manifest digest", emitted.call_args_list[0].kwargs["refused"]
            )

            # Optional telemetry must leave the reserved time for removal.
            import subprocess
            from unittest.mock import Mock

            from vm_gate import merak

            clock = Mock(return_value=0)

            def slow_telemetry(*args):
                if args[0] == "exec":
                    clock.return_value += 3
                    raise subprocess.TimeoutExpired("docker exec", 3)
                return "1"

            docker.side_effect = slow_telemetry
            measure = dict(
                build,
                operation="measure",
                scale="small",
                slot_seconds=10,
                manifest_sha256=receipt["published"]["small"]["manifest_sha256"],
            )
            for number, work_end, cleanup_time, expected in [
                (3, 7.5, 1, "within_window"),
                (4, 9, 3, "overrun"),
            ]:
                with self.subTest(expected=expected):
                    clock.return_value = 0

                    def end_measure(job, duration, end=work_end):
                        self.assertEqual(duration, 8)
                        clock.return_value = end
                        return {}

                    teardown_started = []

                    def cleanup(job, seconds=cleanup_time, starts=teardown_started):
                        starts.append(clock())
                        clock.return_value += seconds
                        return dict(remove_later(job), exact_ids_absent=True)

                    removal.side_effect = cleanup
                    measure_run = "vm-" + str(number) * 32
                    with (
                        patch.object(merak_host.time, "monotonic", clock),
                        patch.object(
                            merak_host, "observe_guest", side_effect=end_measure
                        ),
                    ):
                        merak_host.serve(
                            dict(
                                spec,
                                run=measure_run,
                                cleanup_seconds=2,
                                harness=measure,
                            ),
                            store,
                        )
                    closure = merak_host.reconcile(measure_run, store)
                    self.assertEqual(teardown_started, [work_end])
                    self.assertEqual(
                        closure["capacity"]["launcher_cgroup_sample"],
                        "skipped_for_cleanup",
                    )
                    self.assertTrue(closure["exact_ids_absent"])
                    self.assertEqual(
                        (closure["slot_seconds"], closure["slot_verdict"]),
                        (work_end + cleanup_time, expected),
                    )
                    summary = {"exit": 0, "gate_exit": 0, "infrastructure": None}
                    merak.judge_harness_closure(measure, summary, closure)
                    self.assertEqual(
                        (summary["exit"], summary["gate_exit"]),
                        (int(expected == "overrun"), 0),
                    )
                    if expected == "overrun":
                        self.assertEqual(summary["qualification"], "slot_overrun")

    def test_boot_script_attaches_only_the_selected_fixed_virtio_devices(self):
        import os
        import subprocess

        boot = Path(__file__).resolve().parents[1] / "merak/boot.sh"
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in [
                ("genisoimage", "exit 0"),
                ("qemu-img", "exit 0"),
                ("qemu-system-x86_64", """printf '%s\\n' "$@" """),
            ]:
                stub = Path(tmp, name)
                stub.write_text("#!/bin/sh\n" + body + "\n")
                stub.chmod(0o755)
            for mode, scales in [
                ("", ()),
                ("build", store.SCALES),
                ("small", ("small",)),
            ]:
                with self.subTest(mode=mode):
                    env = dict(
                        os.environ,
                        PATH=tmp + ":" + os.defpath,
                        VM_CPUS="2",
                        VM_MEMORY_MIB="4096",
                        VM_HARNESS_MODE=mode,
                    )
                    # The container's /job is the temporary working directory here.
                    result = subprocess.run(
                        [
                            "sh",
                            "-c",
                            'cd() { test "$1" = /job; }; . "$1"',
                            "sh",
                            str(boot),
                        ],
                        env=env,
                        cwd=tmp,
                        text=True,
                        capture_output=True,
                        check=True,
                    )
                    argv = result.stdout.splitlines()
                    drives = [arg for arg in argv if arg.startswith("file=/harness-")]
                    self.assertEqual(len(drives), len(scales))
                    for scale in scales:
                        drive = f"file=/harness-{scale}.disk,format=raw,if=none,id=awh-{scale}"
                        self.assertIn(
                            drive + (",readonly=on" if mode != "build" else ""), drives
                        )
                        self.assertIn(
                            f"virtio-blk-pci,drive=awh-{scale},serial=awh-{scale}", argv
                        )
