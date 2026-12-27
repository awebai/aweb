import fcntl
import hashlib
import ipaddress
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from vm_gate.cli import parser
from vm_gate.config import select_target
from vm_gate.errors import Refused
from vm_gate.merak import endpoint, requested_slot, run_guest, validate_memory_class
from vm_gate import aweb, merak_egress, merak_host

# RFC 7526 deprecated the 6to4 relay anycast prefix. The Merak operator
# separately denies the entire prefix in addition to the federation ranges.
DEPRECATED_6TO4_RELAY = ipaddress.IPv4Network("192.88.99.0/24")


class FakeDocker:
    """The docker CLI over labelled containers, volumes and networks."""

    def __init__(
        self, containers, *, volumes=None, networks=None, sticky=(), unlabel=False
    ):
        self.containers = dict(containers)
        self.volumes = dict(volumes or {})
        self.networks = dict(networks or {})
        self.sticky = set(sticky)
        # A sticky container that loses its label still exists under its id.
        self.unlabel = unlabel

    @staticmethod
    def matching(resources, args):
        if "--filter" not in args:
            return list(resources)
        selector = args[args.index("--filter") + 1].removeprefix("label=")
        return [name for name, label in resources.items() if label == selector]

    def __call__(self, *args):
        if args[:2] == ("ps", "-aq"):
            return "\n".join(self.matching(self.containers, args))
        if args[0] == "rm":
            if args[-1] not in self.sticky:
                self.containers.pop(args[-1], None)
            elif self.unlabel:
                self.containers[args[-1]] = ""
            return ""
        if args[:2] == ("volume", "ls"):
            return "\n".join(self.matching(self.volumes, args))
        if args[:2] == ("network", "ls"):
            return "\n".join(self.matching(self.networks, args))
        if args[:2] == ("network", "rm"):
            self.networks.pop(args[2])
            return ""
        raise AssertionError(f"unexpected docker call: {args}")


class MerakTests(unittest.TestCase):
    def test_controller_selects_only_an_explicit_configured_slot(self):
        limits = {"cpus": 6, "memory_mib": 22 * 1024}
        config = {"slots": {"1": limits}}
        self.assertIsNone(requested_slot(config, None))
        self.assertEqual(requested_slot(config, 1), {"number": 1, **limits})
        for selected in (2, 0, True):
            with self.subTest(selected=selected), self.assertRaises(Refused):
                requested_slot(config, selected)

    def test_cli_accepts_a_third_slot_only_when_configured(self):
        args = parser().parse_args(
            [
                "run",
                "--repo",
                ".",
                "--sha",
                "a" * 40,
                "--merak-slot",
                "3",
                "--merak-memory-class",
                "package",
            ]
        )
        self.assertEqual(args.merak_memory_class, "package")
        with self.assertRaises(Refused):
            requested_slot({"slots": {}}, args.merak_slot)
        limits = {"cpus": 4, "memory_mib": 14 * 1024}
        self.assertEqual(
            requested_slot({"slots": {"3": limits}}, args.merak_slot),
            {"number": 3, **limits},
        )

    def test_unclassified_and_whole_host_classes_refuse_a_slot_before_ssh(self):
        for name, policy, error in (
            (None, {"package": "bounded"}, "requires a Merak memory class"),
            ("package", None, "unknown Merak memory class"),
            ("missing", {"package": "bounded"}, "unknown Merak memory class"),
            ("package", {"package": "unexpected"}, "unknown Merak memory class"),
            (
                "image-journey",
                {"image-journey": "whole-host"},
                "requires the whole host",
            ),
        ):
            runtime = SimpleNamespace(
                config={
                    "merak": {
                        "base_sha256": "a" * 64,
                        "launcher_image_id": "sha256:" + "b" * 64,
                        "slots": {"1": {"cpus": 4, "memory_mib": 14336}},
                        "memory_classes": policy,
                    }
                },
                args=SimpleNamespace(merak_slot=1, merak_memory_class=name),
                command="make test-one-package",
                run_id="vm-" + "a" * 32,
                directory=None,
            )
            with (
                self.subTest(name=name, policy=policy),
                patch("vm_gate.merak.subprocess.Popen") as create,
                self.assertRaisesRegex(Refused, error),
            ):
                run_guest(runtime, Mock())
            create.assert_not_called()

    def test_whole_host_accepts_legacy_and_declared_image_journey_requests(self):
        validate_memory_class({}, None, None)
        validate_memory_class(
            {"memory_classes": {"image-journey": "whole-host"}}, "image-journey", None
        )

    def test_direct_guest_admission_refuses_a_slot_for_full_and_journey_gates(self):
        config = {
            "merak": {
                "base_sha256": "a" * 64,
                "launcher_image_id": "sha256:" + "b" * 64,
                "memory_classes": {"package": "bounded"},
                "slots": {"1": {"cpus": 4, "memory_mib": 14336}},
            }
        }
        full = aweb.command()
        integration = aweb.command(stages="integration")
        installed = aweb.command(stages=aweb.INSTALLED, named=(aweb.INSTALLED,))
        single_case = aweb.one_case(
            installed, "ox", lambda _: 'REQUIRED_CASES = ["ox"]'
        )
        for stages, command, reason in (
            (None, full, "full candidate gate"),
            ("unit", full, "full candidate gate"),
            ("integration", integration, "candidate journey stages"),
            (aweb.INSTALLED, installed, "candidate journey stages"),
            ("unit", integration, "candidate journey stages"),
            (None, installed, "candidate journey stages"),
            (
                "unit",
                aweb.command(stages="unit integration"),
                "candidate journey stages",
            ),
            (None, single_case, "candidate journey stages"),
        ):
            runtime = SimpleNamespace(
                config=config,
                args=SimpleNamespace(
                    merak_slot=1,
                    merak_memory_class="package",
                    stages=stages,
                    command="make test-one-package",
                ),
                command=command,
                run_id="vm-" + "a" * 32,
                directory=None,
            )
            with (
                self.subTest(stages=stages, command=command),
                patch("vm_gate.merak.endpoint", side_effect=AssertionError("admitted")),
                self.assertRaisesRegex(Refused, reason),
            ):
                run_guest(runtime, Mock())

    def test_capacity_refusal_does_not_reconcile_against_a_live_neighbor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = "vm-" + "a" * 32
            manifest = root / "manifest.json"
            manifest.write_text("{}")
            delta = root / "delta.json"
            delta.write_text("{}")
            config = {
                "repo": tmp,
                "execution_manifest": str(manifest),
                "manifest": {
                    "package_delta_sha256": hashlib.sha256(
                        delta.read_bytes()
                    ).hexdigest(),
                    "commands": {"python3": {"sha256": "c" * 64}},
                },
                "merak": {
                    "base_sha256": "a" * 64,
                    "launcher_image_id": "sha256:" + "b" * 64,
                    "package_delta": str(delta),
                    "slots": {"2": {"cpus": 6, "memory_mib": 22528}},
                    "memory_classes": {"package": "bounded"},
                },
                "public_key": "fixture",
                "ssh_host_private": "fixture",
                "ssh_host_public": "fixture",
            }
            runtime = SimpleNamespace(
                config=config,
                run_id=run,
                directory=root,
                source={"sha": "a" * 40},
                command="make test-one-package",
                args=SimpleNamespace(
                    action="run", merak_slot=2, merak_memory_class="package", timeout=60
                ),
            )
            proc = Mock()
            proc.stdout.readline.return_value = json.dumps(
                {
                    "run": run,
                    "refused": "Merak allocations exceed host CPU or memory reserve",
                    "before_allocation": True,
                }
            )
            with (
                patch("vm_gate.merak.verify_train_main"),
                patch("vm_gate.merak.subprocess.Popen", return_value=proc),
                patch("vm_gate.merak.reconcile_guest") as reconcile,
            ):
                result = run_guest(runtime, Mock())
            reconcile.assert_not_called()
            self.assertEqual(result["state"], "closed")
            self.assertTrue(result["admission_refused"])
            self.assertEqual(result["infrastructure"], "refused")
            self.assertEqual(result["memory_class"], "package")
            self.assertEqual(
                json.loads(proc.stdin.write.call_args.args[0])["slot"],
                {
                    "number": 2,
                    "cpus": 6,
                    "memory_mib": 22528,
                },
            )

    def test_installed_egress_helper_matches_federation_ipv4_ranges(self):
        # The frozen federation egress vector, not the prose that describes it.
        vector = json.loads(
            (
                Path(__file__).resolve().parents[3]
                / "docs/vectors/egress-address-v1.json"
            ).read_text()
        )
        ranges = {ipaddress.IPv4Network(cidr) for cidr in vector["denied_ipv4"]}
        self.assertNotIn(DEPRECATED_6TO4_RELAY, ranges)
        installed = {
            ipaddress.IPv4Network(cidr.strip())
            for cidr in merak_egress.NON_PUBLIC.split(",")
        }
        self.assertEqual(installed, ranges | {DEPRECATED_6TO4_RELAY})
        # Every IPv4 address the vector says federation must refuse is dropped.
        denied = [
            address
            for address in map(ipaddress.ip_address, vector["public_denied"])
            if address.version == 4
        ]
        self.assertTrue(denied)
        for address in denied:
            self.assertTrue(
                any(address in network for network in installed), str(address)
            )

    def test_the_guest_gets_every_cpu_and_the_memory_the_host_spares(self):
        for cpus, memory_mib in [
            (4, 16384),
            (10, 32768),
            (12, 63488),
            (16, 65536),
            (64, 262144),
        ]:
            with self.subTest(cpus=cpus, memory_mib=memory_mib):
                guest_cpus, guest_memory = merak_host.guest_size(cpus, memory_mib)
                self.assertEqual(guest_cpus, cpus)
                spared = memory_mib - guest_memory - merak_host.QEMU_OVERHEAD_MIB
                self.assertGreaterEqual(spared, max(memory_mib // 8, 2048))
                self.assertLess(spared, max(memory_mib // 8, 2048) + 1)
        for cpus, memory_mib in [(0, 65536), (4, 4096), (4.0, 65536)]:
            with self.subTest(cpus=cpus, memory_mib=memory_mib):
                with self.assertRaises(ValueError):
                    merak_host.guest_size(cpus, memory_mib)

    def test_dispatch_defaults_and_explicit_machine(self):
        config = {"default_target": "merak"}
        for args, expected in [
            (SimpleNamespace(), ("merak", None)),
            (SimpleNamespace(type="ccx43"), ("hetzner", "ccx43")),
            (SimpleNamespace(target="hetzner"), ("hetzner", "ccx33")),
        ]:
            select_target(args, config)
            self.assertEqual((args.target, args.type), expected)
        with self.assertRaises(Refused):
            select_target(SimpleNamespace(type="ccx43", target="merak"), config)

    def test_capacity_counts_allocated_overlay_and_used_host_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            job = Path(tmp)
            disk = job / "disk.qcow2"
            disk.write_bytes(b"volume" * 1024)
            with patch.object(
                Path, "read_text", return_value="MemTotal: 100 kB\nMemAvailable: 40 kB"
            ):
                metrics = merak_host.observe_guest(job, 0)
            self.assertEqual(metrics["host_used_peak_bytes"], 60 * 1024)
            self.assertEqual(
                metrics["overlay_peak_allocated_bytes"], disk.stat().st_blocks * 512
            )
            self.assertGreater(metrics["filesystem_min_free_bytes"], 0)
            self.assertEqual(metrics["sample_errors"], 0)

    def test_requires_content_addressed_images(self):
        with self.assertRaises(Refused):
            endpoint({"merak": {"base_sha256": "latest"}})
        base = "a" * 64
        launcher = "sha256:" + "b" * 64
        self.assertEqual(
            endpoint({"merak": {"base_sha256": base, "launcher_image_id": launcher}}),
            ("merak", base, launcher),
        )

    def test_cleanup_requires_owned_directory_and_checks_removed_id(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(merak_host, "ROOT", Path(tmp)),
        ):
            run = "vm-" + "a" * 32
            job = Path(tmp) / "runs" / run
            job.mkdir(parents=True)
            (job / "owner").write_text("other")
            with self.assertRaises(ValueError):
                merak_host.remove_guest(job)
            (job / "owner").write_text(run)
            label = f"{merak_host.LABEL}={run}"

            # Containers that survive "rm" model a daemon that did not remove them.
            # While anything of the run remains, its firewall rules and its
            # directory stay.
            for unlabel in (False, True):
                docker = FakeDocker({"abcd": label}, sticky={"abcd"}, unlabel=unlabel)
                with (
                    self.subTest(unlabel=unlabel),
                    patch.object(merak_host, "docker", docker),
                    patch.object(merak_host, "firewall") as firewall,
                    self.assertRaisesRegex(RuntimeError, "container still present"),
                ):
                    merak_host.remove_guest(job)
                firewall.assert_not_called()
                self.assertTrue(job.is_dir())
            with (
                patch.object(
                    merak_host,
                    "docker",
                    FakeDocker({"abcd": label}, volumes={"v": label}),
                ),
                patch.object(merak_host, "firewall") as firewall,
                self.assertRaisesRegex(RuntimeError, "volumes or networks remain"),
            ):
                merak_host.remove_guest(job)
            firewall.assert_not_called()
            self.assertTrue(job.is_dir())
            docker = FakeDocker(
                {"abcd": label, "unrelated": f"{merak_host.LABEL}=vm-{'b' * 32}"},
                networks={"network": label},
            )
            with (
                patch.object(merak_host, "docker", docker),
                patch.object(
                    merak_host, "firewall", return_value={"present": False}
                ) as firewall,
            ):
                receipt = merak_host.remove_guest(job)
            firewall.assert_called_once_with("remove", run)
            self.assertEqual(receipt["removed_network_ids"], ["network"])
            self.assertTrue(receipt["exact_ids_absent"])
            self.assertEqual(receipt["container_ids"], ["abcd"])
            self.assertEqual(set(docker.containers), {"unrelated"})
            self.assertEqual(docker.networks, {})
            self.assertFalse(job.exists())


class MerakSlots(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.runs = self.root / "runs"
        self.runs.mkdir()
        self.enterContext(patch.object(merak_host, "ROOT", self.root))
        self.enterContext(
            patch.object(merak_host, "host_capacity", return_value=(12, 63571))
        )
        self.first = self.spec("a", 1)
        self.second = self.spec("b", 2)

    @staticmethod
    def spec(letter, number, *, cpus=6, memory_mib=22 * 1024):
        return {
            "run": "vm-" + letter * 32,
            "slot": {"number": number, "cpus": cpus, "memory_mib": memory_mib},
        }

    def owned_job(self, spec):
        job = self.runs / spec["run"]
        job.mkdir()
        (job / "owner").write_text(spec["run"])
        return job

    def interrupt(self, action):
        pid = os.fork()
        if pid == 0:
            try:
                action()
            finally:
                os._exit(99)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 97)

    def test_two_slots_share_host_but_exclude_another_guest_in_either_slot(self):
        with merak_host.guest_slot(self.first, None) as first:
            with merak_host.guest_slot(self.second, None) as second:
                self.assertEqual(first[1:], (6, 22 * 1024))
                self.assertEqual(second[1:], first[1:])
                for number in (1, 2):
                    with self.assertRaisesRegex(merak_host.SlotRefused, "in use"):
                        with merak_host.guest_slot(self.spec("c", number), None):
                            self.fail("occupied slot was admitted")
                with self.assertRaisesRegex(merak_host.SlotRefused, "in use"):
                    with merak_host.lock_file("slot.lock", fcntl.LOCK_EX):
                        self.fail("legacy whole-host lock overlapped bounded guests")
        # No guest closure was written in this lock-only control.
        self.assertEqual(set(merak_host.claims()), {1, 2})
        with merak_host.lock_file("slot.lock", fcntl.LOCK_EX):
            with self.assertRaisesRegex(merak_host.SlotRefused, "in use"):
                with merak_host.guest_slot(self.first, None):
                    self.fail("bounded guest overlapped a whole-host lock")

    def test_admission_adds_cpu_and_each_launchers_memory_overhead(self):
        with merak_host.guest_slot(self.first, None):
            for refused in (
                self.spec("b", 2, cpus=7),
                self.spec("b", 2, memory_mib=25 * 1024),
            ):
                with self.assertRaisesRegex(merak_host.SlotRefused, "reserve"):
                    with merak_host.guest_slot(refused, None):
                        self.fail("over-capacity guest was admitted")
                self.assertFalse(merak_host.claim_path(2).exists())
                self.assertEqual(merak_host.claims()[1]["run"], self.first["run"])

    def test_three_configured_slots_fit_but_a_fourth_large_allocation_does_not(self):
        first, second, third = (
            self.spec(letter, number, cpus=4, memory_mib=14 * 1024)
            for number, letter in enumerate("abc", 1)
        )
        with (
            merak_host.guest_slot(first, None),
            merak_host.guest_slot(second, None),
            merak_host.guest_slot(third, None),
        ):
            self.assertEqual(set(merak_host.claims()), {1, 2, 3})
            with self.assertRaisesRegex(merak_host.SlotRefused, "reserve"):
                with merak_host.guest_slot(self.spec("d", 4, cpus=1), None):
                    self.fail("over-capacity fourth guest was admitted")
            self.assertFalse(merak_host.claim_path(4).exists())

    def test_a_removed_slot_is_counted_until_its_run_is_reconciled(self):
        fourth = self.spec("d", 4, cpus=4, memory_mib=14 * 1024)
        with merak_host.guest_slot(fourth, None):
            pass
        with merak_host.guest_slot(self.first, None):
            with self.assertRaisesRegex(merak_host.SlotRefused, "reserve"):
                with merak_host.guest_slot(self.second, None):
                    self.fail("ignored an allocation outside the new profile")
            with (
                patch.object(merak_host, "docker", FakeDocker({})),
                patch.object(merak_host, "firewall", return_value={"present": False}),
            ):
                self.assertTrue(
                    merak_host.reconcile(fourth["run"], None)["exact_ids_absent"]
                )
            with merak_host.guest_slot(self.second, None) as allocation:
                self.assertEqual(allocation[1:], (6, 22 * 1024))

    def test_an_allocation_with_a_noncanonical_filename_refuses_admission(self):
        fourth = self.spec("d", 4, cpus=4, memory_mib=14 * 1024)
        merak_host.write_receipt(
            self.root / "slot-04.claim.json", {"run": fourth["run"], **fourth["slot"]}
        )
        with merak_host.admission_lock():
            with (
                patch.object(Path, "open") as path_open,
                patch("builtins.open") as file_open,
            ):
                with self.assertRaisesRegex(merak_host.SlotRefused, "invalid recorded"):
                    merak_host.claims()
            path_open.assert_not_called()
            file_open.assert_not_called()

    def test_nonregular_claim_entries_are_refused_before_opening(self):
        claim = merak_host.claim_path(3)
        regular = self.root / "unused.json"
        regular.write_text("{}")
        for kind, create in (
            ("fifo", lambda: os.mkfifo(claim)),
            ("symlink", lambda: claim.symlink_to(regular)),
        ):
            with self.subTest(kind=kind), merak_host.admission_lock():
                create()
                try:
                    with (
                        patch.object(
                            Path,
                            "open",
                            side_effect=AssertionError("opened nonregular claim"),
                        ),
                        patch(
                            "builtins.open",
                            side_effect=AssertionError("opened nonregular claim"),
                        ),
                        self.assertRaisesRegex(
                            merak_host.SlotRefused, "invalid recorded"
                        ),
                    ):
                        merak_host.claims()
                finally:
                    claim.unlink()

    def test_claim_file_type_is_rechecked_after_opening(self):
        claim = merak_host.claim_path(3)
        claim.write_text("{}")
        fifo = self.root / "replacement"
        os.mkfifo(fifo)
        open_file = os.open

        def open_replacement(path, flags):
            self.assertEqual(Path(path), claim)
            self.assertTrue(flags & os.O_NONBLOCK)
            self.assertTrue(flags & os.O_NOFOLLOW)
            return open_file(fifo, flags)

        with (
            merak_host.admission_lock(),
            patch.object(merak_host.os, "open", side_effect=open_replacement),
            patch.object(
                merak_host.json,
                "load",
                side_effect=AssertionError("read nonregular claim"),
            ),
            self.assertRaisesRegex(merak_host.SlotRefused, "invalid recorded"),
        ):
            merak_host.claims()

    def test_a_stale_legacy_job_prevents_unaccounted_capacity(self):
        self.owned_job(self.first)
        with self.assertRaisesRegex(merak_host.SlotRefused, "unreconciled"):
            with merak_host.guest_slot(self.second, None):
                self.fail("untracked allocation was ignored")

    def test_reconciliation_cleans_only_the_interrupted_slot(self):
        first, second = self.first["run"], self.second["run"]
        with merak_host.guest_slot(self.first, None):
            abandoned = self.owned_job(self.first)
        self.assertTrue(merak_host.claim_path(1).exists())
        docker = FakeDocker(
            {
                "old": f"{merak_host.LABEL}={first}",
                "live": f"{merak_host.LABEL}={second}",
            }
        )
        with (
            merak_host.guest_slot(self.second, None),
            patch.object(merak_host, "docker", docker),
            patch.object(merak_host, "firewall", return_value={"present": False}),
        ):
            neighbor = self.owned_job(self.second)
            with self.assertRaisesRegex(merak_host.SlotRefused, "in use"):
                merak_host.reconcile(second, None)
            receipt = merak_host.reconcile(first, None)
            self.assertEqual(receipt["container_ids"], ["old"])
            self.assertTrue(receipt["exact_ids_absent"])
            self.assertEqual(merak_host.reconcile(first, None), receipt)
            self.assertFalse(abandoned.exists())
            self.assertFalse(merak_host.claim_path(1).exists())
            self.assertTrue(neighbor.exists())
            self.assertEqual(set(docker.containers), {"live"})

    def test_unrecorded_closure_can_be_reconciled_beside_a_live_slot(self):
        with merak_host.guest_slot(self.first, None):
            pass
        run = self.first["run"]
        with (
            merak_host.guest_slot(self.second, None),
            patch.object(merak_host, "docker", FakeDocker({})),
            patch.object(merak_host, "firewall", return_value={"present": False}),
        ):
            self.assertTrue(merak_host.reconcile(run, None)["exact_ids_absent"])
        self.assertFalse(merak_host.claim_path(1).exists())

    def test_recorded_closure_releases_its_claim_beside_a_live_slot(self):
        run = self.first["run"]
        docker = FakeDocker({"finished": f"{merak_host.LABEL}={run}"})

        def stop_after_closure():
            with (
                patch.object(merak_host, "docker", docker),
                patch.object(merak_host, "firewall", return_value={"present": False}),
                patch.object(
                    merak_host, "clear_slot", side_effect=lambda *args: os._exit(97)
                ),
                merak_host.guest_slot(self.first, None),
            ):
                self.owned_job(self.first)
                merak_host.close_run(run, None)

        self.interrupt(stop_after_closure)
        self.assertTrue(merak_host.claim_path(1).exists())
        with merak_host.guest_slot(self.second, None):
            neighbor = self.owned_job(self.second)
            with patch.object(merak_host, "docker") as docker_calls:
                receipt = merak_host.reconcile(run, None)
                self.assertTrue(receipt["exact_ids_absent"])
                self.assertEqual(receipt["container_ids"], ["finished"])
                self.assertFalse(merak_host.claim_path(1).exists())
                self.assertEqual(merak_host.reconcile(run, None), receipt)
            docker_calls.assert_not_called()
            self.assertTrue(neighbor.exists())

    def test_interrupted_ownership_write_is_reconciled_beside_a_live_slot(self):
        raw = b"test raw disk"
        digest = hashlib.sha256(raw).hexdigest()
        base = self.root / "base" / (digest + ".raw")
        base.parent.mkdir()
        base.write_bytes(raw)
        base.chmod(0o444)
        first = {
            **self.first,
            "base": digest,
            "launcher": "sha256:" + "a" * 64,
            "duration": 30,
        }
        run = first["run"]
        write_text = Path.write_text

        def stop_at_marker(path, *args, **kwargs):
            if path.name == "owner":
                os._exit(97)
            return write_text(path, *args, **kwargs)

        def stop_during_launch():
            with patch.object(Path, "write_text", stop_at_marker):
                merak_host.serve(first)

        self.interrupt(stop_during_launch)
        self.assertTrue(merak_host.claim_path(1).exists())
        with (
            merak_host.guest_slot(self.second, None),
            patch.object(merak_host, "docker", FakeDocker({})),
            patch.object(merak_host, "firewall", return_value={"present": False}),
        ):
            neighbor = self.owned_job(self.second)
            receipt = merak_host.reconcile(run, None)
            self.assertTrue(receipt["guest_disk_and_checkout_absent"])
            self.assertEqual(list(self.runs.iterdir()), [neighbor])
            self.assertFalse(merak_host.claim_path(1).exists())
            with merak_host.guest_slot(self.spec("c", 1), None) as allocation:
                self.assertEqual(allocation[1:], (6, 22 * 1024))

    def test_interrupted_disk_removal_keeps_ownership_and_ids_beside_a_live_slot(self):
        run = self.first["run"]
        old_label = f"{merak_host.LABEL}={run}"
        live_label = f"{merak_host.LABEL}={self.second['run']}"
        docker = FakeDocker({"finished": old_label}, networks={"old-net": old_label})

        def stop_after_unlinking_owner(job):
            self.assertEqual(job, self.runs / run)
            (job / "owner").unlink()
            os._exit(97)

        def stop_during_cleanup():
            with (
                merak_host.guest_slot(self.first, None),
                patch.object(merak_host, "docker", docker),
                patch.object(merak_host, "firewall", return_value={"present": False}),
                patch.object(merak_host.shutil, "rmtree", stop_after_unlinking_owner),
            ):
                job = self.owned_job(self.first)
                (job / "disk.qcow2").touch()
                merak_host.close_run(run, None)

        self.interrupt(stop_during_cleanup)
        self.assertTrue((self.runs / run / "disk.qcow2").exists())
        neighbor_docker = FakeDocker(
            {"live": live_label}, networks={"live-net": live_label}
        )
        with (
            merak_host.guest_slot(self.second, None),
            patch.object(merak_host, "docker", neighbor_docker),
            patch.object(merak_host, "firewall", return_value={"present": False}),
        ):
            neighbor = self.owned_job(self.second)
            neighbor_docker.containers["finished"] = ""
            with self.assertRaisesRegex(RuntimeError, "guest container still present"):
                merak_host.reconcile(run, None)
            self.assertTrue(merak_host.claim_path(1).exists())
            self.assertTrue((self.runs / run / "disk.qcow2").exists())
            self.assertEqual(neighbor_docker.containers.pop("finished"), "")
            receipt = merak_host.reconcile(run, None)
            self.assertTrue(receipt["exact_ids_absent"])
            self.assertEqual(receipt["container_ids"], ["finished"])
            self.assertEqual(receipt["removed_network_ids"], ["old-net"])
            self.assertEqual(list(self.runs.iterdir()), [neighbor])
            self.assertEqual(set(neighbor_docker.containers), {"live"})
            self.assertEqual(set(neighbor_docker.networks), {"live-net"})
            self.assertFalse(merak_host.claim_path(1).exists())

    def test_a_published_directory_without_ownership_cannot_be_reconciled(self):
        run = self.first["run"]
        with merak_host.guest_slot(self.first, None):
            job = self.owned_job(self.first)
            (job / "owner").unlink()
        with patch.object(merak_host, "docker") as docker:
            with self.assertRaises(FileNotFoundError):
                merak_host.reconcile(run, None)
            merak_host.write_receipt(
                self.root / (run + ".closure.json"),
                {
                    "teardown_pending": True,
                    "run_id": self.second["run"],
                    "container_ids": [],
                    "network_ids": [],
                },
            )
            with self.assertRaisesRegex(ValueError, "invalid Merak teardown state"):
                merak_host.reconcile(run, None)
        docker.assert_not_called()
        self.assertTrue(job.exists())
        self.assertTrue(merak_host.claim_path(1).exists())

    def test_a_receipt_with_a_remaining_guest_does_not_release_its_slot(self):
        run = self.first["run"]
        with merak_host.guest_slot(self.first, None):
            self.owned_job(self.first)
            merak_host.write_receipt(
                self.root / (run + ".closure.json"), {"run_id": run}
            )
        self.assertTrue(merak_host.claim_path(1).exists())
        with self.assertRaisesRegex(ValueError, "still has a guest directory"):
            merak_host.reconcile(run, None)

    def test_failed_reap_retains_the_slot_allocation(self):
        with merak_host.guest_slot(self.first, None):
            abandoned = self.owned_job(self.first)
        with patch.object(merak_host, "remove_guest", side_effect=RuntimeError("busy")):
            with self.assertRaisesRegex(RuntimeError, "busy"):
                with merak_host.guest_slot(self.spec("c", 1), None):
                    self.fail("cleanup failure released the stale slot")
        self.assertTrue(abandoned.exists())
        self.assertEqual(merak_host.claims()[1]["run"], self.first["run"])

    def test_serve_applies_limits_and_closes_each_overlapping_guest(self):
        raw = b"test raw disk"
        digest = hashlib.sha256(raw).hexdigest()
        base = self.root / "base" / (digest + ".raw")
        base.parent.mkdir()
        base.write_bytes(raw)
        base.chmod(0o444)
        common = {
            "base": digest,
            "launcher": "sha256:" + "a" * 64,
            "firewall_sha256": "helper",
            "duration": 30,
            "seed": {},
        }
        docker = FakeDocker({})
        launches = {}
        receipts = []

        def invoke(*args):
            if args[:2] == ("network", "create"):
                network = args[-1]
                docker.networks[network] = f"{merak_host.LABEL}={network[5:]}"
                return network
            if args[0] == "run":
                run = args[args.index("--name") + 1]
                launches[run] = args
                docker.containers[run] = f"{merak_host.LABEL}={run}"
                return run
            if args[0] == "exec":
                self.assertEqual(
                    args[-2:], ("/sys/fs/cgroup/memory.peak", "/sys/fs/cgroup/cpu.stat")
                )
                return "12345\nusage_usec 166000\nnr_throttled 4\nthrottled_usec 900"
            return docker(*args)

        def observe(job, duration):
            if job.name == self.first["run"]:
                merak_host.serve({**common, **self.second})
                self.assertEqual(set(docker.containers), {self.first["run"]})
            else:
                self.assertEqual(
                    set(docker.containers), {self.first["run"], self.second["run"]}
                )
            return {}

        with (
            patch.object(merak_host, "docker", invoke),
            patch.object(merak_host, "observe_guest", observe),
            patch.object(
                merak_host,
                "notify",
                side_effect=lambda **fields: receipts.append(fields),
            ),
            patch.object(
                merak_host,
                "firewall",
                side_effect=lambda action, run: {
                    "run": run,
                    "present": action == "add",
                    "helper_sha256": "helper",
                    "bridge": run[:15],
                    "dns": ["1.1.1.1", "9.9.9.9"],
                },
            ),
        ):
            merak_host.serve({**common, **self.first})
        self.assertEqual(len(launches), 2)
        for args in launches.values():
            self.assertEqual(args[args.index("--cpus") + 1], "6")
            self.assertEqual(args[args.index("--memory") + 1], "26624m")
            self.assertEqual(args[args.index("--memory-swap") + 1], "26624m")
            self.assertIn("VM_MEMORY_MIB=22528", args)
        self.assertEqual([r["slot"] for r in receipts if r.get("ready")], [1, 2])
        for spec in (self.first, self.second):
            run = spec["run"]
            closure = merak_host.reconcile(run, None)
            self.assertEqual(closure["container_ids"], [run])
            self.assertTrue(closure["exact_ids_absent"])
            self.assertEqual(closure["capacity"]["launcher_cpu_usage_usec"], 166000)
        self.assertEqual(merak_host.claims(), {})
        self.assertEqual(docker.containers, {})
        self.assertEqual(docker.networks, {})
