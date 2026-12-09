from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from vm_gate.transport import Transport
from vm_gate.errors import Infrastructure


class TransportTests(unittest.TestCase):
    def keys(self, directory):
        # Public-only fixtures: transport assertions do not generate keys or
        # contact SSH. A gate runner's forwarded UID may lack a passwd entry.
        # Runtime._key and the covering VM run exercise real key generation.
        keys = {
            "ssh-host-key": "AAAAC3NzaC1lZDI1NTE5AAAAIJVT4IkgrsEEScNgao9YPHLMTLEOtTXqtS8/sVl3lUbl",
            "ssh-key": "AAAAC3NzaC1lZDI1NTE5AAAAIAFmLU1X9asa5mCPdbyPEVoxcIE5w/s6jmuAURvsN2X6",
        }
        for name, encoded in keys.items():
            (Path(directory) / (name + ".pub")).write_text(
                "ssh-ed25519 " + encoded + "\n"
            )

    def test_first_contact_is_pinned_and_a_changed_expected_key_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            self.keys(directory)
            t = Transport(Path(directory), "192.0.2.1", 11)
            self.assertIn("StrictHostKeyChecking=yes", t.options)
            expected = (Path(directory) / "ssh-host-key.pub").read_text().split()[:2]
            row = (Path(directory) / "known_hosts").read_text().split()
            self.assertEqual(row[:3], ["aweb-vm-gate-server-11", *expected])
            wrong = (Path(directory) / "ssh-key.pub").read_text().split()[:2]
            (Path(directory) / "known_hosts").write_text(
                "aweb-vm-gate-server-11 " + " ".join(wrong) + "\n"
            )
            with self.assertRaisesRegex(Infrastructure, "host key pin differs"):
                Transport(Path(directory), "192.0.2.1", 11)

    def test_mismatch_control_requires_host_verification_error_not_a_network_error(
        self,
    ):
        with tempfile.TemporaryDirectory() as directory:
            self.keys(directory)
            transport = Transport(Path(directory), "192.0.2.1", 11)
            for status, stderr, accepted in [
                (0, "", False),
                (255, "Connection refused", False),
                (255, "Host key verification failed.", True),
            ]:
                with self.subTest(status=status, stderr=stderr):
                    result = SimpleNamespace(
                        returncode=status, stdout="", stderr=stderr
                    )
                    with patch.object(transport, "invoke", return_value=result):
                        if accepted:
                            self.assertIs(transport.prove_mismatch(timeout=1), result)
                        else:
                            with self.assertRaisesRegex(
                                Infrastructure, "required refusal"
                            ):
                                transport.prove_mismatch(timeout=1)
            wrong = (Path(directory) / "known_hosts-mismatch").read_text().split()[1:3]
            self.assertNotEqual(
                wrong, (Path(directory) / "ssh-host-key.pub").read_text().split()[:2]
            )

    def test_alias_is_per_server_and_child_does_not_inherit_token(self):
        with tempfile.TemporaryDirectory() as directory:
            self.keys(directory)
            t = Transport(Path(directory), "192.0.2.1", 11)
            with (
                patch.dict(
                    "os.environ", {"HCLOUD_TOKEN": "fixture-secret"}, clear=True
                ),
                patch(
                    "subprocess.run",
                    return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
                ) as run,
            ):
                t.run("true", timeout=10)
            args = run.call_args.args[0]
            kwargs = run.call_args.kwargs
            self.assertIn("HostKeyAlias=aweb-vm-gate-server-11", args)
            self.assertNotIn("HCLOUD_TOKEN", kwargs["env"])
            other = Transport(Path(directory), "192.0.2.1", 12)
            self.assertNotEqual(t.options, other.options)

    def test_transfer_is_an_argument_vector_with_same_identity_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            self.keys(directory)
            t = Transport(Path(directory), "192.0.2.1", 11)
            with patch(
                "subprocess.run",
                return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
            ) as run:
                t.copy(
                    Path(directory) / "with spaces", "/opt/vm-gate/input", timeout=10
                )
            args = run.call_args.args[0]
            self.assertEqual(args[-2], str(Path(directory) / "with spaces"))
            self.assertIn("HostKeyAlias=aweb-vm-gate-server-11", args)


if __name__ == "__main__":
    unittest.main()


class StreamDownloadTests(unittest.TestCase):
    """A budgeted download is a counted ssh stream: it stops past its declared size or on host pressure, killing the
    copier, and keeps what it already wrote."""

    class Process:
        def __init__(self, data, code=0):
            import io

            self.stdout, self.returncode, self.killed = io.BytesIO(data), None, False
            self.code = code

        def kill(self):
            self.killed = True

        def wait(self, timeout=None):
            self.returncode = -9 if self.killed else self.code
            return self.returncode

    class Pressure:
        def __init__(self):
            self.writers = []

        def register(self, process):
            self.writers.append(process)

        def unregister(self, process):
            self.writers.remove(process)

    class Guard:
        def __init__(self, stop_after=None):
            self.pressure = StreamDownloadTests.Pressure()
            self.stop_after, self.chunks = stop_after, 0

        def check(self):
            from vm_gate.local_budget import PressureStop

            self.chunks += 1
            if self.stop_after is not None and self.chunks > self.stop_after:
                raise PressureStop("scripted pressure")

    def transport(self):
        transport = Transport.__new__(Transport)
        transport.address, transport.options = "192.0.2.1", ["-F", "/dev/null"]
        return transport

    def download(self, data, limit, guard, code=0):
        target = Path(tempfile.mkdtemp()) / "evidence.tar.gz"
        processes = []

        def popen(argv, **kwargs):
            processes.append((argv, self.Process(data, code)))
            return processes[-1][1]

        self.transport().stream_download(
            "/remote/evidence.tar.gz",
            target,
            limit=limit,
            guard=guard,
            timeout=30,
            popen=popen,
            chunk=4,
        )
        return target, processes

    def test_a_download_within_its_declared_size_is_written_whole(self):
        guard = self.Guard()
        target, processes = self.download(b"12345678", 8, guard)
        self.assertEqual(target.read_bytes(), b"12345678")
        argv = processes[0][0]
        self.assertEqual(argv[-1], "cat /remote/evidence.tar.gz")
        self.assertIn("root@192.0.2.1", argv)
        self.assertEqual(guard.pressure.writers, [])

    def test_bytes_past_the_declared_size_kill_the_copier_and_refuse(self):
        from vm_gate.local_budget import LocalBudgetExceeded

        guard = self.Guard()
        with self.assertRaises(LocalBudgetExceeded):
            self.download(b"123456789012", 8, guard)
        self.assertEqual(guard.pressure.writers, [])

    def test_pressure_during_the_transfer_kills_the_copier_and_keeps_the_partial_file(
        self,
    ):
        from vm_gate.local_budget import PressureStop

        guard = self.Guard(stop_after=1)
        target = None
        with self.assertRaises(PressureStop):
            target, _ = self.download(b"12345678", 8, guard)
        self.assertEqual(guard.pressure.writers, [])

    def test_a_failed_copier_is_infrastructure(self):
        with self.assertRaises(Infrastructure):
            self.download(b"1234", 8, self.Guard(), code=1)


class StreamDownloadDeadlineTests(unittest.TestCase):
    """The deadline bounds a blocked read and the final wait, not only arriving data; a short stream at its end
    is refused. These use a real local child process in place of the SSH copier."""

    def download(self, child, limit, timeout):
        import subprocess as sp
        import sys

        target = Path(tempfile.mkdtemp()) / "evidence.tar.gz"
        guard = StreamDownloadTests.Guard()
        started = []

        def popen(argv, **kwargs):
            started.append(sp.Popen([sys.executable, "-c", child], **kwargs))
            return started[0]

        transport = StreamDownloadTests.transport(self)
        try:
            transport.stream_download(
                "/remote/evidence.tar.gz",
                target,
                limit=limit,
                guard=guard,
                timeout=timeout,
                popen=popen,
            )
        finally:
            self.child = started[0] if started else None
        return target

    def test_a_silent_copier_is_killed_and_reaped_at_its_deadline(self):
        import time

        began = time.monotonic()
        with self.assertRaises(Infrastructure):
            self.download("import time; time.sleep(5)", limit=4, timeout=0.3)
        self.assertLess(time.monotonic() - began, 3)
        self.assertIsNotNone(self.child.returncode)

    def test_a_stream_shorter_than_declared_is_refused(self):
        with self.assertRaises(Infrastructure):
            self.download("import sys; sys.stdout.write('ab')", limit=4, timeout=10)

    def test_a_stream_of_exactly_its_declared_length_completes(self):
        target = self.download(
            "import sys; sys.stdout.write('abcd')", limit=4, timeout=10
        )
        self.assertEqual(target.read_bytes(), b"abcd")
