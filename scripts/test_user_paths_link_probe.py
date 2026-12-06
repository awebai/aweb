"""Controls for the link entry's in-container probe: what it reads from a
container's own view (routes, IPv6 addresses, proxy variable names, the
embedded resolver's upstream, a direct query's answer code, its processes)
is reported as observed; judging is the stack's."""

import errno
import socket
import struct
import threading
import unittest

from test_user_paths_gate import load

# /proc/net/route as Docker's internal, isolated network leaves it: one
# on-link route for the subnet, no default.
ON_LINK = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "eth0\t000019AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
)
DEFAULT = ON_LINK + "eth0\t00000000\t010019AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
LOOPBACK_ONLY = "00000000000000000000000000000001 01 80 10 80       lo\n"
GLOBAL_V6 = LOOPBACK_ONLY + "fd000000000000000000000000000005 02 40 00 80     eth0\n"


class Routes(unittest.TestCase):
    def setUp(self):
        self.probe = load("user_paths_link_probe")

    def test_routes_are_read_as_cidrs(self):
        self.assertEqual(
            self.probe.routes(ON_LINK), [("eth0", "172.25.0.0/16", "0.0.0.0")]
        )

    def test_a_default_route_is_seen(self):
        self.assertFalse(self.probe.has_default_route(ON_LINK))
        self.assertTrue(self.probe.has_default_route(DEFAULT))

    def test_a_default_route_is_seen_by_destination_not_gateway(self):
        on_link_default = (
            ON_LINK + "eth0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n"
        )
        self.assertTrue(self.probe.has_default_route(on_link_default))
        via_gateway = (
            ON_LINK + "eth0\t0000000A\t010019AC\t0003\t0\t0\t0\t000000FF\t0\t0\t0\n"
        )
        self.assertFalse(self.probe.has_default_route(via_gateway))
        self.assertEqual(
            self.probe.routes(via_gateway)[1], ("eth0", "10.0.0.0/8", "172.25.0.1")
        )

    def test_ipv6_addresses_are_read(self):
        self.assertEqual(self.probe.ipv6_addresses(LOOPBACK_ONLY), ["::1"])
        self.assertEqual(self.probe.ipv6_addresses(GLOBAL_V6), ["::1", "fd00::5"])
        self.assertEqual(self.probe.ipv6_addresses(""), [])


class Observations(unittest.TestCase):
    """What the probe could read is said, not assumed: a readable file, an
    absent one and one it could not read or make sense of are distinct."""

    def setUp(self):
        self.probe = load("user_paths_link_probe")

    def test_a_file_is_read_absent_or_unreadable(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as root:
            readable = Path(root) / "route"
            readable.write_text(ON_LINK)
            self.assertEqual(self.probe.observe(readable), ("read", ON_LINK))
            self.assertEqual(self.probe.observe(Path(root) / "missing"), ("absent", ""))
            self.assertEqual(self.probe.observe(Path(root)), ("unreadable", ""))

    def test_the_route_table_is_judged_only_when_read_and_well_formed(self):
        self.assertEqual(
            self.probe.route_view("read", ON_LINK),
            dict(
                route_read="read",
                routes=[("eth0", "172.25.0.0/16", "0.0.0.0")],
                default_route=False,
            ),
        )
        self.assertEqual(self.probe.route_view("read", DEFAULT)["default_route"], True)
        for status, text in (
            ("unreadable", ""),
            ("absent", ""),
            ("read", ""),
            ("read", "eth0\t00000000\n"),
            ("read", ON_LINK + "eth0\t0000\n"),
        ):
            with self.subTest(status=status, text=text):
                view = self.probe.route_view(status, text)
                self.assertNotEqual(view["route_read"], "read")
                self.assertIsNone(view["routes"])
                self.assertIsNone(view["default_route"])

    def test_ipv6_addresses_are_judged_only_when_read_or_absent(self):
        self.assertEqual(
            self.probe.ipv6_view("read", LOOPBACK_ONLY),
            dict(ipv6_read="read", ipv6=["::1"]),
        )
        # No if_inet6 at all: the kernel has no IPv6, so no address.
        self.assertEqual(
            self.probe.ipv6_view("absent", ""), dict(ipv6_read="absent", ipv6=[])
        )
        self.assertEqual(
            self.probe.ipv6_view("unreadable", ""),
            dict(ipv6_read="unreadable", ipv6=None),
        )
        self.assertEqual(
            self.probe.ipv6_view("read", "not hex lo\n"),
            dict(ipv6_read="malformed", ipv6=None),
        )


class Environment(unittest.TestCase):
    def setUp(self):
        self.probe = load("user_paths_link_probe")

    def test_proxy_variable_names_are_found_in_any_case(self):
        environ = {
            "HTTPS_PROXY": "x",
            "no_proxy": "y",
            "PATH": "/bin",
            "all_proxy": "z",
        }
        self.assertEqual(
            self.probe.proxy_names(environ), ["HTTPS_PROXY", "all_proxy", "no_proxy"]
        )

    def test_the_embedded_resolvers_upstreams_are_read(self):
        resolv = (
            "# Generated by Docker Engine.\nnameserver 127.0.0.11\noptions ndots:0\n\n"
            "# Based on host file: '/etc/resolv.conf' (internal resolver)\n"
            "# ExtServers: [host(192.168.65.7)]\n# Overrides: []\n"
        )
        self.assertEqual(self.probe.ext_servers(resolv), ["host(192.168.65.7)"])
        self.assertEqual(
            self.probe.ext_servers(resolv.replace("host(192.168.65.7)", "172.25.0.2")),
            ["172.25.0.2"],
        )
        self.assertEqual(
            self.probe.ext_servers(
                resolv.replace("[host(192.168.65.7)]", "[172.25.0.2 10.0.0.9]")
            ),
            ["172.25.0.2", "10.0.0.9"],
        )
        self.assertIsNone(self.probe.ext_servers("nameserver 127.0.0.11\n"))


class Connect(unittest.TestCase):
    def setUp(self):
        self.probe = load("user_paths_link_probe")

    def test_a_refusal_is_named_by_its_errno(self):
        def unreachable(address, timeout):
            raise OSError(errno.ENETUNREACH, "Network is unreachable")

        self.assertEqual(self.probe.tcp("1.1.1.1", 443, unreachable), "ENETUNREACH")

    def test_a_timeout_is_named(self):
        def slow(address, timeout):
            raise socket.timeout("timed out")

        self.assertEqual(self.probe.tcp("1.1.1.1", 443, slow), "timeout")

    def test_a_connection_is_reported_and_closed(self):
        closed = []

        class Connected:
            def close(self):
                closed.append(True)

        self.assertEqual(
            self.probe.tcp("1.1.1.1", 443, lambda a, t: Connected()), "connected"
        )
        self.assertEqual(closed, [True])


class Query(unittest.TestCase):
    """A direct query to a resolver, answered by a stand-in on loopback."""

    def setUp(self):
        self.probe = load("user_paths_link_probe")

    def answering(self, rcode):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        asked = []

        def serve():
            data, peer = server.recvfrom(512)
            asked.append(data)
            ident, flags = struct.unpack("!HH", data[:4])
            server.sendto(
                struct.pack("!HHHHHH", ident, 0x8000 | rcode, 1, 0, 0, 0) + data[12:],
                peer,
            )
            server.close()

        threading.Thread(target=serve, daemon=True).start()
        return server.getsockname()[1], asked

    def test_the_answer_code_is_named(self):
        port, asked = self.answering(5)
        self.assertEqual(
            self.probe.query("probe-ab.example", "127.0.0.1", port), "REFUSED"
        )
        question = asked[0][12:]
        self.assertEqual(question, b"\x08probe-ab\x07example\x00\x00\x01\x00\x01")

    def test_other_codes_are_named_too(self):
        port, _ = self.answering(3)
        self.assertEqual(
            self.probe.query("probe-ab.example", "127.0.0.1", port), "NXDOMAIN"
        )

    def test_servfail_is_named(self):
        port, _ = self.answering(2)
        self.assertEqual(
            self.probe.query("probe-ab.example", "127.0.0.1", port), "SERVFAIL"
        )

    def test_an_unnamed_code_is_given_whole(self):
        port, _ = self.answering(9)
        self.assertEqual(self.probe.query("probe-ab.example", "127.0.0.1", port), "9")

    def test_no_answer_is_a_timeout(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))
        try:
            self.assertEqual(
                self.probe.query(
                    "probe-ab.example",
                    "127.0.0.1",
                    silent.getsockname()[1],
                    timeout=0.2,
                ),
                "timeout",
            )
        finally:
            silent.close()


class Command(unittest.TestCase):
    """The stack runs the probe's own source with -c, so a service needs
    no mount of it; its argv reaches main unchanged."""

    def test_the_source_runs_with_its_arguments(self):
        import subprocess
        import sys
        from pathlib import Path

        source = Path(self.probe_path()).read_text()
        done = subprocess.run(
            [sys.executable, "-c", source, "nonsense"], capture_output=True, text=True
        )
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("boundary NAME | resolver", done.stderr)

    def probe_path(self):
        return load("user_paths_link_probe").__file__


class Processes(unittest.TestCase):
    def setUp(self):
        self.probe = load("user_paths_link_probe")

    def test_every_other_process_is_listed_with_its_argv(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as root:
            for pid, argv in (
                (1, b"/opt/user-paths/coredns\0-conf\0/zones/Corefile\0"),
                (42, b"python3\0-c\0x\0"),
            ):
                (Path(root) / str(pid)).mkdir()
                (Path(root) / str(pid) / "cmdline").write_bytes(argv)
            (Path(root) / "self").mkdir()
            self.assertEqual(
                self.probe.processes(root, own=42),
                [[1, ["/opt/user-paths/coredns", "-conf", "/zones/Corefile"]]],
            )


if __name__ == "__main__":
    unittest.main()
