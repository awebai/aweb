"""Controls for the link entry's relay: the fixed argv the attended wrapper
runs by `docker exec -i` once per browser connection. It joins its stdin and
stdout to one fixed destination, the web on P, as opaque bytes both ways,
ends when the web closes, reads nothing from the environment and writes
diagnostics to stderr only."""

import io
import os
import socket
import threading
import unittest
from unittest import mock

from test_user_paths_gate import load


def echo(web, replies=1):
    """The web's side: answers each read with echo:<bytes>, then closes
    after replies answers, or at the client's EOF."""

    def serve():
        for _ in range(replies):
            data = web.recv(65536)
            if not data:
                break
            web.sendall(b"echo:" + data)
        web.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return thread


class Pipe(unittest.TestCase):
    def setUp(self):
        self.relay = load("user_paths_link_relay")
        self.ours, self.web = socket.socketpair()

    def tearDown(self):
        self.ours.close()
        self.web.close()

    def run_pipe(self, stdin_bytes=None, source=None):
        read, write = os.pipe()
        if source is None:
            source = io.BytesIO(stdin_bytes)
        sink = os.fdopen(write, "wb")
        finished = threading.Event()

        def run():
            self.relay.pipe(self.ours, source, sink)
            sink.close()
            finished.set()

        threading.Thread(target=run, daemon=True).start()
        with os.fdopen(read, "rb") as out:
            received = out.read()
        self.assertTrue(finished.wait(5), "the pipe did not end")
        return received

    def test_bytes_pass_both_ways_unchanged(self):
        payload = bytes(range(256)) * 64
        collected = []

        def serve():
            got = b""
            while len(got) < len(payload):
                got += self.web.recv(65536)
            collected.append(got)
            self.web.sendall(b"echo:" + got)
            self.web.close()

        threading.Thread(target=serve, daemon=True).start()
        self.assertEqual(self.run_pipe(payload), b"echo:" + payload)
        self.assertEqual(collected, [payload])

    def test_an_interactive_exchange_moves_each_round_at_once(self):
        """As a TLS handshake does: the client sends its next bytes only
        after it has read the web's answer, through buffered streams."""

        def serve():
            for n in (1, 2):
                self.assertEqual(self.web.recv(65536), f"ping{n}".encode())
                self.web.sendall(f"pong{n}".encode())
            self.web.close()

        threading.Thread(target=serve, daemon=True).start()
        in_read, in_write = os.pipe()
        out_read, out_write = os.pipe()
        source, sink = os.fdopen(in_read, "rb"), os.fdopen(out_write, "wb")
        self.addCleanup(source.close)
        finished = threading.Event()

        def run():
            self.relay.pipe(self.ours, source, sink)
            sink.close()
            finished.set()

        threading.Thread(target=run, daemon=True).start()
        answers = []

        def client():
            with (
                os.fdopen(in_write, "wb", buffering=0) as to_relay,
                os.fdopen(out_read, "rb", buffering=0) as from_relay,
            ):
                for n in (1, 2):
                    to_relay.write(f"ping{n}".encode())
                    answers.append(from_relay.read(5))

        talker = threading.Thread(target=client, daemon=True)
        talker.start()
        talker.join(5)
        self.assertEqual(answers, [b"pong1", b"pong2"])
        self.assertTrue(finished.wait(5), "the pipe did not end")

    def test_it_ends_when_the_web_closes_though_stdin_stays_open(self):
        read, write = os.pipe()
        os.write(write, b"hello")
        echo(self.web, replies=1)
        with os.fdopen(read, "rb", buffering=0) as source:
            self.assertEqual(self.run_pipe(source=source), b"echo:hello")
        os.close(write)

    def test_stdin_eof_half_closes_and_the_reply_still_arrives(self):
        def serve():
            got = b""
            while chunk := self.web.recv(65536):
                got += chunk
            # The web saw EOF only after the client's bytes, then answers.
            self.web.sendall(b"after-eof:" + got)
            self.web.close()

        threading.Thread(target=serve, daemon=True).start()
        self.assertEqual(self.run_pipe(b"bye"), b"after-eof:bye")


class Main(unittest.TestCase):
    def setUp(self):
        self.relay = load("user_paths_link_relay")

    def test_the_destination_is_the_web_on_p(self):
        self.assertEqual(self.relay.destination(18443), ("link-web", 18443))

    def test_only_p_is_taken_and_nothing_from_the_environment(self):
        with mock.patch.dict(os.environ, {"LINK_RELAY_DESTINATION": "elsewhere:1"}):
            self.assertEqual(self.relay.parse(["18443"]), 18443)
        for argv in ([], ["18443", "elsewhere"], ["https"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit):
                self.relay.parse(argv)

    def test_an_unreachable_web_is_reported_on_stderr_only(self):
        def refused(address, timeout):
            raise ConnectionRefusedError(61, "Connection refused")

        stdout, stderr = io.BytesIO(), io.StringIO()
        with mock.patch("sys.stderr", stderr):
            code = self.relay.main(
                ["18443"], connect=refused, source=io.BytesIO(b"secret"), sink=stdout
            )
        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue(), b"")
        self.assertIn("link-web:18443", stderr.getvalue())
        self.assertNotIn("secret", stderr.getvalue())

    def test_main_connects_to_the_fixed_destination_and_pipes(self):
        ours, web = socket.socketpair()
        asked = []

        def connect(address, timeout):
            asked.append(address)
            return ours

        echo(web, replies=1)
        sink = io.BytesIO()
        self.assertEqual(
            self.relay.main(
                ["18443"], connect=connect, source=io.BytesIO(b"x"), sink=sink
            ),
            0,
        )
        self.assertEqual(asked, [("link-web", 18443)])
        self.assertEqual(sink.getvalue(), b"echo:x")


if __name__ == "__main__":
    unittest.main()
