"""Controls for loss_proxy.py on real sockets: an upstream that records what it committed, the proxy as its own
process, and a client. Run: python3 -B controls_loss_proxy.py"""

import http.client
import http.server
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


class Upstream(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.committed = []
        self.refused = False
        super().__init__(("127.0.0.1", 0), Handler)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        # A path ending /refused is refused once, then accepted.
        status = (
            409 if self.path.endswith("/refused") and not self.server.refused else 201
        )
        self.server.refused |= status == 409
        if status < 300:
            self.server.committed.append((self.command, self.path, body))
        payload = json.dumps({"path": self.path, "echo": body.decode()}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PATCH = answer


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Loss(unittest.TestCase):
    def start(self, method, path):
        self.upstream = Upstream()
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        self.addCleanup(self.upstream.server_close)
        self.addCleanup(self.upstream.shutdown)
        self.port = free_port()
        self.record = (
            Path(self.enterContext(tempfile.TemporaryDirectory())) / "loss.jsonl"
        )
        self.proxy = subprocess.Popen(
            [
                sys.executable,
                "-B",
                str(HERE / "loss_proxy.py"),
                f"127.0.0.1:{self.port}",
                f"127.0.0.1:{self.upstream.server_address[1]}",
                method,
                path,
                str(self.record),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(self.stop)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.05)
        self.fail("the proxy never listened")

    def stop(self):
        self.proxy.terminate()
        out, err = self.proxy.communicate(timeout=10)
        self.assertEqual(err, "", "the proxy wrote to stderr")

    def send(self, method, path, body=b""):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request(
                method, path, body=body, headers={"Content-Type": "application/json"}
            )
            response = connection.getresponse()
            return response.status, response.read()
        except (http.client.RemoteDisconnected, ConnectionResetError) as lost:
            return "lost", type(lost).__name__
        finally:
            connection.close()

    def records(self):
        return (
            [json.loads(line) for line in self.record.read_text().splitlines()]
            if self.record.exists()
            else []
        )

    def test_the_designated_write_commits_and_only_its_first_success_answer_is_lost(
        self,
    ):
        self.start("POST", "/v1/namespaces")
        self.assertEqual(self.send("POST", "/v1/namespaces", b'{"n":1}')[0], "lost")
        self.assertEqual(
            self.upstream.committed, [("POST", "/v1/namespaces", b'{"n":1}')]
        )
        status, body = self.send("POST", "/v1/namespaces", b'{"n":2}')
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(body)["echo"], '{"n":2}')
        self.assertEqual(len(self.upstream.committed), 2)
        [record] = self.records()
        self.assertEqual(
            (record["method"], record["path"], record["status"]),
            ("POST", "/v1/namespaces", 201),
        )
        self.assertEqual(
            set(record),
            {"time", "method", "path", "status", "body_sha256", "body_length"},
        )

    def test_other_methods_and_paths_pass_through(self):
        self.start("PATCH", "/v1/namespaces/awebai.org")
        for method, path in [
            ("GET", "/v1/namespaces/awebai.org"),
            ("POST", "/v1/namespaces/awebai.org"),
            ("PATCH", "/v1/namespaces/awebai.org/teams"),
            ("PATCH", "/v1/namespaces/awebai.org?x=1"),
        ]:
            with self.subTest(method=method, path=path):
                status, body = self.send(
                    method, path, b"{}" if method != "GET" else b""
                )
                self.assertEqual(status, 201)
                self.assertEqual(json.loads(body)["path"], path)
        self.assertEqual(self.records(), [])

    def test_a_refused_designated_write_passes_through_and_leaves_the_loss_armed(self):
        self.start("POST", "/v1/refused")
        self.assertEqual(self.send("POST", "/v1/refused", b"{}")[0], 409)
        self.assertEqual(self.records(), [])
        self.assertEqual(self.upstream.committed, [])
        self.assertEqual(self.send("POST", "/v1/refused", b"{}")[0], "lost")
        self.assertEqual(len(self.upstream.committed), 1)
        self.assertEqual([r["status"] for r in self.records()], [201])


if __name__ == "__main__":
    unittest.main()
