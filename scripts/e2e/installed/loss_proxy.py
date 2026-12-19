"""One lost answer after a committed write, between a founder world's TLS front and AWID.

    python3 -B loss_proxy.py LISTEN UPSTREAM METHOD PATH RECORD

Every request is forwarded whole to UPSTREAM (host:port, plain HTTP) with its own Host and headers, and its whole
answer read. The first request whose method is METHOD and whose path is exactly PATH, answered 2xx by UPSTREAM, has
that answer withheld: one line {time, method, path, status, body_sha256, body_length} is appended to RECORD, and the
connection is closed without a byte written. Every other request, and every later match, gets UPSTREAM's answer
unchanged. A refused match leaves the loss armed. Neither headers nor bodies are recorded.
"""

import datetime
import hashlib
import http.client
import http.server
import json
import os
import sys
import threading

# Connection-scoped headers (RFC 9110 7.6.1), never forwarded; the proxy sets its own Content-Length, Date and Server.
HOP = {
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
}
OWN = {"content-length", "date", "server"}


def serve(listen: str, upstream: str, method: str, path: str, record: str) -> None:
    upstream_host, upstream_port = upstream.rsplit(":", 1)
    armed = threading.Event()
    armed.set()
    lock = threading.Lock()

    class Relay(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass

        def relay(self):
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                self.send_error(501, "a chunked request body is not relayed")
                return
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            connection = http.client.HTTPConnection(
                upstream_host, int(upstream_port), timeout=120
            )
            try:
                connection.request(
                    self.command, self.path, body=body or None, headers=headers
                )
                answer = connection.getresponse()
                data = answer.read()
            finally:
                connection.close()
            if (
                self.command == method
                and self.path == path
                and 200 <= answer.status < 300
            ):
                with lock:
                    lose = armed.is_set()
                    armed.clear()
                if lose:
                    line = {
                        "time": datetime.datetime.now(datetime.UTC).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        ),
                        "method": self.command,
                        "path": self.path,
                        "status": answer.status,
                        "body_sha256": hashlib.sha256(data).hexdigest(),
                        "body_length": len(data),
                    }
                    with open(record, "a", encoding="utf-8") as file:
                        file.write(json.dumps(line) + "\n")
                        file.flush()
                        os.fsync(file.fileno())
                    self.close_connection = True
                    return
            self.send_response(answer.status, answer.reason)
            for name, value in answer.getheaders():
                if name.lower() not in HOP | OWN:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = relay

    host, port = listen.rsplit(":", 1)
    server = http.server.ThreadingHTTPServer((host, int(port)), Relay)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 6:
        raise SystemExit("usage: loss_proxy.py LISTEN UPSTREAM METHOD PATH RECORD")
    serve(*sys.argv[1:])
