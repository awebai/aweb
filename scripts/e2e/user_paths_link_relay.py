#!/usr/bin/env python3
"""The link entry's relay: the fixed argv the attended wrapper runs by
`docker exec -i` in the run's relay container, once per browser connection
on the host's 127.0.0.1:P. It joins its stdin and stdout to one fixed
destination, the link service's web at link-web:P on the stack's one
internal network, as opaque bytes both ways. It terminates no TLS, so the
origin, certificate and pin a browser sees are the web's own; it reads no
environment, holds no key and writes diagnostics, never payload, to stderr.

At stdin's EOF it half-closes toward the web and still delivers the web's
answer; it ends when the web closes.

Usage: user_paths_link_relay.py P
"""

import socket
import sys
import threading

WEB = "link-web"
CONNECT_SECONDS = 10


def destination(port):
    """Where every connection goes: the web, on the same port."""
    return (WEB, port)


def parse(argv):
    """P, the one argument."""
    if len(argv) != 1 or not argv[0].isdigit():
        raise SystemExit(__doc__.split("Usage: ")[1])
    return int(argv[0])


def pipe(web, source, sink):
    """Copies source to web and web to sink until the web closes. At
    source's EOF it shuts web's write side and keeps delivering."""

    # read1 returns what has arrived instead of waiting for a full buffer,
    # which an interactive TLS exchange needs; an unbuffered stream's read
    # already does.
    read = getattr(source, "read1", source.read)

    def upstream():
        try:
            while data := read(65536):
                web.sendall(data)
        except OSError:
            pass
        finally:
            try:
                web.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    threading.Thread(target=upstream, daemon=True).start()
    try:
        while data := web.recv(65536):
            sink.write(data)
            sink.flush()
    except OSError:
        pass


def main(argv, *, connect=socket.create_connection, source=None, sink=None):
    port = parse(argv)
    source = source if source is not None else sys.stdin.buffer
    sink = sink if sink is not None else sys.stdout.buffer
    host, number = destination(port)
    try:
        web = connect((host, number), CONNECT_SECONDS)
    except OSError as error:
        print(
            f"relay: cannot reach {host}:{number}: {error.strerror or error}",
            file=sys.stderr,
        )
        return 1
    with web:
        pipe(web, source, sink)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
