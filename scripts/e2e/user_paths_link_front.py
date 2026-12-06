#!/usr/bin/env python3
"""The link entry's loopback relay: the one service on the stack's routable
front network, published on the host's 127.0.0.1:P. It relays raw TCP to
one fixed destination, the link service's web at link-web:P on the stack's
internal network, both ways and unchanged. It terminates no TLS, so the
origin, certificate and pin a client sees are the web's own; it reads no
environment and holds no key.

Usage: user_paths_link_front.py P
"""

import asyncio
import sys

WEB = "link-web"


def destination(port):
    """Where every connection goes: the web, on the same port."""
    return (WEB, port)


def parse(argv):
    """P, the one argument."""
    if len(argv) != 1 or not argv[0].isdigit():
        raise SystemExit(__doc__.split("Usage: ")[1])
    return int(argv[0])


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        writer.close()


async def relay(client_reader, client_writer, to):
    """One client connection relayed to to, until either side closes."""
    try:
        web_reader, web_writer = await asyncio.open_connection(*to)
    except OSError:
        client_writer.close()
        return
    await asyncio.gather(
        pipe(client_reader, web_writer), pipe(web_reader, client_writer)
    )


async def serve(port):
    server = await asyncio.start_server(
        lambda r, w: relay(r, w, destination(port)), "0.0.0.0", port
    )
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(serve(parse(sys.argv[1:])))
