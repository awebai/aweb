"""Controls for the link entry's loopback relay: raw TCP, both ways, to one
fixed destination; nothing is read from the environment and no TLS is
terminated, so what a client sees is the destination's own."""

import asyncio
import os
import unittest
from unittest import mock

from test_user_paths_gate import load


async def echo_server():
    async def answer(reader, writer):
        while data := await reader.read(65536):
            writer.write(b"echo:" + data)
            await writer.drain()
        writer.close()

    return await asyncio.start_server(answer, "127.0.0.1", 0)


class Relay(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.front = load("user_paths_link_front")

    async def relay_to(self, port):
        return await asyncio.start_server(
            lambda r, w: self.front.relay(r, w, ("127.0.0.1", port)), "127.0.0.1", 0
        )

    async def test_bytes_pass_both_ways_unchanged(self):
        server = await echo_server()
        relay = await self.relay_to(server.sockets[0].getsockname()[1])
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", relay.sockets[0].getsockname()[1]
        )
        payload = bytes(range(256)) * 64
        writer.write(payload)
        await writer.drain()
        received = await asyncio.wait_for(reader.readexactly(len(payload) + 5), 5)
        self.assertEqual(received, b"echo:" + payload)
        writer.close()
        relay.close()
        server.close()

    async def test_an_unreachable_destination_closes_the_client(self):
        server = await echo_server()
        port = server.sockets[0].getsockname()[1]
        server.close()
        await server.wait_closed()
        relay = await self.relay_to(port)
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", relay.sockets[0].getsockname()[1]
        )
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        writer.close()
        relay.close()

    async def test_the_relay_keeps_serving_after_a_failed_connection(self):
        server = await echo_server()
        relay = await self.relay_to(server.sockets[0].getsockname()[1])
        port = relay.sockets[0].getsockname()[1]
        for _ in range(2):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"x")
            await writer.drain()
            self.assertEqual(
                await asyncio.wait_for(reader.readexactly(6), 5), b"echo:x"
            )
            writer.close()
        relay.close()
        server.close()


class Destination(unittest.TestCase):
    def setUp(self):
        self.front = load("user_paths_link_front")

    def test_the_destination_is_the_web_on_p(self):
        self.assertEqual(self.front.destination(8443), ("link-web", 8443))

    def test_only_p_is_taken_and_nothing_from_the_environment(self):
        with mock.patch.dict(os.environ, {"LINK_FRONT_DESTINATION": "elsewhere:1"}):
            self.assertEqual(self.front.parse(["8443"]), 8443)
        for argv in ([], ["8443", "elsewhere"], ["https"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit):
                self.front.parse(argv)


if __name__ == "__main__":
    unittest.main()
