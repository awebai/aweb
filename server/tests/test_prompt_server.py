"""PromptServer, the server of the tests, always stops."""

import asyncio
import socket

import pytest
import uvicorn
from prompt_server import PromptServer


async def _answer(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


@pytest.mark.asyncio
@pytest.mark.parametrize("turns", range(7))
async def test_a_client_that_connects_as_the_server_stops_does_not_hold_it(turns):
    # It connects so many turns of the event loop before the stop, and stays.
    # In one of them it joins the server's connections only after the stop:
    # asked to close one time, it held the server for its keep-alive of 5 s.
    with socket.socket(proto=socket.IPPROTO_TCP) as listener:
        listener.bind(("127.0.0.1", 0))
        server = PromptServer(
            uvicorn.Config(_answer, lifespan="off", log_level="error", ws="none")
        )
        serving = asyncio.create_task(server.serve(sockets=[listener]))
        async with asyncio.timeout(10):
            while not server.started:
                await asyncio.sleep(0.01)
        with socket.create_connection(listener.getsockname(), 5) as client:
            client.sendall(b"GET / HTTP/1.1\r\nhost: test\r\n\r\n")
            for _ in range(turns):
                await asyncio.sleep(0)
            server.should_exit = True
            await asyncio.wait_for(serving, 3)
