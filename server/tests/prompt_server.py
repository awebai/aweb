"""The HTTP server of a test: uvicorn, but it stops as soon as it is told.

uvicorn looks every 0.1 s whether it must stop, sleeps 0.1 s more, and then
looks every 0.1 s whether its connections are closed. That is 0.2 to 0.3 s
asleep at the end of each test that serves HTTP. PromptServer takes the same
steps without those pauses. A test of uvicorn's own stop uses uvicorn.Server,
and so does the client's real stack (scripts/test-egress/aweb_fixture.py): a
stop signal can reach that process twice, and it must still be there for the
second.
"""

import asyncio
import contextlib

import uvicorn


class PromptServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config) -> None:
        self._told_to_stop = asyncio.Event()
        super().__init__(config)

    @property
    def should_exit(self) -> bool:
        return self._told_to_stop.is_set()

    @should_exit.setter
    def should_exit(self, value: bool) -> None:
        if value:
            self._told_to_stop.set()
        else:
            self._told_to_stop.clear()

    async def main_loop(self) -> None:
        counter = 0
        while not await self.on_tick(counter):
            counter += 1
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._told_to_stop.wait(), 0.1)

    async def shutdown(self, sockets=None) -> None:
        for server in self.servers:
            server.close()
        for sock in sockets or []:
            sock.close()
        # Asked until the last one has closed: a client that connected at the
        # moment of the stop joins the connections only after it.
        closed = asyncio.gather(*(server.wait_closed() for server in self.servers))
        while self.server_state.tasks or not closed.done():
            for connection in list(self.server_state.connections):
                connection.shutdown()
            await asyncio.sleep(0.005)
        await self.lifespan.shutdown()
