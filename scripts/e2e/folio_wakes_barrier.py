"""The folio-wakes server's barrier: it can hold one request's answer.

While <barrier>/armed names a request ("METHOD /path"), the server handles that
request in full, marks <barrier>/held, and sends the answer only once
<barrier>/release exists. The native runner changes the client's home in that
wait, after the server committed. A hold the runner never releases ends after
hold_seconds with a 504 instead of the answer, and the markers are always
cleared.
"""

import asyncio
from pathlib import Path


class HeldAnswer:
    """Holds the armed request's complete answer until the runner releases it."""

    def __init__(self, inner, barrier: Path, hold_seconds: float = 180):
        self.inner = inner
        self.barrier = barrier
        self.hold_seconds = hold_seconds

    async def __call__(self, scope, receive, send):
        armed = self.barrier / "armed"
        if (
            scope["type"] != "http"
            or not armed.exists()
            or armed.read_text().strip() != f"{scope['method']} {scope['path']}"
        ):
            return await self.inner(scope, receive, send)
        armed.unlink()
        answer = []

        async def keep(message):
            answer.append(message)

        await self.inner(scope, receive, keep)
        released = False
        try:
            (self.barrier / "held").write_text("")
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self.hold_seconds
            while not (released := (self.barrier / "release").exists()):
                if loop.time() > deadline:
                    break
                await asyncio.sleep(0.05)
        finally:
            for name in ("release", "held"):
                (self.barrier / name).unlink(missing_ok=True)
        if not released:
            # The runner never released the hold: the command gets this answer
            # instead, so the run fails rather than waiting.
            await send({"type": "http.response.start", "status": 504, "headers": []})
            await send(
                {"type": "http.response.body", "body": b"barrier never released"}
            )
            return
        for message in answer:
            await send(message)
