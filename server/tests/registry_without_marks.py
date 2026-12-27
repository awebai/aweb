"""The real registry as one of a release before feed marks answers."""

import httpx


class WithoutMarks(httpx.AsyncBaseTransport):
    """Such a registry does not know ``mark`` in the feed's query. Without the
    parameter the registry of today gives the same answer."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/revocation-feed":
            request = httpx.Request(
                request.method,
                request.url.copy_remove_param("mark"),
                headers=request.headers,
                extensions=request.extensions,
            )
        return await self.inner.handle_async_request(request)
