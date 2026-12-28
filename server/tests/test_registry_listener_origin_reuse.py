"""A test registry served on a reused port starts with no cached answers.

registry_listener binds an ephemeral port, and the kernel hands a freed one
out again. Registry cache keys name the registry origin, and the gate's Redis
outlives each test's database. So a listener given an earlier one's port
would read that test's cached answers for the same identity: in CI an
enrolled resolution of the fixture ALICE's did:aw, left by
test_enrolled_omission_request_auth, was served to
test_id_chain_request_auth, which expected that identity not enrolled.
"""

from __future__ import annotations

import socket

import pytest

from test_cli_never_grants import registry_listener
from test_dashboard_privacy import privacy_app  # noqa: F401

__all__ = ["privacy_app"]


def _socket_on(port: int) -> socket.socket:
    # The protocol by name, as in privacy_stack: no 40 ms wait for each answer.
    sock = socket.socket(proto=socket.IPPROTO_TCP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    return sock


@pytest.mark.asyncio
async def test_a_listener_on_a_reused_port_reads_no_earlier_cached_answer(
    privacy_app,  # noqa: F811
):
    env = privacy_app
    first = _socket_on(0)
    port = first.getsockname()[1]
    async with registry_listener(env, listener_socket=first) as (_, origin):
        cached = f"awid:registry_cache:v1:did_key:{origin}:did:aw:z6MkOriginReuse"
        other_port = f"awid:registry_cache:v1:did_key:{origin}0:did:aw:z6MkOriginReuse"
        await env.redis.set(cached, "{}", ex=300)
        await env.redis.set(other_port, "{}", ex=300)
    try:
        async with registry_listener(env, listener_socket=_socket_on(port)) as (
            _,
            reused,
        ):
            assert reused == origin
            assert await env.redis.exists(cached) == 0
            # Only that origin's answers go: another port's stay.
            assert await env.redis.exists(other_port) == 1
    finally:
        await env.redis.delete(cached, other_port)
