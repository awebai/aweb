"""The suite's real Redis, for a test of the registry cache."""

import os
from contextlib import asynccontextmanager

from redis.asyncio import Redis


@asynccontextmanager
async def redis_for_domain(domain):
    """Redis, without what the test left there of its own domain."""
    async with Redis.from_url(os.environ["REDIS_URL"], decode_responses=True) as redis:
        try:
            yield redis
        finally:
            async for key in redis.scan_iter(match=f"*{domain}*"):
                await redis.delete(key)
