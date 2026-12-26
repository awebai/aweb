"""Fixed-window rate limiting for DID endpoints.

Supports in-memory (single-instance) and Redis (multi-instance) backends.
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, Response
from redis.exceptions import RedisError

from .client_ip import resolve_client_ip

logger = logging.getLogger(__name__)

AWID_SERVICE_TOKEN_HEADER = "X-AWID-Service-Token"
_MIN_SERVICE_TOKEN_BYTES = 32


def normalize_service_token(value: str | None) -> str | None:
    token = (value or "").strip()
    if not token:
        return None
    if len(token.encode("utf-8")) < _MIN_SERVICE_TOKEN_BYTES:
        raise ValueError(
            f"AWID_SERVICE_TOKEN must contain at least {_MIN_SERVICE_TOKEN_BYTES} bytes"
        )
    return token


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    reset_epoch_seconds: int

    def headers(self) -> dict[str, str]:
        return {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(self.remaining),
            "X-RateLimit-Reset": str(self.reset_epoch_seconds),
        }

    def retry_after_seconds(self) -> int:
        now = int(time.time())
        return max(0, self.reset_epoch_seconds - now)


class RateLimiter:
    async def hit(
        self, *, bucket: str, key: str, limit: int, window_seconds: int
    ) -> RateLimitDecision:
        raise NotImplementedError

    async def release(
        self, *, bucket: str, key: str, window_seconds: int, reset_epoch_seconds: int
    ) -> None:
        """Take back one hit of the window that ends at ``reset_epoch_seconds``."""
        raise NotImplementedError


class NoOpRateLimiter(RateLimiter):
    """Always allows — for local development and e2e tests."""

    async def hit(
        self, *, bucket: str, key: str, limit: int, window_seconds: int
    ) -> RateLimitDecision:
        return RateLimitDecision(
            allowed=True,
            limit=limit,
            remaining=limit,
            reset_epoch_seconds=int(time.time()) + window_seconds,
        )

    async def release(
        self, *, bucket: str, key: str, window_seconds: int, reset_epoch_seconds: int
    ) -> None:
        return None


class MemoryFixedWindowRateLimiter(RateLimiter):
    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        # map key -> (window id, count, the window's reset epoch). Window ids
        # are in each bucket's own units, so pruning compares reset epochs.
        self._counts: dict[str, tuple[int, int, int]] = {}
        self._last_prune = 0.0

    async def hit(
        self, *, bucket: str, key: str, limit: int, window_seconds: int
    ) -> RateLimitDecision:
        now = time.time()
        window_id = int(now // window_seconds)
        reset_epoch = int((window_id + 1) * window_seconds)
        map_key = f"{bucket}:{key}"

        async with self._lock:
            if now - self._last_prune > 60:
                for k, (_w, _c, reset) in list(self._counts.items()):
                    if reset <= now:
                        del self._counts[k]
                self._last_prune = now

            stored = self._counts.get(map_key)
            if stored is None or stored[0] != window_id:
                count = 0
            else:
                count = stored[1]
            count += 1
            self._counts[map_key] = (window_id, count, reset_epoch)

        allowed = count <= limit
        remaining = max(0, limit - count)
        return RateLimitDecision(
            allowed=allowed,
            limit=limit,
            remaining=remaining,
            reset_epoch_seconds=reset_epoch,
        )

    async def release(
        self, *, bucket: str, key: str, window_seconds: int, reset_epoch_seconds: int
    ) -> None:
        window_id = reset_epoch_seconds // window_seconds - 1
        map_key = f"{bucket}:{key}"
        async with self._lock:
            stored = self._counts.get(map_key)
            if stored is not None and stored[0] == window_id and stored[1] > 0:
                self._counts[map_key] = (window_id, stored[1] - 1, stored[2])


class RedisFixedWindowRateLimiter(RateLimiter):
    def __init__(self, *, redis) -> None:
        self._redis = redis
        self._lua = (
            "local v = redis.call('INCR', KEYS[1]);"
            "if v == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]); end;"
            "return v;"
        )
        # DECR keeps the key's expiry; an expired window has nothing to take back.
        self._release_lua = (
            "if redis.call('EXISTS', KEYS[1]) == 1 then "
            "return redis.call('DECR', KEYS[1]); end;"
            "return 0;"
        )

    async def hit(
        self, *, bucket: str, key: str, limit: int, window_seconds: int
    ) -> RateLimitDecision:
        now = time.time()
        window_id = int(now // window_seconds)
        reset_epoch = int((window_id + 1) * window_seconds)
        redis_key = f"aweb:rl:{bucket}:{key}:{window_id}"

        v = await self._redis.eval(self._lua, 1, redis_key, int(window_seconds) + 2)
        count = int(v)
        allowed = count <= limit
        remaining = max(0, limit - count)
        return RateLimitDecision(
            allowed=allowed,
            limit=limit,
            remaining=remaining,
            reset_epoch_seconds=reset_epoch,
        )

    async def release(
        self, *, bucket: str, key: str, window_seconds: int, reset_epoch_seconds: int
    ) -> None:
        window_id = reset_epoch_seconds // window_seconds - 1
        redis_key = f"aweb:rl:{bucket}:{key}:{window_id}"
        await self._redis.eval(self._release_lua, 1, redis_key, int(window_seconds) + 2)


_BUCKET_DEFAULTS: dict[str, tuple[int, int]] = {
    # bucket_name: (limit, window_seconds) — per-IP fixed-window limits.
    # The reads that starting an agent, joining a team and checking a sender
    # make allow hundreds a minute: an office's people and agents share one
    # address, and a dozen agents that look up each other's messages already
    # pass 60, so mail was refused where nobody had set AWID_RATE_LIMITS.
    "did_register": (10, 3600),
    "did_update": (300, 3600),
    "did_key": (600, 60),
    "did_encryption_key_publish": (300, 3600),
    "did_addresses": (60, 60),
    "did_log": (300, 60),
    "did_head": (120, 60),
    "did_full": (30, 60),
    "namespace_register": (10, 3600),
    "namespace_get": (60, 60),
    "namespace_rotate": (300, 3600),
    "namespace_reverify": (10, 3600),
    "namespace_update": (300, 3600),
    "namespace_list": (30, 60),
    "namespace_delete": (300, 3600),
    "address_register": (300, 3600),
    "address_get": (600, 60),
    "address_list": (60, 60),
    "address_occupancy": (60, 60),
    "address_holders": (60, 60),
    "address_update": (300, 3600),
    "address_delete": (300, 3600),
    "address_reassign": (300, 3600),
    "address_atomic_claim": (300, 3600),
    "a2a_delegation_publish": (30, 3600),
    "a2a_publication_publish": (30, 3600),
    "a2a_publication_get": (120, 60),
    "custody_sign": (60, 60),
    "team_create": (300, 3600),
    "team_list": (60, 60),
    "team_get": (600, 60),
    "team_member_get": (60, 60),
    "team_delete": (300, 3600),
    "team_rotate": (300, 3600),
    "team_update": (300, 3600),
    "certificate_register": (300, 3600),
    "id_certificate_register": (300, 3600),
    "id_certificate_revoke": (300, 3600),
    "id_certificate_status": (600, 60),
    "id_certificate_list": (60, 60),
    "certificate_list": (600, 60),
    "certificate_fetch": (600, 60),
    "certificate_status": (1200, 60),
    "team_server_publish": (300, 3600),
    "team_server_get": (600, 60),
    "certificate_revoke": (1000, 3600),
    "revocation_list": (600, 60),
    # Per-signer limits (count_signer). An operation with one counts a write
    # whose signer has proved its authority here, under that signer, and only
    # its other writes in the per-IP bucket above.
    "did_update_signer": (30, 3600),
    "did_encryption_key_publish_signer": (30, 3600),
    "namespace_rotate_signer": (30, 3600),
    "namespace_update_signer": (30, 3600),
    "namespace_delete_signer": (10, 3600),
    "address_register_signer": (1000, 3600),
    "address_holders_signer": (1000, 3600),
    "address_list_signer": (1000, 3600),
    "address_update_signer": (1000, 3600),
    "address_delete_signer": (1000, 3600),
    "address_reassign_signer": (1000, 3600),
    "address_atomic_claim_signer": (1000, 3600),
    "team_create_signer": (300, 3600),
    "team_list_signer": (1000, 3600),
    "team_delete_signer": (300, 3600),
    "team_rotate_signer": (30, 3600),
    "team_update_signer": (300, 3600),
    "team_server_publish_signer": (30, 3600),
    "certificate_register_signer": (1000, 3600),
    "certificate_revoke_signer": (1000, 3600),
    "id_certificate_register_signer": (300, 3600),
    "id_certificate_revoke_signer": (300, 3600),
    "id_certificate_list_signer": (1000, 3600),
}


def parse_rate_limits(raw: str | None) -> dict[str, int]:
    """A deployment's own limits: ``bucket=requests`` pairs, comma-separated.

    Each replaces the number of requests its bucket allows; the bucket's window
    stays. An unknown bucket, a repeated one or a number below 1 is refused, so
    a mistake stops startup instead of leaving the default in force.
    """
    limits: dict[str, int] = {}
    for entry in (raw or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        bucket, _, number = (part.strip() for part in entry.partition("="))
        if bucket not in _BUCKET_DEFAULTS:
            raise ValueError(f"AWID_RATE_LIMITS: unknown rate limit {bucket!r}")
        if bucket in limits:
            raise ValueError(f"AWID_RATE_LIMITS: {bucket} is set twice")
        if not (number.isascii() and number.isdecimal()) or int(number) < 1:
            raise ValueError(
                f"AWID_RATE_LIMITS: {bucket} must be a whole number of at least 1, "
                f"got {number!r}"
            )
        limits[bucket] = int(number)
    return limits


def _rate_config(request: Request, bucket: str) -> tuple[int, int]:
    cfg = _BUCKET_DEFAULTS.get(bucket)
    if cfg is None:
        raise ValueError(f"unknown rate limit bucket: {bucket}")
    limit, window = cfg
    own: dict[str, int] = getattr(request.app.state, "rate_limits", None) or {}
    return own.get(bucket, limit), window


def _extract_client_ip(request: Request) -> str:
    return resolve_client_ip(request)


def build_rate_limiter(*, redis=None, backend: str | None = None) -> RateLimiter:
    if os.getenv("AWID_RATE_LIMIT_DISABLED", "").strip().lower() in (
        "1",
        "true",
        "yes",
    ):
        return NoOpRateLimiter()
    if backend is None:
        backend = os.getenv("AWEB_RATE_LIMIT_BACKEND", "memory")
    if backend == "redis":
        if redis is None:
            raise ValueError("rate_limit backend=redis requires a Redis client")
        return RedisFixedWindowRateLimiter(redis=redis)
    return MemoryFixedWindowRateLimiter()


def ip_bucket_key(request: Request) -> str:
    return _extract_client_ip(request)


async def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is None:
        raise RuntimeError("rate_limiter not initialized on app.state")
    return limiter


async def enforce_rate_limit(
    request: Request,
    response: Response,
    *,
    bucket: str,
    key: str,
) -> None:
    limiter = await get_rate_limiter(request)
    limit, window = _rate_config(request, bucket)
    decision = await limiter.hit(
        bucket=bucket,
        key=key,
        limit=limit,
        window_seconds=window,
    )
    _apply_rate_limit_decision(response, decision)


def _apply_rate_limit_decision(response: Response, decision: RateLimitDecision) -> None:
    for k, v in decision.headers().items():
        response.headers[k] = v

    if decision.allowed:
        return

    retry_after = decision.retry_after_seconds()
    headers = decision.headers()
    headers["Retry-After"] = str(retry_after)
    raise HTTPException(
        status_code=429,
        detail="rate limit exceeded",
        headers=headers,
    )


@dataclass(frozen=True)
class _AddressCharge:
    """The hit this request made on its address's bucket."""

    bucket: str
    key: str
    decision: RateLimitDecision
    response: Response


SignerCharge = Callable[[str], Awaitable[None]]


class _SignerChargeRequired(Exception):
    pass


async def _signer_charge_not_required(_signer: str) -> None:
    pass


async def write_with_signer_charge[T](
    request: Request, write: Callable[[SignerCharge], Awaitable[T]]
) -> T:
    """Release the write transaction before consulting the signer's allowance.

    The write owns its transaction and calls the gate after all payer checks,
    before mutation. The first pass ends at that gate. The second repeats the
    locked checks, including any replay decision, before it can write.
    """
    address: _AddressCharge | None = getattr(request.state, "address_charge", None)
    if address is None:
        return await write(_signer_charge_not_required)

    async def identify(signer: str) -> None:
        raise _SignerChargeRequired(signer)

    try:
        return await write(identify)
    except _SignerChargeRequired as exc:
        signer = exc.args[0]

    limiter = await get_rate_limiter(request)
    bucket = f"{address.bucket}_signer"
    limit, window = _rate_config(request, bucket)
    decision = await limiter.hit(
        bucket=bucket, key=signer, limit=limit, window_seconds=window
    )
    reached_gate = False

    async def recheck(current_signer: str) -> None:
        nonlocal reached_gate
        if current_signer != signer:
            raise HTTPException(status_code=409, detail="Write authority changed")
        reached_gate = True
        request.state.address_charge = None
        _apply_rate_limit_decision(address.response, decision)

    try:
        return await write(recheck)
    finally:
        # The second pass may encounter a repeat or lose authority. Keep the
        # address hit in that case and return the exact provisional signer hit.
        # A 429 at the original gate still spends both allowances.
        try:
            if not reached_gate:
                await limiter.release(
                    bucket=bucket,
                    key=signer,
                    window_seconds=window,
                    reset_epoch_seconds=decision.reset_epoch_seconds,
                )
            elif decision.allowed:
                _, address_window = _rate_config(request, address.bucket)
                await limiter.release(
                    bucket=address.bucket,
                    key=address.key,
                    window_seconds=address_window,
                    reset_epoch_seconds=address.decision.reset_epoch_seconds,
                )
        except RedisError:
            # The retained hit expires with its window. Retrying an ambiguous
            # decrement could refund another request, and a write may be committed.
            logger.warning(
                "event=awid_rate_limit_refund_failed bucket=%s", address.bucket
            )


async def count_signer(request: Request, signer: str) -> None:
    """Count a write under ``signer`` instead of the caller's address.

    Call it once the signer's authority is verified and before the write. The
    signer's own allowance is charged, and the hit on the address taken back;
    past the signer's allowance the request is refused with 429 and stays
    charged to the address, so refusals are bounded too. A request exempted by
    the service token was never charged, and is not charged here.

    ``signer`` names an authority the registry already holds (a team, a
    namespace, a registered identity). A key it has never seen is not one:
    anybody can make keys, so such a write stays with its address.
    """
    charge: _AddressCharge | None = getattr(request.state, "address_charge", None)
    if charge is None:
        return
    request.state.address_charge = None
    await enforce_rate_limit(
        request, charge.response, bucket=f"{charge.bucket}_signer", key=signer
    )
    limiter = await get_rate_limiter(request)
    _, window = _rate_config(request, charge.bucket)
    await limiter.release(
        bucket=charge.bucket,
        key=charge.key,
        window_seconds=window,
        reset_epoch_seconds=charge.decision.reset_epoch_seconds,
    )


def _record_trusted_service_exemption(request: Request, bucket: str) -> None:
    counts = getattr(request.app.state, "awid_service_exempt_counts", None)
    if counts is None:
        counts = {}
        request.app.state.awid_service_exempt_counts = counts
    count = int(counts.get(bucket, 0)) + 1
    counts[bucket] = count
    # Low-cardinality, aggregated positive signal: first exemption for a bucket,
    # then powers of two, avoids per-request log spam while proving the token is
    # actively matching in production.
    if count == 1 or count & (count - 1) == 0:
        logger.info(
            "event=awid_service_exempt metric=awid_service_exempt value=%s bucket=%s",
            count,
            bucket,
        )


def rate_limit_dep(
    bucket: str,
    *,
    key_extractor: Callable[[Request], str] = ip_bucket_key,
    allow_trusted_service: bool = False,
) -> Callable[..., Awaitable[None]]:
    async def _dep(
        request: Request,
        response: Response,
        limiter: RateLimiter = Depends(get_rate_limiter),
    ) -> None:
        if allow_trusted_service:
            expected = getattr(request.app.state, "awid_service_token", None)
            presented = (request.headers.get(AWID_SERVICE_TOKEN_HEADER) or "").strip()
            if trusted_service_token_matches(expected, presented):
                _record_trusted_service_exemption(request, bucket)
                return
            if presented:
                logger.warning(
                    "event=awid_service_credential_rejected "
                    "metric=awid_service_credential_rejected value=1 bucket=%s",
                    bucket,
                )

        limit, window = _rate_config(request, bucket)
        key = key_extractor(request)
        decision = await limiter.hit(
            bucket=bucket, key=key, limit=limit, window_seconds=window
        )
        for k, v in decision.headers().items():
            response.headers[k] = v

        if decision.allowed:
            request.state.address_charge = _AddressCharge(
                bucket, key, decision, response
            )
            return

        retry_after = decision.retry_after_seconds()
        headers = decision.headers()
        headers["Retry-After"] = str(retry_after)
        raise HTTPException(
            status_code=429, detail="rate limit exceeded", headers=headers
        )

    return _dep


def trusted_service_token_matches(expected: str | None, presented: str | None) -> bool:
    """Constant-time configured token check; an unconfigured token admits none."""
    return bool(
        expected
        and presented
        and secrets.compare_digest(expected.encode("utf-8"), presented.encode("utf-8"))
    )
