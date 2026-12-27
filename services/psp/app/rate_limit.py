"""Redis-backed rate limiter with in-memory fallback."""

import time
from typing import Dict, Tuple
import redis
from fastapi import HTTPException, Request, status
from app.config import REDIS_URL

_redis_client: redis.Redis | None = None


def get_redis() -> redis.Redis | None:
    global _redis_client
    if _redis_client is None and REDIS_URL:
        try:
            _redis_client = redis.Redis.from_url(REDIS_URL, decode_responses=True)
            _redis_client.ping()
        except Exception:
            _redis_client = None
    return _redis_client


_mem_buckets: Dict[str, Tuple[int, float]] = {}


def enforce_rate_limit(key: str, max_requests: int, window_seconds: int) -> None:
    """Enforce a fixed-window rate limit using Redis INCR + EXPIRE, or memory fallback."""
    client = get_redis()
    if client is not None:
        try:
            bucket = int(time.time() // window_seconds)
            rkey = f"rl:{key}:{bucket}"
            count = client.incr(rkey)
            if count == 1:
                client.expire(rkey, window_seconds + 2)
            if count > max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please try again shortly.",
                )
            return
        except HTTPException:
            raise
        except Exception:
            pass

    now = time.time()
    bucket = int(now // window_seconds)
    mkey = f"{key}:{bucket}"
    count, exp = _mem_buckets.get(mkey, (0, now + window_seconds))
    if exp < now:
        count = 0
        exp = now + window_seconds
    count += 1
    _mem_buckets[mkey] = (count, exp)
    if len(_mem_buckets) > 10000:
        expired = [k for k, (_, e) in _mem_buckets.items() if e < now]
        for k in expired:
            del _mem_buckets[k]
    if count > max_requests:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again shortly.",
        )


def rate_limit_ip(scope: str, max_requests: int = 30, window_seconds: int = 60):
    def _dep(request: Request):
        ip = request.client.host if request.client else "unknown"
        enforce_rate_limit(f"{scope}:{ip}", max_requests, window_seconds)

    return _dep

