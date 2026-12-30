"""Fixed-window rate limiting in Redis, with a per-process fallback if Redis is down."""
import logging
import threading
import time

import redis

from app.core.config import get_settings
from app.core.errors import RateLimited

log = logging.getLogger("sentinelops")
_local: dict[str, int] = {}
_lock = threading.Lock()
_client: redis.Redis | None = None


def redis_client() -> redis.Redis:
    global _client
    if _client is None:
        _client = redis.Redis.from_url(get_settings().redis_url, socket_timeout=0.5, socket_connect_timeout=0.5)
    return _client


def reset_local() -> None:
    with _lock:
        _local.clear()


def check(bucket: str, key: str, limit: int, cost: int = 1, window: int = 60) -> None:
    slot = int(time.time() // window)
    name = f"rl:{bucket}:{key}:{slot}"
    try:
        pipe = redis_client().pipeline()
        pipe.incrby(name, cost)
        pipe.expire(name, window * 2)
        used = pipe.execute()[0]
    except redis.RedisError:
        log.warning("rate_limit_redis_unavailable")
        with _lock:
            if len(_local) > 10_000:
                _local.clear()
            used = _local[name] = _local.get(name, 0) + cost
    if used > limit:
        retry = window - int(time.time() % window)
        raise RateLimited("Rate limit exceeded", headers={"Retry-After": str(retry)})
